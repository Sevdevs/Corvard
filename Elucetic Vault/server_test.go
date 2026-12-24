package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClip struct {
	mu   sync.Mutex
	text string
	dur  time.Duration
}

func (c *fakeClip) ClearIfOurs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.text = ""
}

func (c *fakeClip) Copy(t string, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.text, c.dur = t, d
	return nil
}

func testApp(t *testing.T) (*App, *httptest.Server, *fakeClip) {
	t.Helper()
	pw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// "password123" is famous; everything else is unknown.
		if r.URL.Path == "/range/CBFDA" {
			fmt.Fprint(w, "C6E6E8D3BDD5F0B8A3C1D9B8D4E9F2A4D7D:0\r\nC7B8B5E7B1B4EB6E0E4E0EA35C3F6C7F7E9:12\r\n")
		}
		if r.URL.Path == "/range/"+strings.ToUpper(sha1hex("password123")[:5]) {
			fmt.Fprintf(w, "%s:251682\r\n", strings.ToUpper(sha1hex("password123")[5:]))
		}
	}))
	t.Cleanup(pw.Close)
	clip := &fakeClip{}
	a := &App{v: NewVault(filepath.Join(t.TempDir(), "vault", "elucetic.vault")), clip: clip, pwned: &Pwned{Base: pw.URL, Client: pw.Client()}, token: "tok"}
	srv := httptest.NewServer(a.Server())
	t.Cleanup(srv.Close)
	return a, srv, clip
}

var session string // the test page's session key

func do(t *testing.T, srv *httptest.Server, method, path string, body any, mod func(*http.Request)) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, srv.URL+path, rd)
	req.Host = "127.0.0.1:8780"
	req.Header.Set("X-Token", "tok")
	req.Header.Set("X-Session", session)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if mod != nil {
		mod(req)
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var m map[string]any
	json.NewDecoder(r.Body).Decode(&m)
	if k, ok := m["session"].(string); ok {
		session = k
	}
	return r.StatusCode, m
}

func TestGuards(t *testing.T) {
	_, srv, _ := testApp(t)
	cases := map[string]func(*http.Request){
		"no token":    func(r *http.Request) { r.Header.Del("X-Token") },
		"wrong token": func(r *http.Request) { r.Header.Set("X-Token", "nope") },
		"other site":  func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"same site":   func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"rebinding":   func(r *http.Request) { r.Host = "evil.example:8780" },
	}
	for name, mod := range cases {
		if code, _ := do(t, srv, "GET", "/api/state", nil, mod); code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// A form post (not JSON) is refused even with the token.
	if code, _ := do(t, srv, "POST", "/api/create", map[string]string{"password": "x"}, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }); code != 415 {
		t.Errorf("plain text post: %d", code)
	}
	if code, _ := do(t, srv, "GET", "/api/create", nil, nil); code != 405 {
		t.Errorf("GET on a POST route: %d", code)
	}
	// Health needs no token and says nothing about the vault.
	code, m := do(t, srv, "GET", "/healthz", nil, func(r *http.Request) { r.Header.Del("X-Token") })
	if code != 200 || m["app"] != "vault" || len(m) != 3 {
		t.Errorf("healthz: %d %v", code, m)
	}
	// The page is framed by nobody and has a strict content policy.
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "127.0.0.1:8780"
	r, _ := http.DefaultClient.Do(req)
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	csp := r.Header.Get("Content-Security-Policy")
	if r.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(string(b), `const TOKEN = "tok"`) {
		t.Fatal("page headers or token")
	}
	// Scripts: only this load's nonce, no inline-anything, nothing from another port or site.
	if !strings.Contains(csp, "script-src 'nonce-") || strings.Contains(csp, "unsafe-inline' http") || strings.Contains(strings.SplitN(strings.SplitN(csp, "script-src", 2)[1], ";", 2)[0], "8760") ||
		strings.Contains(csp, "googleapis") || strings.Contains(string(b), "{{NONCE}}") || strings.Contains(string(b), "fonts.g") || strings.Contains(string(b), `src="http`) {
		t.Fatalf("CSP or page loads from elsewhere: %s", csp)
	}
	nonce := strings.SplitN(strings.SplitN(csp, "'nonce-", 2)[1], "'", 2)[0]
	if strings.Count(string(b), `nonce="`+nonce+`"`) != 3 {
		t.Fatal("all three scripts must carry the nonce")
	}
	r2, _ := http.DefaultClient.Do(req)
	if strings.Contains(r2.Header.Get("Content-Security-Policy"), nonce) {
		t.Fatal("the nonce must change on every load")
	}
	r2.Body.Close()
}

func TestFlow(t *testing.T) {
	a, srv, clip := testApp(t)
	session = ""
	if _, m := do(t, srv, "GET", "/api/state", nil, nil); m["exists"] != false {
		t.Fatal(m)
	}
	if _, m := do(t, srv, "POST", "/api/create", map[string]string{"password": "short"}, nil); m["ok"] != false {
		t.Fatal("weak master accepted")
	}
	if _, m := do(t, srv, "POST", "/api/create", map[string]string{"password": pass}, nil); m["ok"] != true {
		t.Fatal(m)
	}
	_, m := do(t, srv, "POST", "/api/entry", map[string]any{"entry": map[string]string{"kind": "login", "title": "Router", "username": "admin", "secret": "password123", "folder": "ACME"}, "keep_secret": true}, nil)
	ent := m["entry"].(map[string]any)
	id := ent["id"].(string)
	if _, has := ent["secret"]; has {
		t.Fatal("a saved entry came back with its secret")
	}
	_, m = do(t, srv, "GET", "/api/entries", nil, nil)
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "password123") {
		t.Fatal("the list leaks a secret")
	}
	if _, m = do(t, srv, "POST", "/api/entry/secret", map[string]string{"id": id}, nil); m["secret"] != "password123" {
		t.Fatal(m)
	}
	if _, m = do(t, srv, "POST", "/api/entry/copy", map[string]string{"id": id, "field": "secret"}, nil); m["ok"] != true || clip.text != "password123" || clip.dur != 30*time.Second {
		t.Fatalf("copy: %v %q", m, clip.text)
	}
	do(t, srv, "POST", "/api/entry/copy", map[string]string{"id": id, "field": "username"}, nil)
	if clip.text != "admin" {
		t.Fatal("copy username")
	}
	if _, m = do(t, srv, "POST", "/api/breach/all", map[string]any{}, nil); m["checked"] != float64(1) || m["found"] != float64(1) {
		t.Fatalf("breach: %v", m)
	}
	if _, m = do(t, srv, "POST", "/api/generate", map[string]any{"length": 24, "upper": true, "lower": true, "digits": true}, nil); len(m["password"].(string)) != 24 {
		t.Fatal(m)
	}
	code, _ := do(t, srv, "GET", "/api/backup", nil, nil)
	if code != 200 {
		t.Fatal("backup")
	}
	do(t, srv, "POST", "/api/lock", map[string]any{}, nil)
	if code, m = do(t, srv, "POST", "/api/entry/secret", map[string]string{"id": id}, nil); code != 423 || m["locked"] != true {
		t.Fatalf("after lock: %d %v", code, m)
	}
	if code, _ = do(t, srv, "GET", "/api/backup", nil, nil); code != 423 {
		t.Fatal("backup while locked")
	}
	if _, m = do(t, srv, "POST", "/api/unlock", map[string]string{"password": "not it at all!"}, nil); m["ok"] != false {
		t.Fatal("wrong password unlocked")
	}
	if _, m = do(t, srv, "POST", "/api/unlock", map[string]string{"password": pass}, nil); m["ok"] != true || !a.v.Unlocked() {
		t.Fatal(m)
	}
}

func TestNoNativeClipboardFallsBack(t *testing.T) {
	a, srv, _ := testApp(t)
	session = ""
	a.clip = nil
	do(t, srv, "POST", "/api/create", map[string]string{"password": pass}, nil)
	_, m := do(t, srv, "POST", "/api/entry", map[string]any{"entry": map[string]string{"title": "x", "secret": "y"}}, nil)
	id := m["entry"].(map[string]any)["id"]
	if _, m = do(t, srv, "POST", "/api/entry/copy", map[string]any{"id": id}, nil); m["native"] != false || m["secret"] != nil {
		t.Fatalf("fallback must not include the secret: %v", m)
	}
}

// Fetching the page gives the token, but reading entries also needs the
// session key of a page that unlocked the vault with the master password.
func TestSecretsNeedAnUnlockedPage(t *testing.T) {
	a, srv, clip := testApp(t)
	session = ""
	do(t, srv, "POST", "/api/create", map[string]string{"password": pass}, nil)
	_, m := do(t, srv, "POST", "/api/entry", map[string]any{"entry": map[string]string{"title": "x", "secret": "hunter2"}}, nil)
	id := m["entry"].(map[string]any)["id"]
	mine := session
	session = "" // another program that fetched the page: it has the token, not the session
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/entries", nil}, {"POST", "/api/entry/secret", map[string]any{"id": id}}, {"POST", "/api/entry/copy", map[string]any{"id": id}},
		{"GET", "/api/backup", nil}, {"POST", "/api/entry", map[string]any{"entry": map[string]string{"title": "y"}}}, {"POST", "/api/master", map[string]string{"old": pass, "new": "something else entirely"}},
	} {
		if code, _ := do(t, srv, c.method, c.path, c.body, nil); code != 423 {
			t.Errorf("%s without a session: %d", c.path, code)
		}
	}
	if _, m = do(t, srv, "GET", "/api/state", nil, nil); m["unlocked"] != false {
		t.Fatal("state must show locked to a page without a session")
	}
	session = "forged" + mine[6:]
	if code, _ := do(t, srv, "GET", "/api/entries", nil, nil); code != 423 {
		t.Fatal("a wrong session key worked")
	}
	session = mine
	if code, _ := do(t, srv, "GET", "/api/entries", nil, nil); code != 200 {
		t.Fatal("the unlocking page lost access")
	}
	// Locking forgets every session and clears our clipboard.
	do(t, srv, "POST", "/api/entry/copy", map[string]any{"id": id}, nil)
	do(t, srv, "POST", "/api/lock", map[string]any{}, nil)
	if clip.text != "" {
		t.Fatal("locking should clear the clipboard")
	}
	do(t, srv, "POST", "/api/unlock", map[string]string{"password": pass}, nil)
	if session == mine {
		t.Fatal("a new unlock must give a new session")
	}
	old := session
	a.v.Lock() // as the auto-lock does
	session = old
	if code, _ := do(t, srv, "GET", "/api/entries", nil, nil); code != 423 {
		t.Fatal("a session outlived the lock")
	}
}

func TestListHasNoFingerprintOfSecrets(t *testing.T) {
	_, srv, _ := testApp(t)
	session = ""
	do(t, srv, "POST", "/api/create", map[string]string{"password": pass}, nil)
	do(t, srv, "POST", "/api/entry", map[string]any{"entry": map[string]string{"title": "x", "secret": "password123"}}, nil)
	do(t, srv, "POST", "/api/breach/all", map[string]any{}, nil)
	_, m := do(t, srv, "GET", "/api/entries", nil, nil)
	b, _ := json.Marshal(m)
	e := m["entries"].([]any)[0].(map[string]any)
	if e["breach_state"] != "found" || strings.Contains(string(b), "tag") || strings.Contains(string(b), "sha") || strings.Contains(string(b), "password123") {
		t.Fatalf("list: %s", b)
	}
	br := e["breach"].(map[string]any)
	if len(br) != 2 {
		t.Fatalf("breach view should have only checked and count: %v", br)
	}
}
