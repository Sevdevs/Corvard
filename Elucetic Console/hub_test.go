package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T) (*httptest.Server, *Hub, *simSwitch, string) {
	t.Helper()
	sim := newSim()
	hub := NewHub(Platform{
		Ports: func() ([]PortInfo, error) {
			return []PortInfo{{Name: "COM10", Device: "b"}, {Name: "COM3", Device: "a"}}, nil
		},
		Diag: func() (any, error) { return []string{"ok"}, nil },
		Open: func(string, int) (Port, error) { return sim, nil },
	}, t.TempDir())
	tok := "test-token"
	srv := httptest.NewUnstartedServer(nil)
	srv.Start()
	port := srv.Listener.Addr().(interface{ String() string }).String()
	var p int
	_, _ = fmtSscan(port[strings.LastIndex(port, ":")+1:], &p)
	srv.Config.Handler = Server(hub, tok, p)
	t.Cleanup(func() { hub.Close(); srv.Close() })
	return srv, hub, sim, tok
}

func req(t *testing.T, srv *httptest.Server, method, path, body, tok, host string) (int, map[string]any) {
	t.Helper()
	r, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if tok != "" {
		r.Header.Set("X-Token", tok)
	}
	if host != "" {
		r.Host = host
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func waitFor(t *testing.T, srv *httptest.Server, tok, want string) string {
	t.Helper()
	got, from := "", 0.0
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(got, want) {
		_, m := req(t, srv, "GET", "/api/output?from="+strings.TrimSuffix(jsonNum(from), "."), "", tok, "")
		got += m["data"].(string)
		from = m["next"].(float64)
	}
	if !strings.Contains(got, want) {
		t.Fatalf("output %q does not contain %q", got, want)
	}
	return got
}

func TestTokenAndHostAreRequired(t *testing.T) {
	srv, _, _, tok := newTestServer(t)
	if code, _ := req(t, srv, "GET", "/api/state", "", "", ""); code != http.StatusForbidden {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := req(t, srv, "POST", "/api/send", "reload\r", "wrong", ""); code != http.StatusForbidden {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _ := req(t, srv, "GET", "/api/state", "", tok, "evil.example:80"); code != http.StatusForbidden {
		t.Fatalf("foreign Host (DNS rebinding): %d", code)
	}
	if code, _ := req(t, srv, "GET", "/api/state", "", tok, ""); code != http.StatusOK {
		t.Fatalf("good request: %d", code)
	}
	resp, _ := http.Get(srv.URL + "/")
	b := make([]byte, 200000)
	n, _ := resp.Body.Read(b)
	if !strings.Contains(string(b[:n]), "Elucetic Console") || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("page not served safely")
	}
}

func TestConsoleSession(t *testing.T) {
	srv, hub, sim, tok := newTestServer(t)
	_, m := req(t, srv, "GET", "/api/ports", "", tok, "")
	ports := m["ports"].([]any)
	if ports[0].(map[string]any)["name"] != "COM3" {
		t.Fatalf("ports not sorted numerically: %v", ports)
	}
	if _, m := req(t, srv, "POST", "/api/open", `{"port":"COM3","baud":9600}`, tok, ""); m["ok"] != true {
		t.Fatalf("open: %v", m)
	}
	waitFor(t, srv, tok, "connected to COM3 at 9600 baud")
	req(t, srv, "POST", "/api/send", "\r", tok, "")
	waitFor(t, srv, tok, "Switch>")
	req(t, srv, "POST", "/api/send", "enablx\be\r", tok, "")
	out := waitFor(t, srv, tok, "Switch#")
	if !strings.Contains(out, "\b \b") {
		t.Fatal("backspace not echoed")
	}
	req(t, srv, "POST", "/api/send", "show version\r", tok, "")
	waitFor(t, srv, tok, "WS-C3560CX-12PD-S")
	req(t, srv, "POST", "/api/break", "", tok, "")
	if sim.breaks != 1 {
		t.Fatal("break not sent")
	}
	st := hub.State()
	log := st["log"].(string)
	req(t, srv, "POST", "/api/close", "", tok, "")
	b, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(b), "WS-C3560CX-12PD-S") {
		t.Fatalf("session log: %v %q", err, b)
	}
	if _, m := req(t, srv, "POST", "/api/send", "x", tok, ""); m["ok"] != false {
		t.Fatal("send after close should fail")
	}
}

func TestSinceKeepsTheTail(t *testing.T) {
	h := NewHub(Platform{}, "")
	h.add([]byte(strings.Repeat("a", keep)))
	h.add([]byte("tail"))
	data, total, _ := h.Since(0)
	if int64(len(data)) != keep || total != int64(keep+4) || !strings.HasSuffix(string(data), "tail") {
		t.Fatalf("len %d total %d", len(data), total)
	}
	data, _, _ = h.Since(total - 2)
	if string(data) != "il" {
		t.Fatalf("offset read %q", data)
	}
}

func fmtSscan(s string, p *int) (int, error) { return fmt.Sscan(s, p) }

func jsonNum(f float64) string { return strconv.FormatFloat(f, 'f', 0, 64) + "." }

// A port that fails (device unplugged) must not take a newer connection down with it.
type failPort struct{ simSwitch }

func (f *failPort) Read([]byte) (int, error) { time.Sleep(50 * time.Millisecond); return 0, errAborted }

var errAborted = fmt.Errorf("The I/O operation has been aborted")

func TestDroppedPortDoesNotCloseTheNewOne(t *testing.T) {
	first := true
	good := newSim()
	h := NewHub(Platform{Open: func(string, int) (Port, error) {
		if first {
			first = false
			return &failPort{}, nil
		}
		return good, nil
	}}, "")
	if err := h.Open("COM3", 9600); err != nil {
		t.Fatal(err)
	}
	if err := h.Open("COM3", 9600); err != nil { // reconnect while the first is failing
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if !h.State()["connected"].(bool) {
		t.Fatal("the new connection was closed by the old one failing")
	}
	h.Close()
}

func TestBusyPortIsRetried(t *testing.T) {
	tries := 0
	h := NewHub(Platform{Open: func(string, int) (Port, error) {
		tries++
		if tries < 3 {
			return nil, fmt.Errorf("COM3 is in use by another program")
		}
		return newSim(), nil
	}}, "")
	if err := h.Open("COM3", 9600); err != nil || tries != 3 {
		t.Fatalf("err %v after %d tries", err, tries)
	}
	h.Close()
}

func TestOpenThatNeverReturnsDoesNotFreezeHub(t *testing.T) {
	old := OpenTimeout
	OpenTimeout = 200 * time.Millisecond
	defer func() { OpenTimeout = old }()
	block := make(chan struct{})
	defer close(block)
	h := NewHub(Platform{Open: func(string, int) (Port, error) { <-block; return nil, errors.New("late") }}, "")
	start := time.Now()
	if err := h.Open("COM3", 9600); err != ErrNotAnswering {
		t.Fatalf("want ErrNotAnswering, got %v", err)
	}
	// The hub must still be usable: a second attempt also returns promptly.
	if err := h.Open("COM3", 9600); err != ErrNotAnswering {
		t.Fatalf("second open: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("open took %v", d)
	}
	if h.State()["connected"].(bool) {
		t.Fatal("should not be connected")
	}
}

func TestHealthNeedsNoTokenAndRevealsNothingElse(t *testing.T) {
	srv, _, _, _ := newTestServer(t)
	code, m := req(t, srv, "GET", "/healthz", "", "", "")
	if code != 200 || m["ok"] != true || m["app"] != "console" || m["version"] == nil {
		t.Fatalf("healthz: %d %v", code, m)
	}
	if len(m) != 3 {
		t.Fatalf("healthz should only say it is running: %v", m)
	}
	// Still behind the host guard.
	if code, _ := req(t, srv, "GET", "/healthz", "", "", "evil.example:80"); code != 403 {
		t.Fatalf("host guard: %d", code)
	}
	// The API still needs the token.
	if code, _ := req(t, srv, "GET", "/api/state", "", "", ""); code != 403 {
		t.Fatalf("api without token: %d", code)
	}
}

func TestSplitRune(t *testing.T) {
	for in, want := range map[string]int{"": 0, "abc": 0, "\u00e9": 0, "ab\xc3": 1, "\xe2\x94": 2, "\xe2\x94\x80": 0,
		"\xf0\x9f\x98": 3, "\x80": 0, "\xff": 0} {
		if got := splitRune([]byte(in)); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}

// A character that arrives in two halves reaches the page whole, and line
// noise that never completes neither blocks nor spins the page.
func TestOutputKeepsCharactersWhole(t *testing.T) {
	h := NewHub(Platform{}, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = "127.0.0.1:8790"
		Server(h, "tok", 8790).ServeHTTP(w, r)
	}))
	defer srv.Close()
	get := func(from int64) (string, int64) {
		resp, err := http.Get(fmt.Sprintf("%s/api/output?t=tok&from=%d", srv.URL, from))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var v struct {
			Data string
			Next int64
		}
		if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v.Data, v.Next
	}
	h.add([]byte("ab\xc3"))
	d, n := get(0)
	if d != "ab" || n != 2 {
		t.Fatalf("%q %d", d, n)
	}
	go func() { time.Sleep(40 * time.Millisecond); h.add([]byte("\xa9!")) }()
	if d, n = get(n); d != "\u00e9!" || n != 5 {
		t.Fatalf("%q %d", d, n)
	}
	h.add([]byte("\xc3"))
	if d, n = get(n); d != "\ufffd" || n != 6 {
		t.Fatalf("noise: %q %d", d, n)
	}
}

func TestBackgroundUsesOnlyItsOwnPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:8790")
	if err != nil {
		t.Skip("port 8790 is in use here")
	}
	defer l.Close()
	if _, _, err := listen(true); err == nil {
		t.Fatal("must not move to another port when Elucetic.exe starts it")
	}
	l2, p, err := listen(false)
	if err != nil || p == 8790 {
		t.Fatalf("%d %v", p, err)
	}
	l2.Close()
}
