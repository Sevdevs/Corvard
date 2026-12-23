package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeOps struct {
	mu        sync.Mutex
	up        map[string]bool
	stopped   bool
	collected []CollectJob
	usb       []string
	drives    []Drive
	out       string
}

func newTestAgent(t *testing.T) (*Agent, *fakeOps, *httptest.Server) {
	t.Helper()
	root := t.TempDir()
	site := filepath.Join(root, "Elucetic Home", "site")
	os.MkdirAll(site, 0o755)
	os.WriteFile(filepath.Join(site, "index.html"), []byte(`<script>const TOKEN="{{TOKEN}}"</script>`), 0o644)
	os.WriteFile(filepath.Join(site, "nav.js"), []byte(`/* nav */`), 0o644)
	os.WriteFile(filepath.Join(root, "secret.txt"), []byte(`secret`), 0o644)
	home := App{ID: "home", Role: "home", Version: "1.1.0", dir: filepath.Join(root, "Elucetic Home")}
	mods := []App{
		{ID: "forensics", Name: "Forensics", URL: "http://127.0.0.1:8770/", Health: "h1", Icon: "forensics"},
		{ID: "console", Name: "Console", URL: "http://127.0.0.1:8790/", Health: "h2", Kind: "native", Exe: "EluceticConsole.exe"},
		{ID: "collect", Name: "Collect", Kind: "tool", Exe: "EluceticCollect.exe", Folder: "Elucetic Collect"},
	}
	f := &fakeOps{up: map[string]bool{}, out: filepath.Join(root, "inbox"),
		drives: []Drive{{Letter: "E:", Label: "USB", FS: "exFAT", Free: 50 << 30, Size: 64 << 30, Removable: true},
			{Letter: "G:", Label: "OLD", FS: "FAT32", Free: 7 << 30, Size: 8 << 30, Removable: true}}}
	ag := NewAgent(home, mods, Ops{
		Probe: func(a App) (string, bool) { f.mu.Lock(); defer f.mu.Unlock(); return "v", f.up[a.ID] },
		StopAll: func(ag *Agent) error {
			f.mu.Lock()
			f.stopped = true
			f.up = map[string]bool{}
			f.mu.Unlock()
			return nil
		},
		CollectLocal: func(j CollectJob) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if j.Examiner == "decline" {
				return errors.New("Windows' administrator prompt was declined, so Elucetic Collect didn't start")
			}
			f.collected = append(f.collected, j)
			return nil
		},
		Drives: func() ([]Drive, error) { return f.drives, nil },
		PrepareUSB: func(d Drive, j CollectJob) (string, error) {
			if err := DriveSuits(d, j); err != nil {
				return "", err
			}
			f.mu.Lock()
			f.usb = append(f.usb, d.Letter)
			f.mu.Unlock()
			return d.Letter + `\Elucetic Collect`, nil
		},
		CollectOut: func() (string, string) { return f.out, "Forensics' evidence inbox" },
		StartApp: func(ag *Agent, a App) error {
			if a.ID == "console" {
				return errors.New("Windows could not start it")
			}
			f.mu.Lock()
			f.up[a.ID] = true
			f.mu.Unlock()
			return nil
		},
		Busy: func() []string { return []string{"Forensics is working on 1 job"} },
	})
	srv := httptest.NewServer(ag.Server())
	t.Cleanup(srv.Close)
	return ag, f, srv
}

// call sends a request as Elucetic Home would (right host, token, origin).
func call(t *testing.T, srv *httptest.Server, method, path, body string, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	r, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	r.Host = "127.0.0.1:8760"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		if k == "Host" {
			r.Host = v
			continue
		}
		r.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m == nil {
		m = map[string]any{"_body": string(b), "_cors": resp.Header.Get("Access-Control-Allow-Origin")}
	} else {
		m["_cors"] = resp.Header.Get("Access-Control-Allow-Origin")
	}
	return resp.StatusCode, m
}

func tok(ag *Agent) map[string]string { return map[string]string{"X-Elucetic-Token": ag.Token} }

func TestHomePageCarriesTokenAndOnlySiteFilesAreServed(t *testing.T) {
	ag, _, srv := newTestAgent(t)
	code, m := call(t, srv, "GET", "/", "", nil)
	if code != 200 || !strings.Contains(m["_body"].(string), ag.Token) {
		t.Fatalf("home page: %d %v", code, m)
	}
	if code, _ := call(t, srv, "GET", "/nav.js", "", nil); code != 200 {
		t.Fatalf("nav.js: %d", code)
	}
	for _, p := range []string{"/../secret.txt", "/%2e%2e/secret.txt", "/index.html/../../secret.txt", "/secret.txt", "/site/index.html"} {
		if code, m := call(t, srv, "GET", p, "", nil); code == 200 && strings.Contains(m["_body"].(string), "secret") {
			t.Fatalf("%s served a file outside the site folder", p)
		}
	}
	if code, _ := call(t, srv, "GET", "/", "", map[string]string{"Host": "evil.example"}); code != 403 {
		t.Fatalf("other host names must be refused: %d", code)
	}
}

func TestAPINeedsTokenAndHomeOrigin(t *testing.T) {
	ag, f, srv := newTestAgent(t)
	if code, _ := call(t, srv, "GET", "/api/state", "", nil); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := call(t, srv, "POST", "/api/stop", "", map[string]string{"X-Elucetic-Token": "nope"}); code != 403 {
		t.Fatalf("wrong token: %d", code)
	}
	evil := tok(ag)
	evil["Origin"] = "http://evil.example"
	if code, _ := call(t, srv, "POST", "/api/stop", "", evil); code != 403 {
		t.Fatalf("other origin: %d", code)
	}
	if f.stopped {
		t.Fatal("stopped without a valid request")
	}
	if code, _ := call(t, srv, "GET", "/api/stop", "", tok(ag)); code != 405 {
		t.Fatalf("stop must be POST: %d", code)
	}
	good := tok(ag)
	good["Origin"] = "http://127.0.0.1:8760"
	code, m := call(t, srv, "GET", "/api/state", "", good)
	if code != 200 || m["phase"] != "starting" || len(m["apps"].([]any)) != 3 {
		t.Fatalf("state: %d %v", code, m)
	}
}

func TestStatusFollowsProbesAndFailures(t *testing.T) {
	ag, f, _ := newTestAgent(t)
	ag.ProbeAll()
	st := func(id string) string { ag.mu.Lock(); defer ag.mu.Unlock(); return ag.status[id].State }
	if st("forensics") != "starting" || st("collect") != "tool" {
		t.Fatalf("while starting: %s %s", st("forensics"), st("collect"))
	}
	f.mu.Lock()
	f.up["forensics"] = true
	f.mu.Unlock()
	ag.Fail("console", "Windows could not start it")
	ag.SetPhase("running")
	ag.ProbeAll()
	if st("forensics") != "up" || st("console") != "failed" {
		t.Fatalf("after start: %s %s", st("forensics"), st("console"))
	}
	f.mu.Lock()
	f.up["forensics"] = false
	f.mu.Unlock()
	ag.ProbeAll()
	if st("forensics") != "down" {
		t.Fatalf("an app that stops answering once running is down: %s", st("forensics"))
	}
}

func TestStopStopsEverythingOnceAndEnds(t *testing.T) {
	ag, f, srv := newTestAgent(t)
	for i := 0; i < 3; i++ {
		if code, _ := call(t, srv, "POST", "/api/stop", "", tok(ag)); code != 202 {
			t.Fatalf("stop: %d", code)
		}
	}
	select {
	case <-ag.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the control centre did not end after stopping")
	}
	if !f.stopped || ag.Phase() != "stopped" {
		t.Fatalf("stopped=%v phase=%s", f.stopped, ag.Phase())
	}
}

func TestAppSwitcherListIsReadableOnlyByEluceticApps(t *testing.T) {
	_, _, srv := newTestAgent(t)
	code, m := call(t, srv, "GET", "/api/apps", "", map[string]string{"Origin": "http://127.0.0.1:8770"})
	if code != 200 || m["_cors"] != "http://127.0.0.1:8770" {
		t.Fatalf("forensics should read the app list: %d %v", code, m)
	}
	apps := m["apps"].([]any)
	if len(apps) != 3 { // home, forensics, console: tools aren't places to switch to
		t.Fatalf("apps: %v", apps)
	}
	if _, m := call(t, srv, "GET", "/api/apps", "", map[string]string{"Origin": "http://evil.example"}); m["_cors"] != "" {
		t.Fatal("other websites must not be allowed to read the app list")
	}
}

func TestCollectHere(t *testing.T) {
	ag, f, srv := newTestAgent(t)
	code, m := call(t, srv, "POST", "/api/collect/local", `{"examiner":"Heinz","case_reference":"WF-2026-0001","memory":true,"triage":true}`, tok(ag))
	if code != 200 || m["ok"] != true || len(f.collected) != 1 || f.collected[0].Output != f.out {
		t.Fatalf("collect: %d %v %+v", code, m, f.collected)
	}
	// The page cannot choose where the collection is written.
	call(t, srv, "POST", "/api/collect/local", `{"examiner":"Heinz","memory":true,"output":"C:\\Windows"}`, tok(ag))
	if f.collected[len(f.collected)-1].Output != f.out {
		t.Fatalf("output was taken from the request: %+v", f.collected)
	}
	for _, bad := range []string{`{"examiner":"","memory":true}`, `{"examiner":"H","memory":false,"triage":false}`,
		`{"examiner":"H","memory":true,"disk":"3"}`, `{"examiner":"H","case_reference":"a;rm -rf","memory":true}`,
		`{"examiner":"H","memory":true,"extra":1}`, `not json`} {
		if code, m := call(t, srv, "POST", "/api/collect/local", bad, tok(ag)); m["ok"] == true || code == 200 {
			t.Fatalf("%s accepted: %d %v", bad, code, m)
		}
	}
	code, m = call(t, srv, "POST", "/api/collect/local", `{"examiner":"decline","memory":true}`, tok(ag))
	if m["ok"] != false || !strings.Contains(m["error"].(string), "declined") {
		t.Fatalf("declined prompt: %d %v", code, m)
	}
}

func TestPrepareUSB(t *testing.T) {
	ag, f, srv := newTestAgent(t)
	code, m := call(t, srv, "GET", "/api/drives", "", tok(ag))
	if code != 200 || len(m["drives"].([]any)) != 2 {
		t.Fatalf("drives: %d %v", code, m)
	}
	code, m = call(t, srv, "POST", "/api/collect/usb", `{"drive":"e:","job":{"examiner":"Heinz","memory":true,"triage":true,"disk":"boot"}}`, tok(ag))
	if code != 200 || m["ok"] != true || len(f.usb) != 1 {
		t.Fatalf("usb: %d %v", code, m)
	}
	_, m = call(t, srv, "POST", "/api/collect/usb", `{"drive":"G:","job":{"examiner":"Heinz","memory":true}}`, tok(ag))
	if m["ok"] != false || !strings.Contains(m["error"].(string), "FAT32") {
		t.Fatalf("FAT32 must be refused for memory: %v", m)
	}
	_, m = call(t, srv, "POST", "/api/collect/usb", `{"drive":"Z:","job":{"examiner":"Heinz","triage":true}}`, tok(ag))
	if m["ok"] != false {
		t.Fatalf("unknown drive: %v", m)
	}
}

func TestWriteKit(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "EluceticCollect.exe")
	os.WriteFile(src, []byte("MZ pretend program"), 0o644)
	dest := filepath.Join(dir, "usb", "Elucetic Collect")
	job := CollectJob{Examiner: "Heinz", CaseRef: "WF-2026-0002", Memory: true, Triage: true, Disk: "boot"}
	if err := WriteKit(src, dest, job, "1.1.0"); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(src)
	b, _ := os.ReadFile(filepath.Join(dest, "EluceticCollect.exe"))
	if string(a) != string(b) {
		t.Fatal("copy differs")
	}
	var got CollectJob
	raw, _ := os.ReadFile(filepath.Join(dest, jobFile))
	if json.Unmarshal(raw, &got) != nil || got.Examiner != "Heinz" || got.Disk != "boot" || got.Output != "" {
		t.Fatalf("job: %s", raw)
	}
	rm, _ := os.ReadFile(filepath.Join(dest, "READ ME.txt"))
	if !strings.Contains(string(rm), "WF-2026-0002") || !strings.Contains(string(rm), "\r\n") {
		t.Fatalf("readme: %s", rm)
	}
	if _, err := os.Stat(filepath.Join(dest, "EluceticCollect.exe.part")); err == nil {
		t.Fatal("temporary file left behind")
	}
	// Preparing the same drive again replaces the kit.
	job.Disk = ""
	if err := WriteKit(src, dest, job, "1.1.0"); err != nil {
		t.Fatal(err)
	}
}

func TestDriveSuits(t *testing.T) {
	if DriveSuits(Drive{Letter: "E:", FS: "FAT32", Free: 1 << 30}, CollectJob{Triage: true}) != nil {
		t.Fatal("triage alone is fine on FAT32")
	}
	if DriveSuits(Drive{Letter: "E:", FS: "NTFS", Free: 1 << 20}, CollectJob{Triage: true}) == nil {
		t.Fatal("a full drive must be refused")
	}
}

func TestCollectOutputPrefersExternalFolder(t *testing.T) {
	root := t.TempDir()
	fdir := filepath.Join(root, "Elucetic Forensics")
	os.MkdirAll(filepath.Join(fdir, "evidence-inbox"), 0o755)
	mods := []App{{ID: "forensics", dir: fdir}}
	if d, _ := collectOutput(mods); d != filepath.Join(fdir, "evidence-inbox") {
		t.Fatalf("no .env: %s", d)
	}
	ext := filepath.Join(root, "ext")
	os.WriteFile(filepath.Join(fdir, ".env"), []byte("ELUCETIC_EXTERNAL_EVIDENCE="+ext+"\n"), 0o644)
	if d, _ := collectOutput(mods); d != filepath.Join(fdir, "evidence-inbox") {
		t.Fatalf("missing external drive should fall back: %s", d)
	}
	os.MkdirAll(ext, 0o755)
	if d, label := collectOutput(mods); d != ext || !strings.Contains(label, "external") {
		t.Fatalf("external: %s %s", d, label)
	}
	if d, _ := collectOutput(nil); d != "" {
		t.Fatal("no forensics app")
	}
}

func TestStartOneAppAgain(t *testing.T) {
	ag, f, srv := newTestAgent(t)
	body := `{"id":"forensics"}`
	if code, m := call(t, srv, "POST", "/api/apps/start", body, tok(ag)); code != 409 {
		t.Fatalf("while Elucetic is starting: %d %v", code, m)
	}
	ag.SetPhase("running")
	ag.ProbeAll()
	st := func(id string) appState { ag.mu.Lock(); defer ag.mu.Unlock(); return ag.status[id] }
	if st("forensics").State != "down" {
		t.Fatalf("forensics should be down: %+v", st("forensics"))
	}
	if code, m := call(t, srv, "POST", "/api/apps/start", body, tok(ag)); code != 202 {
		t.Fatalf("start: %d %v", code, m)
	}
	// Until it answers it stays "starting", not "down".
	for i := 0; i < 50 && st("forensics").State != "up"; i++ {
		if s := st("forensics").State; s != "starting" && s != "up" {
			t.Fatalf("state while restarting: %s", s)
		}
		ag.ProbeAll()
		time.Sleep(20 * time.Millisecond)
	}
	if st("forensics").State != "up" || !f.up["forensics"] {
		t.Fatalf("after restart: %+v", st("forensics"))
	}
	call(t, srv, "POST", "/api/apps/start", `{"id":"console"}`, tok(ag))
	for i := 0; i < 50 && st("console").State != "failed"; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if st("console").State != "failed" || st("console").Why != "Windows could not start it" {
		t.Fatalf("a failed restart shows why: %+v", st("console"))
	}
	for _, bad := range []string{`{"id":"collect"}`, `{"id":"nope"}`} {
		if code, _ := call(t, srv, "POST", "/api/apps/start", bad, tok(ag)); code != 404 {
			t.Fatalf("%s: %d", bad, code)
		}
	}
	if code, _ := call(t, srv, "POST", "/api/apps/start", body, nil); code != 403 {
		t.Fatal("needs the token")
	}
}

func TestBusyAndStopErrors(t *testing.T) {
	ag, _, srv := newTestAgent(t)
	_, m := call(t, srv, "GET", "/api/busy", "", tok(ag))
	if w := m["work"].([]any); len(w) != 1 {
		t.Fatalf("busy: %v", m)
	}
	ag.ops.StopAll = func(*Agent) error { return errors.New("Forensics") }
	ag.Stop()
	<-ag.Done()
	if st := ag.state(); st["stop_error"] != "Forensics" || st["phase"] != "stopped" {
		t.Fatalf("stop error: %v", st["stop_error"])
	}
}
