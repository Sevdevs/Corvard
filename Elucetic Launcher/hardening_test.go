package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A power cut half-way through an install must leave a complete old version.
func TestInterruptedInstallIsUndone(t *testing.T) {
	pub, priv := keypair(t)
	files := baseFiles("1.3.0")
	files["Elucetic Forensics/new.py"] = "new in 1.3.0"
	r := makeRelease(t, "1.3.0", files, priv, func(m *Manifest) { m.Remove = []string{"Elucetic Forensics/old.py"} })
	m, err := VerifyManifest(r.manifest, r.sig, pub)
	if err != nil {
		t.Fatal(err)
	}
	root := fakeInstall(t)
	updates := filepath.Join(root, "Elucetic Home", "updates")
	recPath := filepath.Join(updates, "last.json")
	if from, err := RecoverInterrupted(root, updates); from != "" || err != nil {
		t.Fatalf("nothing to recover: %q %v", from, err)
	}
	saved := false
	_, err = ApplyUpdate(root, writeTemp(t, r.zip), m, "1.2.0", filepath.Join(updates, "backup-1.2.0"), func(rec *UpdateRecord) error {
		saved = true
		if read(t, root, "Elucetic.exe") != "MZ launcher 1.2.0" || rec.State != "installing" {
			t.Fatal("the record must be written before anything is replaced")
		}
		return SaveRecord(recPath, rec)
	})
	if err != nil || !saved {
		t.Fatalf("install: %v (record saved: %v)", err, saved)
	}
	// The computer went off here: the record still says "installing", and the
	// folder was moved before Elucetic was opened again.
	moved := filepath.Join(t.TempDir(), "moved")
	if err := os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	updates = filepath.Join(moved, "Elucetic Home", "updates")
	from, err := RecoverInterrupted(moved, updates)
	if err != nil || from != "1.2.0" {
		t.Fatalf("recover: %q %v", from, err)
	}
	if read(t, moved, "Elucetic.exe") != "MZ launcher 1.2.0" || read(t, moved, "Elucetic Home/VERSION") != "1.2.0\n" ||
		read(t, moved, "Elucetic Forensics/new.py") != "<missing>" || read(t, moved, "Elucetic Forensics/old.py") != "gone in 1.3.0" ||
		read(t, moved, "Elucetic Forensics/data/elucetic.db") != "CASES" {
		t.Fatal("the previous version was not put back in full")
	}
	if rec := LoadRecord(filepath.Join(updates, "last.json")); rec == nil || rec.State != "interrupted" {
		t.Fatalf("record: %+v", rec)
	}
	if from, err := RecoverInterrupted(moved, updates); from != "" || err != nil {
		t.Fatalf("only once: %q %v", from, err)
	}
}

func TestInterruptedInstallWithoutBackupSaysSo(t *testing.T) {
	root := t.TempDir()
	updates := filepath.Join(root, "Elucetic Home", "updates")
	if err := SaveRecord(filepath.Join(updates, "last.json"), &UpdateRecord{From: "1.0.0", To: "1.1.0", Backup: "gone", State: "installing"}); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverInterrupted(root, updates); err == nil || !strings.Contains(err.Error(), "download Elucetic again") {
		t.Fatalf("got %v", err)
	}
}

func TestStopAndRestoreWaitForAnUpdate(t *testing.T) {
	ag, f, srv := newTestAgent(t)
	ag.SetPhase("running")
	if !ag.beginUpdate("installing") {
		t.Fatal("begin")
	}
	if code, m := call(t, srv, "POST", "/api/stop", "", tok(ag)); code != 409 || m["ok"] != false {
		t.Fatalf("stopping during an install must be refused: %d %v", code, m)
	}
	f.mu.Lock()
	stopped := f.stopped
	f.mu.Unlock()
	if stopped || ag.Phase() != "running" {
		t.Fatal("nothing may be stopped")
	}
	ag.failUpdate(os.ErrInvalid)
	ag.SetUpdateRecord(&UpdateRecord{From: "1.0.0", To: "1.1.0", State: "installed"}, "", "")
	ag.SetPhase("starting")
	if code, _ := call(t, srv, "POST", "/api/update/restore", "", tok(ag)); code != 409 {
		t.Fatal("going back must wait until Elucetic is running")
	}
	ag.SetPhase("running")
	if code, _ := call(t, srv, "POST", "/api/stop", "", tok(ag)); code != 202 {
		t.Fatal("stopping works again after a failed update")
	}
	<-ag.Done()
}

func TestReconnectedDriveIsUsedAgain(t *testing.T) {
	const k = "ELUCETIC_TEST_EXTERNAL"
	a := App{Name: "Forensics", OptionalPaths: map[string]string{k: "./evidence-external"}}
	t.Cleanup(func() { os.Unsetenv(k) })
	a.applyFallbacks(map[string]string{k: "./evidence-external"})
	if os.Getenv(k) != "./evidence-external" {
		t.Fatal("fallback not set")
	}
	a.applyFallbacks(nil)
	if _, set := os.LookupEnv(k); set {
		t.Fatal("the fallback must go once the drive is back, or .env is overridden")
	}
	os.Setenv(k, "D:/mine") // set by the user, not by us
	a.applyFallbacks(nil)
	if os.Getenv(k) != "D:/mine" {
		t.Fatal("a value we did not set must stay")
	}
}

func TestDotEnvLikeCompose(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(p, []byte("\ufeffA=E:/x # my drive\r\nB=\"E:/a # b\" # c\r\nC='q'\nD=no#comment\nE=\n#F=1\n"), 0o644)
	got := readDotEnv(p)
	for k, want := range map[string]string{"A": "E:/x", "B": "E:/a # b", "C": "q", "D": "no#comment", "E": ""} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
	if _, ok := got["F"]; ok {
		t.Error("comments are not settings")
	}
}

func TestWorkDescription(t *testing.T) {
	if workDescription("offense", 0) != "" || workDescription("vault", 3) != "" {
		t.Fatal("idle apps say nothing")
	}
	if s := workDescription("offense", 2); !strings.Contains(s, "2 scans") {
		t.Fatal(s)
	}
	if s := workDescription("forensics", 1); !strings.Contains(s, "1 job") {
		t.Fatal(s)
	}
}

func TestHomeServesItsFonts(t *testing.T) {
	ag, _, srv := newTestAgent(t)
	if err := os.WriteFile(filepath.Join(ag.SiteDir, "inter-latin.woff2"), []byte("wOF2"), 0o644); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/inter-latin.woff2", nil)
	req.Host = "127.0.0.1:8760"
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "font/woff2" {
		t.Fatalf("%d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}

// Every page of the platform must work, and look right, without the internet.
func TestPagesLoadNothingFromTheInternet(t *testing.T) {
	for _, p := range []string{"Elucetic Home/site/index.html", "Elucetic Offense/frontend/index.html", "Elucetic Forensics/frontend/index.html",
		"Elucetic Vault/page.html", "Elucetic Console/page.go"} {
		b, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"fonts.googleapis", "fonts.gstatic", `src="https:`, `<link href="http`} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s loads %s", p, bad)
			}
		}
	}
}

// Home shows the Stop question only after asking the apps, so they are asked
// at the same time, and one that hangs or is off doesn't hide the other.
func TestBusyAsksAllAppsAtOnce(t *testing.T) {
	slow := func(jobs string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(400 * time.Millisecond)
			w.Write([]byte(`{"jobs_active":` + jobs + `}`))
		}))
	}
	a, b := slow("2"), slow("1")
	defer a.Close()
	defer b.Close()
	t0 := time.Now()
	got := busyWork([]App{{ID: "forensics", URL: a.URL}, {ID: "vault", URL: "http://127.0.0.1:1"}, {ID: "offense", URL: b.URL}})
	if len(got) != 2 || !strings.Contains(got[0], "Forensics") || !strings.Contains(got[1], "Offense") {
		t.Fatalf("%q", got)
	}
	if d := time.Since(t0); d > 700*time.Millisecond {
		t.Fatalf("asked one after the other (%v)", d)
	}
	if got := busyWork([]App{{ID: "forensics", URL: "http://127.0.0.1:1"}, {ID: "offense", URL: b.URL}}); len(got) != 1 {
		t.Fatalf("%q", got)
	}
}
