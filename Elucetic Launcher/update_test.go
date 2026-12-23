package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

type release struct {
	zip, manifest, sig []byte
	m                  Manifest
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// makeRelease builds a release the way the release tool does.
func makeRelease(t *testing.T, version string, files map[string]string, priv ed25519.PrivateKey, edit func(*Manifest)) release {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var m Manifest
	m.Format, m.Version, m.Released, m.Notes = 1, version, "2026-12-14", "- Something better"
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(files[n]))
		m.Files = append(m.Files, ManifestFile{Path: n, Size: int64(len(files[n])), SHA256: sum([]byte(files[n]))})
	}
	zw.Close()
	m.Zip.Name, m.Zip.Size, m.Zip.SHA256 = "elucetic-"+version+".zip", int64(buf.Len()), sum(buf.Bytes())
	if edit != nil {
		edit(&m)
	}
	raw, _ := json.Marshal(m)
	sig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw)))
	return release{zip: buf.Bytes(), manifest: raw, sig: sig, m: m}
}

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func baseFiles(version string) map[string]string {
	return map[string]string{
		"Elucetic.exe":                       "MZ launcher " + version,
		"Elucetic Home/VERSION":              version + "\n",
		"Elucetic Home/site/index.html":      "<p>home " + version + "</p>",
		"Elucetic Forensics/elucetic/api.py": "print('" + version + "')",
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.2.0", "1.3.0", -1}, {"1.10.0", "1.9.9", 1}, {"v1.3.0", "1.3.0", 0}, {"2.0.0", "1.99.99", 1}, {"junk", "0.0.1", -1}, {"1.3", "1.2.0", -1}} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestSafeReleasePath(t *testing.T) {
	for _, ok := range []string{"Elucetic.exe", "README.md", "docs/a.md", "Elucetic Forensics/elucetic/api.py", "Elucetic Forensics/tests/data/x.gz",
		"Elucetic Forensics/evidence-inboxes-are-not-this/x",
		"Elucetic Offense/.env.example", "Elucetic Forensics/.env.example", "Elucetic Home/settings.json.example"} {
		if err := SafeReleasePath(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "../Windows/x", "Elucetic Home/../../x", "/etc/passwd", `C:\Windows\x`, "C:/x", "Elucetic Forensics\\x",
		"x.exe", "Other/x", "Elucetic Forensics", "Elucetic Forensics/.env", "Elucetic Forensics/data/elucetic.db",
		"Elucetic Forensics/evidence-store/x.raw", "ELUCETIC FORENSICS/DATA/x", "Elucetic Forensics/evidence-inbox/README.txt",
		"Elucetic Home/settings.json", "ELUCETIC OFFENSE/.ENV", "Elucetic Home/updates/last.json", "Elucetic Home/logs/elucetic.log", "Elucetic Console/console-logs/a.log",
		"Elucetic Collect/Elucetic-Collections/PC/memory.raw", "Elucetic Vault/vault/elucetic.vault", "elucetic vault/VAULT/elucetic.vault.bak", "Elucetic Offense/.git/config", "Elucetic Offense/x./y", "Elucetic Offense/a:b",
		"Elucetic Offense/data/elucetic.db", strings.Repeat("a/", 130)} {
		if SafeReleasePath(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestVerifyManifest(t *testing.T) {
	pub, priv := keypair(t)
	r := makeRelease(t, "1.3.0", baseFiles("1.3.0"), priv, nil)
	if _, err := VerifyManifest(r.manifest, r.sig, pub); err != nil {
		t.Fatal(err)
	}
	// One changed byte in the manifest breaks the signature.
	tampered := bytes.Replace(r.manifest, []byte("Something better"), []byte("Something worse!"), 1)
	if _, err := VerifyManifest(tampered, r.sig, pub); err == nil || !strings.Contains(err.Error(), "isn't signed") {
		t.Fatalf("tampered manifest: %v", err)
	}
	// Another key's signature is refused.
	_, other := keypair(t)
	r2 := makeRelease(t, "1.3.0", baseFiles("1.3.0"), other, nil)
	if _, err := VerifyManifest(r2.manifest, r2.sig, pub); err == nil {
		t.Fatal("a release signed by another key was accepted")
	}
	if _, err := VerifyManifest(r.manifest, []byte("garbage"), pub); err == nil {
		t.Fatal("garbage signature accepted")
	}
	// Even correctly signed, a manifest may not reach outside the program files.
	for name, edit := range map[string]func(*Manifest){
		"data path": func(m *Manifest) {
			m.Files = append(m.Files, ManifestFile{Path: "Elucetic Forensics/data/elucetic.db", SHA256: strings.Repeat("a", 64)})
		},
		"remove data": func(m *Manifest) { m.Remove = []string{"Elucetic Forensics/.env"} },
		"escape": func(m *Manifest) {
			m.Files = append(m.Files, ManifestFile{Path: "../x", SHA256: strings.Repeat("a", 64)})
		},
		"no exe": func(m *Manifest) {
			var keep []ManifestFile
			for _, f := range m.Files {
				if f.Path != "Elucetic.exe" {
					keep = append(keep, f)
				}
			}
			m.Files = keep
		},
		"bad zip":   func(m *Manifest) { m.Zip.Name = "evil.zip" },
		"duplicate": func(m *Manifest) { m.Files = append(m.Files, m.Files[0]) },
		"format":    func(m *Manifest) { m.Format = 2 },
	} {
		r := makeRelease(t, "1.3.0", baseFiles("1.3.0"), priv, edit)
		if _, err := VerifyManifest(r.manifest, r.sig, pub); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func writeTemp(t *testing.T, b []byte) string {
	p := filepath.Join(t.TempDir(), "elucetic-1.3.0.zip")
	os.WriteFile(p, b, 0o644)
	return p
}

func TestCheckZip(t *testing.T) {
	pub, priv := keypair(t)
	r := makeRelease(t, "1.3.0", baseFiles("1.3.0"), priv, nil)
	m, _ := VerifyManifest(r.manifest, r.sig, pub)
	if err := CheckZip(writeTemp(t, r.zip), m); err != nil {
		t.Fatal(err)
	}
	if err := CheckZip(writeTemp(t, append(append([]byte{}, r.zip...), 0)), m); err == nil {
		t.Fatal("a changed zip was accepted")
	}
	// A zip with an extra file, re-hashed into an otherwise honest manifest, is still refused.
	files := baseFiles("1.3.0")
	files["Elucetic Forensics/extra.py"] = "x"
	other := makeRelease(t, "1.3.0", files, priv, nil)
	m2 := *m
	m2.Zip.Size, m2.Zip.SHA256 = int64(len(other.zip)), sum(other.zip)
	if err := CheckZip(writeTemp(t, other.zip), &m2); err == nil || !strings.Contains(err.Error(), "doesn't list") {
		t.Fatalf("extra file: %v", err)
	}
}

func fakeInstall(t *testing.T) string {
	root := t.TempDir()
	put := func(p, s string) {
		f := filepath.Join(root, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(f), 0o755)
		os.WriteFile(f, []byte(s), 0o644)
	}
	for p, s := range baseFiles("1.2.0") {
		put(p, s)
	}
	put("Elucetic Forensics/old.py", "gone in 1.3.0")
	put("Elucetic Forensics/.env", "ELUCETIC_EXTERNAL_EVIDENCE=E:/x")
	put("Elucetic Forensics/data/elucetic.db", "CASES")
	put("Elucetic Forensics/evidence-store/a/memory.raw", "EVIDENCE")
	put("Elucetic Home/settings.json", `{"check_updates":true}`)
	return root
}

func read(t *testing.T, root, p string) string {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

func TestApplyAndRestore(t *testing.T) {
	pub, priv := keypair(t)
	files := baseFiles("1.3.0")
	files["Elucetic Forensics/new.py"] = "new in 1.3.0"
	r := makeRelease(t, "1.3.0", files, priv, func(m *Manifest) { m.Remove = []string{"Elucetic Forensics/old.py"} })
	m, err := VerifyManifest(r.manifest, r.sig, pub)
	if err != nil {
		t.Fatal(err)
	}
	root := fakeInstall(t)
	zp := writeTemp(t, r.zip)
	if err := CheckZip(zp, m); err != nil {
		t.Fatal(err)
	}
	rec, err := ApplyUpdate(root, zp, m, "1.2.0", filepath.Join(root, "Elucetic Home", "updates", "backup-1.2.0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if read(t, root, "Elucetic.exe") != "MZ launcher 1.3.0" || read(t, root, "Elucetic Home/VERSION") != "1.3.0\n" ||
		read(t, root, "Elucetic Forensics/new.py") != "new in 1.3.0" || read(t, root, "Elucetic Forensics/old.py") != "<missing>" {
		t.Fatal("update not applied")
	}
	for p, want := range map[string]string{"Elucetic Forensics/.env": "ELUCETIC_EXTERNAL_EVIDENCE=E:/x", "Elucetic Forensics/data/elucetic.db": "CASES",
		"Elucetic Forensics/evidence-store/a/memory.raw": "EVIDENCE", "Elucetic Home/settings.json": `{"check_updates":true}`} {
		if read(t, root, p) != want {
			t.Fatalf("%s was touched", p)
		}
	}
	if rec.From != "1.2.0" || rec.To != "1.3.0" || len(rec.Added) != 1 || rec.Added[0] != "Elucetic Forensics/new.py" {
		t.Fatalf("record: %+v", rec)
	}
	if err := RestoreBackup(root, rec); err != nil {
		t.Fatal(err)
	}
	if read(t, root, "Elucetic.exe") != "MZ launcher 1.2.0" || read(t, root, "Elucetic Home/VERSION") != "1.2.0\n" ||
		read(t, root, "Elucetic Forensics/new.py") != "<missing>" || read(t, root, "Elucetic Forensics/old.py") != "gone in 1.3.0" {
		t.Fatal("restore incomplete")
	}
	if read(t, root, "Elucetic Forensics/data/elucetic.db") != "CASES" {
		t.Fatal("restore touched data")
	}
}

func TestApplyPutsBackOnFailure(t *testing.T) {
	pub, priv := keypair(t)
	r := makeRelease(t, "1.3.0", baseFiles("1.3.0"), priv, nil)
	m, _ := VerifyManifest(r.manifest, r.sig, pub)
	root := fakeInstall(t)
	// A file where a folder must be makes the install fail half way (after
	// Elucetic Forensics and Elucetic Home/VERSION were already replaced).
	os.RemoveAll(filepath.Join(root, "Elucetic Home", "site"))
	os.WriteFile(filepath.Join(root, "Elucetic Home", "site"), []byte("in the way"), 0o644)
	if _, err := ApplyUpdate(root, writeTemp(t, r.zip), m, "1.2.0", filepath.Join(root, "Elucetic Home", "updates", "backup-1.2.0"), nil); err == nil {
		t.Fatal("expected a failure")
	}
	if read(t, root, "Elucetic.exe") != "MZ launcher 1.2.0" || read(t, root, "Elucetic Home/VERSION") != "1.2.0\n" ||
		read(t, root, "Elucetic Forensics/elucetic/api.py") != "print('1.2.0')" || read(t, root, "Elucetic Forensics/data/elucetic.db") != "CASES" {
		t.Fatal("a failed install must leave the previous version in place")
	}
}

// fakeGitHub serves a release the way GitHub's API and downloads do.
func fakeGitHub(t *testing.T, tag string, r release, mutate func(map[string][]byte)) (*httptest.Server, *int) {
	assets := map[string][]byte{"elucetic-" + strings.TrimPrefix(tag, "v") + ".zip": r.zip,
		"elucetic-" + strings.TrimPrefix(tag, "v") + ".json": r.manifest, "elucetic-" + strings.TrimPrefix(tag, "v") + ".json.sig": r.sig}
	if mutate != nil {
		mutate(assets)
	}
	hits := new(int)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		*hits++
		if q.Header.Get("User-Agent") == "" {
			http.Error(w, "GitHub needs a User-Agent", 403)
			return
		}
		if q.URL.Path == "/repos/Sevdevs/Elucetic/releases/latest" {
			if tag == "" {
				http.NotFound(w, q)
				return
			}
			var list []map[string]any
			for n, b := range assets {
				list = append(list, map[string]any{"name": n, "size": len(b), "browser_download_url": srv.URL + "/dl/" + n})
			}
			json.NewEncoder(w).Encode(map[string]any{"tag_name": tag, "html_url": srv.URL + "/rel", "assets": list})
			return
		}
		if b, ok := assets[strings.TrimPrefix(q.URL.Path, "/dl/")]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, q)
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func testUpdater(srv *httptest.Server, pub ed25519.PublicKey, current string) *Updater {
	u := NewUpdater(current)
	u.API, u.PubKey, u.AllowHTTP, u.Hosts = srv.URL, pub, true, []string{"127.0.0.1"}
	return u
}

func TestLatestAndDownload(t *testing.T) {
	pub, priv := keypair(t)
	r := makeRelease(t, "1.3.0", baseFiles("1.3.0"), priv, nil)
	srv, _ := fakeGitHub(t, "v1.3.0", r, nil)
	u := testUpdater(srv, pub, "1.2.0")
	a, err := u.Latest(context.Background())
	if err != nil || a == nil || a.Version != "1.3.0" || a.Notes != "- Something better" {
		t.Fatalf("latest: %+v %v", a, err)
	}
	var seen int64
	zp, err := u.Download(context.Background(), a, t.TempDir(), func(done, total int64) { seen = done })
	if err != nil || seen != int64(len(r.zip)) {
		t.Fatalf("download: %v %d", err, seen)
	}
	if err := CheckZip(zp, a.Manifest); err != nil {
		t.Fatal(err)
	}
	// Up to date, or newer than the release: nothing offered.
	for _, cur := range []string{"1.3.0", "1.4.0"} {
		if a, err := testUpdater(srv, pub, cur).Latest(context.Background()); a != nil || err != nil {
			t.Fatalf("current %s: %+v %v", cur, a, err)
		}
	}
	// No release published yet: quietly nothing.
	empty, _ := fakeGitHub(t, "", r, nil)
	if a, err := testUpdater(empty, pub, "1.2.0").Latest(context.Background()); a != nil || err != nil {
		t.Fatalf("no release: %+v %v", a, err)
	}
}

func TestLatestRefusesUnsafeReleases(t *testing.T) {
	pub, priv := keypair(t)
	r := makeRelease(t, "1.3.0", baseFiles("1.3.0"), priv, nil)
	_, other := keypair(t)
	forged := makeRelease(t, "1.3.0", baseFiles("1.3.0"), other, nil)
	cases := map[string]func(map[string][]byte){
		"wrong key": func(a map[string][]byte) {
			a["elucetic-1.3.0.json.sig"] = forged.sig
			a["elucetic-1.3.0.json"] = forged.manifest
		},
		"no sig": func(a map[string][]byte) { delete(a, "elucetic-1.3.0.json.sig") },
		"edited json": func(a map[string][]byte) {
			a["elucetic-1.3.0.json"] = bytes.Replace(r.manifest, []byte("better"), []byte("BETTER"), 1)
		},
	}
	for name, mut := range cases {
		srv, _ := fakeGitHub(t, "v1.3.0", r, mut)
		if a, err := testUpdater(srv, pub, "1.2.0").Latest(context.Background()); err == nil || a != nil {
			t.Errorf("%s: offered %+v", name, a)
		}
	}
	// A tag that doesn't match the signed version (an old manifest re-used under a new tag).
	srv, _ := fakeGitHub(t, "v1.4.0", r, func(a map[string][]byte) {
		a["elucetic-1.4.0.json"], a["elucetic-1.4.0.json.sig"], a["elucetic-1.4.0.zip"] = r.manifest, r.sig, r.zip
	})
	if a, err := testUpdater(srv, pub, "1.2.0").Latest(context.Background()); err == nil || a != nil {
		t.Fatalf("mismatched tag: %+v %v", a, err)
	}
	// A download altered in transit is refused.
	srv2, _ := fakeGitHub(t, "v1.3.0", r, func(a map[string][]byte) {
		z := append([]byte{}, r.zip...)
		z[len(z)/2] ^= 0xff
		a["elucetic-1.3.0.zip"] = z
	})
	u := testUpdater(srv2, pub, "1.2.0")
	a, err := u.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.Download(context.Background(), a, t.TempDir(), nil); err == nil {
		t.Fatal("an altered download was accepted")
	}
	// Downloads only from the allowed hosts, over HTTPS.
	real := NewUpdater("1.2.0")
	a.ZipURL = "https://evil.example/elucetic-1.3.0.zip"
	if _, err := real.Download(context.Background(), a, t.TempDir(), nil); err == nil {
		t.Fatal("download from another host allowed")
	}
	a.ZipURL = "http://github.com/x.zip"
	if _, err := real.Download(context.Background(), a, t.TempDir(), nil); err == nil {
		t.Fatal("plain HTTP allowed")
	}
}

func TestSettingsOffer(t *testing.T) {
	now := time.Now()
	s := Settings{CheckUpdates: true}
	if !s.ShouldOffer("1.3.0", now) || s.ShouldOffer("", now) {
		t.Fatal("basic offer")
	}
	s.Skipped = "1.3.0"
	if s.ShouldOffer("1.3.0", now) || !s.ShouldOffer("1.3.1", now) {
		t.Fatal("skip applies to that version only")
	}
	s.RemindAfter = now.Add(time.Hour).Format(time.RFC3339)
	if s.ShouldOffer("1.3.1", now) || !s.ShouldOffer("1.3.1", now.Add(2*time.Hour)) {
		t.Fatal("remind later")
	}
	p := filepath.Join(t.TempDir(), "settings.json")
	if LoadSettings(p).CheckUpdates != true {
		t.Fatal("checks are on by default")
	}
	SaveSettings(p, Settings{CheckUpdates: false, Skipped: "1.3.0"})
	if got := LoadSettings(p); got.CheckUpdates || got.Skipped != "1.3.0" {
		t.Fatalf("saved: %+v", got)
	}
}

func TestUpdateEndpoints(t *testing.T) {
	ag, _, srv := newTestAgent(t)
	installed := make(chan string, 1)
	avail := &Available{Version: "1.3.0", Notes: "- new"}
	ag.ops.CheckUpdate = func(ctx context.Context) (*Available, error) { return avail, nil }
	ag.ops.InstallUpdate = func(ag *Agent, a *Available) error { installed <- a.Version; return errors.New("disk full") }
	if code, m := call(t, srv, "POST", "/api/update/check", "", tok(ag)); code != 200 || m["ok"] != true {
		t.Fatalf("check: %d %v", code, m)
	}
	st := ag.state()["update"].(map[string]any)
	if st["latest"].(*Available).Version != "1.3.0" || st["offer"] != true {
		t.Fatalf("state: %v", st)
	}
	call(t, srv, "POST", "/api/update/later", "", tok(ag))
	if ag.state()["update"].(map[string]any)["offer"] != false {
		t.Fatal("later should hide the offer")
	}
	ag.changeSettings(func(s *Settings) { s.RemindAfter = "" })
	call(t, srv, "POST", "/api/update/skip", `{"version":"1.3.0"}`, tok(ag))
	if ag.state()["update"].(map[string]any)["offer"] != false || LoadSettings(ag.settingsPath).Skipped != "1.3.0" {
		t.Fatal("skip should hide and persist")
	}
	if code, _ := call(t, srv, "POST", "/api/update/install", `{"version":"1.3.0"}`, tok(ag)); code != 409 {
		t.Fatal("no installing while Elucetic is still starting")
	}
	ag.SetPhase("running")
	if code, _ := call(t, srv, "POST", "/api/update/install", `{"version":"9.9.9"}`, tok(ag)); code != 409 {
		t.Fatal("only the offered version can be installed")
	}
	if code, m := call(t, srv, "POST", "/api/update/install", `{"version":"1.3.0"}`, tok(ag)); code != 202 {
		t.Fatalf("install: %d %v", code, m)
	}
	if v := <-installed; v != "1.3.0" {
		t.Fatal(v)
	}
	for i := 0; i < 50 && ag.state()["update"].(map[string]any)["progress"].(updateState).Stage != "failed"; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if p := ag.state()["update"].(map[string]any)["progress"].(updateState); p.Stage != "failed" || p.Error != "disk full" {
		t.Fatalf("failure shown: %+v", p)
	}
	if code, _ := call(t, srv, "POST", "/api/update/restore", "", tok(ag)); code != 409 {
		t.Fatal("nothing to restore")
	}
	call(t, srv, "POST", "/api/update/settings", `{"check_updates":false}`, tok(ag))
	if LoadSettings(ag.settingsPath).CheckUpdates {
		t.Fatal("turning checks off should persist")
	}
	if code, _ := call(t, srv, "POST", "/api/update/install", `{"version":"1.3.0"}`, nil); code != 403 {
		t.Fatal("needs the token")
	}
}
