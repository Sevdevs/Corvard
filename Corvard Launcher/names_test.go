package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newNameFiles(version string) map[string]string {
	return map[string]string{
		"Corvard.exe":                          "MZ launcher " + version,
		"Corvard Home/VERSION":                 version + "\n",
		"Corvard Home/wodan-app.json":          `{"id":"home","role":"home","name":"Corvard Home"}`,
		"Corvard Home/site/index.html":         "<p>home " + version + "</p>",
		"Corvard Forensics/wodan/api.py":       "print('" + version + "')",
		"Corvard Forensics/docker-compose.yml": "name: wodan-forensics",
		"Corvard Vault/CorvardVault.exe":       "MZ vault " + version,
	}
}

// oldInstall is a platform folder with the old names and someone's data in it.
func oldInstall(t *testing.T) (root string, data map[string]string) {
	root = t.TempDir()
	data = map[string]string{ // path without the brand -> contents
		"Forensics/.env": "WODAN_DB_PASSWORD=x", "Forensics/evidence-inbox/PC1/memory.raw": "EVIDENCE",
		"Forensics/evidence-store/a/disk.e01": "STORE", "Forensics/my own notes.txt": "MINE",
		"Vault/vault/wodan.vault": "SECRETS", "Vault/vault/wodan.vault.bak": "SECRETS-OLD",
		"Collect/Wodan-Collections/PC1/collection.json": "{}", "Home/settings.json": `{"check_updates":false}`,
	}
	for p, c := range data {
		writeAt(t, root, "Wodan "+p, c)
	}
	for p, c := range map[string]string{
		"Wodan.exe": "MZ launcher 1.6.0", "README.md": "old", "Wodan Home/VERSION": "1.6.0\n", "Wodan Home/wodan-app.json": `{"id":"home"}`,
		"Wodan Home/site/index.html": "<p>home 1.6.0</p>", "Wodan Home/logs/wodan.log": "log", "Wodan Forensics/wodan/api.py": "print('1.6.0')",
		"Wodan Forensics/wodan/gone.py": "gone", "Wodan Vault/WodanVault.exe": "MZ vault 1.6.0", "Wodan Collect/WodanCollect.exe": "MZ collect",
	} {
		writeAt(t, root, p, c)
	}
	return
}

func writeAt(t *testing.T, root, p, c string) {
	t.Helper()
	f := filepath.Join(root, filepath.FromSlash(p))
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(c), 0o644); err != nil {
		t.Fatal(err)
	}
}

func snapshot(root string) map[string]string {
	out := map[string]string{}
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(root, p)
			if r := filepath.ToSlash(rel); !strings.HasPrefix(r, "Wodan Home/updates/") {
				out[r] = string(b)
			}
		}
		return nil
	})
	return out
}

func same(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	for p, c := range want {
		if got[p] != c {
			t.Errorf("%s: %s is %q, want %q", what, p, got[p], c)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("%s: unexpected %s", what, p)
		}
	}
}

var oldPrograms = []string{"Wodan.exe", "Wodan Home/VERSION", "Wodan Home/wodan-app.json", "Wodan Home/site/index.html",
	"Wodan Forensics/wodan/api.py", "Wodan Forensics/wodan/gone.py", "Wodan Vault/WodanVault.exe", "Wodan Collect/WodanCollect.exe"}

func newNameRelease(t *testing.T) (*Manifest, string) {
	pub, priv := keypair(t)
	files := newNameFiles("2.0.0")
	files["Corvard Collect/CorvardCollect.exe"] = "MZ collect 2"
	r := makeRelease(t, "2.0.0", files, priv, func(m *Manifest) { m.Zip.Name = "corvard-2.0.0.zip"; m.Remove = oldPrograms })
	m, err := VerifyManifest(r.manifest, r.sig, pub)
	if err != nil {
		t.Fatal(err)
	}
	zp := writeTemp(t, r.zip)
	if err := CheckZip(zp, m); err != nil {
		t.Fatal(err)
	}
	return m, zp
}

func TestUpdateToNewNamesKeepsData(t *testing.T) {
	root, data := oldInstall(t)
	before := snapshot(root)
	m, zp := newNameRelease(t)
	if mainExe(root) != "Wodan.exe" || filepath.Base(homeDir(root)) != "Wodan Home" {
		t.Fatal("old names not recognised")
	}
	rec, err := ApplyUpdate(root, zp, m, "1.6.0", filepath.Join(root, "Wodan Home", "updates", "backup-1.6.0"))
	if err != nil {
		t.Fatal(err)
	}
	after := snapshot(root)
	for p, c := range data {
		if after["Corvard "+p] != c {
			t.Errorf("%s was not carried over: %q", p, after["Corvard "+p])
		}
	}
	for p := range after {
		if strings.HasPrefix(p, "Wodan") && p != "Wodan Home/logs/wodan.log" {
			t.Errorf("left under the old name: %s", p)
		}
		if strings.Contains(p, "gone.py") || strings.HasSuffix(p, "/WodanVault.exe") || strings.HasSuffix(p, "/WodanCollect.exe") {
			t.Errorf("old program file still there: %s", p)
		}
	}
	if mainExe(root) != "Corvard.exe" || filepath.Base(homeDir(root)) != "Corvard Home" {
		t.Fatal("new names not recognised")
	}
	// The record survives a restart, and going back also keeps evidence added since.
	last := filepath.Join(homeDir(root), "updates", "last.json")
	if err := SaveRecord(last, rec); err != nil {
		t.Fatal(err)
	}
	rec = LoadRecord(last)
	TidyOldHome(root, rec)
	if _, err := os.Stat(rec.Backup); err != nil {
		t.Fatal("the backup needed for going back was tidied away")
	}
	writeAt(t, root, "Corvard Forensics/evidence-inbox/PC2/memory.raw", "NEW EVIDENCE")
	if err := RestoreBackup(root, rec); err != nil {
		t.Fatal(err)
	}
	before["Wodan Forensics/evidence-inbox/PC2/memory.raw"] = "NEW EVIDENCE"
	got := snapshot(root)
	delete(got, "Corvard Home/updates/last.json")
	same(t, "after going back", got, before)
	if mainExe(root) != "Wodan.exe" || filepath.Base(homeDir(root)) != "Wodan Home" {
		t.Fatal("not back to the old names")
	}
}

// Whatever goes wrong part-way, everything is as it was.
func TestFailedMoveChangesNothing(t *testing.T) {
	defer func(n int) { moveTries = n }(moveTries)
	moveTries = 1
	breakIt := map[string]func(root string){
		"new folder already there": func(root string) { writeAt(t, root, "Corvard Vault/vault/wodan.vault", "OTHER") },
		"home file in the way":     func(root string) { writeAt(t, root, "Corvard Home/settings.json", "OTHER") },
		"write fails":              func(root string) { writeAt(t, root, "Wodan Home/site", "in the way") },
	}
	for name, brk := range breakIt {
		root, _ := oldInstall(t)
		if name == "write fails" {
			os.RemoveAll(filepath.Join(root, "Wodan Home", "site"))
		}
		brk(root)
		before := snapshot(root)
		m, zp := newNameRelease(t)
		if _, err := ApplyUpdate(root, zp, m, "1.6.0", filepath.Join(root, "Wodan Home", "updates", "backup-1.6.0")); err == nil {
			t.Fatalf("%s: installed anyway", name)
		}
		same(t, name, snapshot(root), before)
	}
}

func TestNamesInReleases(t *testing.T) {
	pub, priv := keypair(t)
	mixed := newNameFiles("2.0.0")
	mixed["Wodan Vault/x"] = "x"
	r := makeRelease(t, "2.0.0", mixed, priv, func(m *Manifest) { m.Zip.Name = "corvard-2.0.0.zip" })
	if _, err := VerifyManifest(r.manifest, r.sig, pub); err == nil || !strings.Contains(err.Error(), "mixes") {
		t.Fatalf("mixed names accepted: %v", err)
	}
	for _, p := range protectedPrefixes {
		if SafeReleasePath(strings.TrimSuffix(p, "/")) == nil {
			t.Errorf("%s isn't protected", p)
		}
	}
	for _, bad := range []string{"Corvard Forensics/data/wodan.db", "corvard vault/VAULT/x", "Corvard Forensics/.env", "Corvard Home/settings.json",
		"Corvard Collect/Corvard-Collections/x", "Corvard Collect/Wodan-Collections/x", "Corvard", "Corvard Home"} {
		if SafeReleasePath(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// Found on GitHub under the new file names.
	files := newNameFiles("2.0.0")
	r = makeRelease(t, "2.0.0", files, priv, func(m *Manifest) { m.Zip.Name = "corvard-2.0.0.zip" })
	srv, _ := fakeGitHub(t, "v2.0.0", r, func(a map[string][]byte) {
		for _, x := range []string{".zip", ".json", ".json.sig"} {
			a["corvard-2.0.0"+x] = a["wodan-2.0.0"+x]
			delete(a, "wodan-2.0.0"+x)
		}
	})
	a, err := testUpdater(srv, pub, "1.6.0").Latest(context.Background())
	if err != nil || a == nil || a.Version != "2.0.0" {
		t.Fatalf("corvard-named release: %+v %v", a, err)
	}
}

func TestTidyOldHome(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, "Corvard Home/wodan-app.json", "{}")
	writeAt(t, root, "Wodan Home/updates/backup-1.6.0/x", "x")
	writeAt(t, root, "Wodan Home/logs/wodan.log", "log")
	TidyOldHome(root, &UpdateRecord{Backup: filepath.Join(root, "Corvard Home", "updates", "backup-2.0.0")})
	if dirExists(filepath.Join(root, "Wodan Home")) || read(t, root, "Corvard Home/logs/before-corvard/wodan.log") != "log" {
		t.Fatal("old Home not tidied")
	}
}

func TestFollowRename(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, "Corvard Collect/Wodan-Collections/x", "x")
	want := filepath.Join(root, "Corvard Collect", "Wodan-Collections")
	if got := followRename(filepath.Join(root, "Wodan Collect", "Wodan-Collections")); got != want {
		t.Fatalf("got %q", got)
	}
	if followRename(want) != want || followRename(filepath.Join(root, "nope")) != "" {
		t.Fatal("wrong answer for a folder that exists, or doesn't")
	}
}

func TestDataLeftInOldFoldersIsReported(t *testing.T) {
	root := t.TempDir()
	mkApp(t, root, "Corvard Home", `{"id":"home","role":"home","name":"Corvard Home","url":"u","health":"h"}`, "2.0.0", true)
	writeAt(t, root, "Corvard Home/site/index.html", "x")
	writeAt(t, root, "Wodan Forensics/evidence-inbox/README.txt", "only the read-me")
	if _, _, problems, _ := discover(root); len(problems) != 0 {
		t.Fatalf("nothing is left behind, but: %v", problems)
	}
	writeAt(t, root, "Wodan Forensics/evidence-inbox/PC1/memory.raw", "x")
	writeAt(t, root, "Wodan Vault/vault/wodan.vault", "x")
	if _, _, problems, _ := discover(root); len(problems) != 2 || !strings.Contains(strings.Join(problems, " "), "Wodan Vault") {
		t.Fatalf("problems: %v", problems)
	}
}
