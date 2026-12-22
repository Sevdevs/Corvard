package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

// Going back to the version from before 2.0: the folders get their old names
// again, with whatever was added since.
func TestGoingBackRestoresOldFolders(t *testing.T) {
	root := t.TempDir()
	old := oldBrand + " "
	backup := filepath.Join(root, old+"Home", "updates", "backup-1.6.0")
	writeAt(t, root, "Corvard.exe", "2")
	writeAt(t, root, "Corvard Forensics/corvard/api.py", "2")
	writeAt(t, root, "Corvard Forensics/evidence-inbox/PC2/memory.raw", "EVIDENCE")
	writeAt(t, root, "Corvard Home/VERSION", "2.0.0")
	writeAt(t, backup, oldBrand+".exe", "1")
	writeAt(t, backup, "Corvard Home/VERSION", "1.6.0")
	rec := &UpdateRecord{From: "1.6.0", To: "2.0.0", Backup: backup, Added: []string{"Corvard.exe", "Corvard Forensics/corvard/api.py"},
		Existed: []string{oldBrand + ".exe", "Corvard Home/VERSION"},
		Moved:   []Move{{old + "Forensics", "Corvard Forensics"}, {old + "Home/VERSION", "Corvard Home/VERSION"}}}
	if mainExe(root) != "Corvard.exe" || homeDir(root) != filepath.Join(root, "Corvard Home") {
		t.Fatal("today's names not used")
	}
	TidyOldHome(root, rec)
	if err := RestoreBackup(root, rec); err != nil {
		t.Fatal(err)
	}
	if read(t, root, old+"Forensics/evidence-inbox/PC2/memory.raw") != "EVIDENCE" || read(t, root, old+"Home/VERSION") != "1.6.0" ||
		read(t, root, oldBrand+".exe") != "1" || mainExe(root) != oldBrand+".exe" || homeDir(root) != filepath.Join(root, old+"Home") {
		t.Fatal("not back as it was")
	}
}

func TestTidyOldHome(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, "Corvard Home/VERSION", "2.0.0")
	writeAt(t, root, oldBrand+" Home/updates/backup-1.6.0/x", "x")
	writeAt(t, root, oldBrand+" Home/logs/x.log", "log")
	TidyOldHome(root, &UpdateRecord{Backup: filepath.Join(root, "Corvard Home", "updates", "backup-2.0.0")})
	if dirExists(filepath.Join(root, oldBrand+" Home")) || read(t, root, "Corvard Home/logs/before-corvard/x.log") != "log" {
		t.Fatal("old Home not tidied")
	}
}

func TestFollowRename(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, "Corvard Collect/Evidence/x", "x")
	want := filepath.Join(root, "Corvard Collect", "Evidence")
	if got := followRename(filepath.Join(root, oldBrand+" Collect", "Evidence")); got != want {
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
	writeAt(t, root, oldBrand+" Forensics/evidence-inbox/README.txt", "only the read-me")
	if _, _, problems, _ := discover(root); len(problems) != 0 {
		t.Fatalf("nothing is left behind, but: %v", problems)
	}
	writeAt(t, root, oldBrand+" Forensics/evidence-inbox/PC1/memory.raw", "x")
	writeAt(t, root, oldBrand+" Vault/vault/x.vault", "x")
	if _, _, problems, _ := discover(root); len(problems) != 2 || !strings.Contains(strings.Join(problems, " "), oldBrand+" Vault") {
		t.Fatalf("problems: %v", problems)
	}
}

func TestAdoptOldData(t *testing.T) {
	name := strings.ToLower(oldBrand)
	run := func(id, env, volumes, running string, fail string) (App, string, []string, error) {
		a := App{ID: id, dir: t.TempDir()}
		if env != "" {
			writeAt(t, a.dir, ".env", env)
		}
		var calls []string
		err := adoptOldData(a, func(args ...string) (string, error) {
			c := strings.Join(args, " ")
			calls = append(calls, c)
			if fail != "" && strings.HasPrefix(c, fail) {
				return "daemon error", errors.New("exit status 1")
			}
			if args[0] == "volume" {
				return volumes, nil
			}
			return running, nil
		})
		b, _ := os.ReadFile(filepath.Join(a.dir, ".env"))
		return a, string(b), calls, err
	}
	// Fresh install: nothing is written.
	if _, env, _, err := run("forensics", "", "other_pg\ncorvard-forensics_corvard-pg\n", "", ""); err != nil || env != "" {
		t.Fatalf("fresh: %v %q", err, env)
	}
	// Earlier data: used, with the earlier settings; the old containers go first.
	vols := name + "-forensics_" + name + "-pg\n" + name + "_" + name + "-pg\n"
	up := strings.ToUpper(oldBrand)
	a, env, calls, err := run("forensics", up+"_DB_PASSWORD='s3 cr$t'\r\n"+up+"_EXTERNAL_EVIDENCE=E:/x", vols, "abc123\n", "")
	if err != nil {
		t.Fatal(err)
	}
	got := readDotEnv(filepath.Join(a.dir, ".env"))
	if got["CORVARD_STORE"] != name+"-forensics_"+name || got["CORVARD_DB_NAME"] != name || got["CORVARD_DB_PASSWORD"] != "s3 cr$t" ||
		got["CORVARD_EXTERNAL_EVIDENCE"] != "E:/x" || got[up+"_DB_PASSWORD"] != "s3 cr$t" {
		t.Fatalf("settings: %s", env)
	}
	if calls[len(calls)-1] != "compose -p "+name+"-forensics down" {
		t.Fatalf("calls: %v", calls)
	}
	// Once only.
	if err := adoptOldData(a, func(args ...string) (string, error) {
		if args[0] == "volume" {
			return vols, nil
		}
		return "", nil
	}); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(a.dir, ".env")); string(again) != env {
		t.Fatalf("written twice: %s", again)
	}
	a, _, _, _ = run("offense", "", vols, "", "")
	if got := readDotEnv(filepath.Join(a.dir, ".env")); got["CORVARD_STORE"] != name+"_"+name || got["CORVARD_DB_PASSWORD"] != name {
		t.Fatalf("offense: %v", got)
	}
	// Unclear: don't start on empty storage.
	for _, fail := range []string{"volume", "ps", "compose"} {
		if _, env, _, err := run("offense", "", vols, "abc", fail); err == nil || env != "" {
			t.Fatalf("%s failed, but: %v %q", fail, err, env)
		}
	}
}
