package main

// ELUCETIC_RELEASE=<folder> go test -run TestReleaseFiles . checks a release
// before it is published, with the same code and the same built-in key that
// Elucetic uses before installing an update.

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestReleaseFiles(t *testing.T) {
	dir := os.Getenv("ELUCETIC_RELEASE")
	if dir == "" {
		t.Skip("set ELUCETIC_RELEASE=<folder with elucetic-<version>.zip, .json and .json.sig>")
	}
	mans, _ := filepath.Glob(filepath.Join(dir, "elucetic-*.json"))
	if old, _ := filepath.Glob(filepath.Join(dir, "elucetic-*.json")); len(mans) == 0 {
		mans = old
	}
	if len(mans) != 1 {
		t.Fatalf("expected one elucetic-<version>.json in %s, found %d", dir, len(mans))
	}
	raw, err := os.ReadFile(mans[0])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(mans[0] + ".sig")
	if err != nil {
		t.Fatal("not signed yet: ", err)
	}
	pub := releasePublicKey()
	if k := os.Getenv("ELUCETIC_RELEASE_PUB"); k != "" { // only for trying the release tools with a throwaway key
		b, _ := base64.StdEncoding.DecodeString(k)
		pub = ed25519.PublicKey(b)
		t.Log("checking against a throwaway key, not the Elucetic release key")
	}
	m, err := VerifyManifest(raw, sig, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckZip(filepath.Join(dir, m.Zip.Name), m); err != nil {
		t.Fatal(err)
	}
	if root := os.Getenv("ELUCETIC_RELEASE_TRY"); root != "" {
		tryInstall(t, root, filepath.Join(dir, m.Zip.Name), m)
	}
	t.Logf("Elucetic %s: signature good, %d files, zip %d bytes matches", m.Version, len(m.Files), m.Zip.Size)
}

// tryInstall installs the release into a copy of an Elucetic Platform folder,
// checks every file, then goes back and checks the old files are back.
func tryInstall(t *testing.T, root, zip string, m *Manifest) {
	before := map[string][]byte{}
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(root, p)
			before[filepath.ToSlash(rel)] = b
		}
		return nil
	})
	rec, err := ApplyUpdate(root, zip, m, "old", filepath.Join(t.TempDir(), "backup"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range m.Files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
		if err != nil || sum(b) != f.SHA256 {
			t.Fatalf("%s not installed correctly", f.Path)
		}
	}
	listed := map[string]bool{}
	for _, f := range m.Files {
		listed[f.Path] = true
	}
	for p, b := range before {
		if listed[p] {
			continue
		}
		now, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if contains(m.Remove, p) {
			if err == nil {
				t.Fatalf("%s should have been removed", p)
			}
			continue
		}
		if err != nil || string(now) != string(b) {
			t.Fatalf("%s is not part of the release but was changed", p)
		}
	}
	if err := RestoreBackup(root, rec); err != nil {
		t.Fatal(err)
	}
	after := 0
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			after++
			rel, _ := filepath.Rel(root, p)
			if b, ok := before[filepath.ToSlash(rel)]; !ok || string(b) != mustRead(p) {
				t.Errorf("after going back, %s differs from before", rel)
			}
		}
		return nil
	})
	if after != len(before) {
		t.Fatalf("after going back there are %d files, before there were %d", after, len(before))
	}
	t.Logf("installed into %s and went back: %d files checked", root, len(before))
}

func mustRead(p string) string { b, _ := os.ReadFile(p); return string(b) }
