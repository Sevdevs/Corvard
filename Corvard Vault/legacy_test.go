package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A vault from before 2.0 (testdata, with a made-up password) opens where it
// is, and gets today's label when its master password changes.
func TestVaultFromBeforeTheRenameOpens(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "before-2.0.golden"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if got := vaultPath(dir); filepath.Base(got) != vaultFile {
		t.Fatalf("new vault: %s", got)
	}
	if err := os.WriteFile(filepath.Join(dir, oldVaultFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	p := vaultPath(dir)
	if filepath.Base(p) != oldVaultFile {
		t.Fatalf("existing vault not used: %s", p)
	}
	label := func(want string) {
		t.Helper()
		if h, err := readHeader(p); err != nil || h.App != want {
			t.Fatalf("label %q %v", h.App, err)
		}
	}
	const pass, pass2 = "made-up test words here", "other made-up test words"
	v := NewVault(p)
	if err := v.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Save(Entry{Kind: "login", Title: "x", Secret: "y"}, false); err != nil {
		t.Fatal(err)
	}
	label(oldAppLabel)
	v.Lock()
	v = NewVault(p)
	if err := v.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if err := v.ChangeMaster(pass, pass2); err != nil {
		t.Fatal(err)
	}
	label(appLabel)
	v = NewVault(p)
	if err := v.Unlock(pass2); err != nil {
		t.Fatal(err)
	}
}
