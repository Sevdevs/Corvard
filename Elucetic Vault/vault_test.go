package main

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const pass = "correct horse battery"

func testVault(t *testing.T) *Vault {
	t.Helper()
	v := NewVault(filepath.Join(t.TempDir(), "vault", "elucetic.vault"))
	if err := v.Create(pass); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCreateLockUnlock(t *testing.T) {
	v := testVault(t)
	if err := v.Create(pass); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	e, err := v.Save(Entry{Kind: "login", Title: "Client VPN", Folder: "ACME 2026", Username: "pentest", Secret: "s3cr3t-VPN!", URL: "https://vpn.acme.example"}, true)
	if err != nil || e.ID == "" || e.Entry.Secret != "" || !e.HasSecret {
		t.Fatalf("save: %+v %v", e, err)
	}
	v.Lock()
	if _, _, err := v.List(); !errors.Is(err, ErrLocked) {
		t.Fatal("list while locked")
	}
	if err := v.Unlock("wrong password here"); !errors.Is(err, ErrWrongPass) {
		t.Fatalf("wrong pass: %v", err)
	}
	if err := v.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	s, err := v.Secret(e.ID)
	if err != nil || s != "s3cr3t-VPN!" {
		t.Fatalf("secret: %q %v", s, err)
	}
	// A fresh process (new Vault on the same file) opens it too.
	v2 := NewVault(v.path)
	if err := v2.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	list, folders, _ := v2.List()
	if len(list) != 1 || list[0].Title != "Client VPN" || len(folders) != 1 || folders[0] != "ACME 2026" {
		t.Fatalf("reopened: %+v %v", list, folders)
	}
}

func TestFileHoldsNoPlaintext(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "Domain admin", Username: "acme\\da-heinz", Secret: "Hunter2-Very-Secret", Notes: "found in GPP"}, true)
	b, _ := os.ReadFile(v.path)
	for _, w := range []string{"Domain admin", "da-heinz", "Hunter2", "GPP", pass} {
		if strings.Contains(string(b), w) {
			t.Fatalf("%q is readable in the vault file", w)
		}
	}
	fi, _ := os.Stat(v.path)
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 { // Windows has no such mode bits
		t.Fatalf("vault file is readable by others: %v", fi.Mode())
	}
}

func TestTamperingIsDetected(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "x", Secret: "y"}, true)
	v.Lock()
	raw, _ := os.ReadFile(v.path)
	var h map[string]any
	json.Unmarshal(raw, &h)
	// A lower iteration count than allowed is refused outright.
	h["kdf"].(map[string]any)["iterations"] = 1000
	b, _ := json.Marshal(h)
	os.WriteFile(v.path, b, 0o600)
	os.Remove(v.path + ".bak")
	if err := v.Unlock(pass); !errors.Is(err, ErrDamaged) {
		t.Fatalf("weakened header: %v", err)
	}
	// A higher (allowed) count that differs from what was used fails the authentication.
	h["kdf"].(map[string]any)["iterations"] = 600_001
	b, _ = json.Marshal(h)
	os.WriteFile(v.path, b, 0o600)
	if err := v.Unlock(pass); !errors.Is(err, ErrWrongPass) {
		t.Fatalf("changed header: %v", err)
	}
	// A flipped bit in the data.
	os.WriteFile(v.path, raw, 0o600)
	var h2 fileHeader
	json.Unmarshal(raw, &h2)
	d := []byte(h2.Data)
	if d[10] == 'A' {
		d[10] = 'B'
	} else {
		d[10] = 'A'
	}
	h2.Data = string(d)
	b, _ = json.Marshal(h2)
	os.WriteFile(v.path, b, 0o600)
	if err := v.Unlock(pass); err == nil {
		t.Fatal("changed data accepted")
	}
}

func TestDamagedFileFallsBackToBackup(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "first", Secret: "1"}, true)
	v.Save(Entry{Title: "second", Secret: "2"}, true) // .bak now holds the vault with "first" only
	v.Lock()
	os.WriteFile(v.path, []byte(`{"format":1,"app":"elucetic-vault"`), 0o600) // a save cut off half way
	if err := v.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	list, _, _ := v.List()
	if len(list) != 1 || list[0].Title != "first" {
		t.Fatalf("opened from backup: %+v", list)
	}
	if n := v.TakeNotice(); !strings.Contains(n, "damaged") {
		t.Fatalf("notice: %q", n)
	}
	if m, _ := filepath.Glob(v.path + ".damaged-*"); len(m) != 1 {
		t.Fatal("the damaged file should be kept aside")
	}
	// The wrong password must not trigger the fallback (or any file change).
	v.Lock()
	before, _ := os.ReadFile(v.path)
	if err := v.Unlock("not the password at all"); !errors.Is(err, ErrWrongPass) {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(v.path)
	if string(before) != string(after) {
		t.Fatal("a wrong password changed the vault file")
	}
}

func TestWrongPasswordsSlowDown(t *testing.T) {
	v := testVault(t)
	now := time.Now()
	v.now = func() time.Time { return now }
	v.Lock()
	for i := 0; i < 5; i++ {
		if err := v.Unlock("wrong wrong wrong"); !errors.Is(err, ErrWrongPass) {
			t.Fatal(err)
		}
	}
	if err := v.Unlock(pass); !errors.Is(err, ErrTooManyTries) {
		t.Fatalf("expected a wait, got %v", err)
	}
	now = now.Add(6 * time.Second)
	if err := v.Unlock(pass); err != nil {
		t.Fatal(err)
	}
}

func TestAutoLock(t *testing.T) {
	v := testVault(t)
	now := time.Now()
	v.now = func() time.Time { return now }
	v.SetLockMinutes(5)
	now = now.Add(4 * time.Minute)
	if v.AutoLock() {
		t.Fatal("locked too early")
	}
	v.List() // activity
	now = now.Add(4 * time.Minute)
	if v.AutoLock() {
		t.Fatal("activity should restart the timer")
	}
	now = now.Add(2 * time.Minute)
	if !v.AutoLock() || v.Unlocked() {
		t.Fatal("should have locked")
	}
}

func TestChangeMaster(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "a", Secret: "b"}, true)
	if err := v.ChangeMaster("wrong old password", "a brand new master pw"); !errors.Is(err, ErrWrongPass) {
		t.Fatal(err)
	}
	if err := v.ChangeMaster(pass, "short"); !errors.Is(err, ErrWeakMaster) {
		t.Fatal(err)
	}
	if err := v.ChangeMaster(pass, "a brand new master pw"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{v.path, v.path + ".bak"} {
		w := NewVault(p)
		if err := w.Unlock(pass); err == nil {
			t.Fatalf("%s still opens with the old password", filepath.Base(p))
		}
		if err := w.Unlock("a brand new master pw"); err != nil {
			t.Fatalf("%s: %v", filepath.Base(p), err)
		}
	}
}

func TestEditKeepsSecretAndDelete(t *testing.T) {
	v := testVault(t)
	e, _ := v.Save(Entry{Title: "api", Kind: "secret", Secret: "tok_123"}, true)
	e2, err := v.Save(Entry{ID: e.ID, Title: "API token", Kind: "secret"}, true)
	if err != nil || e2.Title != "API token" || e2.Created != e.Created {
		t.Fatal(err)
	}
	if s, _ := v.Secret(e.ID); s != "tok_123" {
		t.Fatal("editing without a new secret must keep the old one")
	}
	if _, err := v.Save(Entry{Title: ""}, true); err == nil {
		t.Fatal("empty title accepted")
	}
	if _, err := v.Save(Entry{Title: "x", Notes: strings.Repeat("a", maxFieldLen+1)}, true); !errors.Is(err, ErrTooBig) {
		t.Fatal("huge notes accepted")
	}
	if _, err := v.Save(Entry{Title: "x", Secret: "\xff\xfe"}, true); !errors.Is(err, ErrBadField) {
		t.Fatal("invalid text accepted")
	}
	if err := v.Delete(e.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Secret(e.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("deleted entry still there")
	}
}

func TestFolders(t *testing.T) {
	v := testVault(t)
	v.AddFolder("Case WF-2026-0001")
	v.AddFolder("case wf-2026-0001") // same, ignoring case
	e, _ := v.Save(Entry{Title: "x", Folder: "Case WF-2026-0001"}, true)
	_, folders, _ := v.List()
	if len(folders) != 1 {
		t.Fatalf("folders: %v", folders)
	}
	if err := v.RemoveFolder("Case WF-2026-0001"); err == nil {
		t.Fatal("removed a folder with entries")
	}
	v.Delete(e.ID)
	if err := v.RemoveFolder("Case WF-2026-0001"); err != nil {
		t.Fatal(err)
	}
	if _, f, _ := v.List(); len(f) != 0 {
		t.Fatalf("folders after remove: %v", f)
	}
}

func TestWeakMasterRefused(t *testing.T) {
	v := NewVault(filepath.Join(t.TempDir(), "w.vault"))
	if err := v.Create("short pw"); !errors.Is(err, ErrWeakMaster) {
		t.Fatal(err)
	}
	if v.Exists() {
		t.Fatal("a vault was written anyway")
	}
}

func TestGenerate(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		p, err := Generate(GenOptions{Length: 12, Upper: true, Lower: true, Digits: true, Symbols: true, Ambiguous: true})
		if err != nil || len(p) != 12 {
			t.Fatal(p, err)
		}
		if !strings.ContainsAny(p, setUpper) || !strings.ContainsAny(p, setLower) || !strings.ContainsAny(p, setDigits) || !strings.ContainsAny(p, setSymbols) {
			t.Fatalf("%q misses a chosen kind of character", p)
		}
		if strings.ContainsAny(p, ambiguous) {
			t.Fatalf("%q has an ambiguous character", p)
		}
		seen[p] = true
	}
	if len(seen) < 200 {
		t.Fatal("repeated passwords")
	}
	p, _ := Generate(GenOptions{Length: 40, Digits: true})
	if strings.Trim(p, setDigits) != "" {
		t.Fatal("digits only")
	}
	if _, err := Generate(GenOptions{Length: 7, Lower: true}); err == nil {
		t.Fatal("too short")
	}
	if _, err := Generate(GenOptions{Length: 20}); err == nil {
		t.Fatal("no sets")
	}
}

func TestStrength(t *testing.T) {
	if Strength("password1") >= Strength("k#9Vq2!zR7") {
		t.Fatal("a common password should score lower")
	}
	if Strength("aaaaaaaaaaaaaaaaaaaa") > 30 {
		t.Fatal("repeats should score low")
	}
	g, _ := Generate(GenOptions{Length: 20, Upper: true, Lower: true, Digits: true, Symbols: true})
	if Strength(g) < 100 {
		t.Fatalf("a random 20-character password scored %d", Strength(g))
	}
	if Strength("") != 0 {
		t.Fatal("empty")
	}
}

func TestPwned(t *testing.T) {
	sum := sha1.Sum([]byte("password123"))
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var gotPath, padding string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, padding = r.URL.Path, r.Header.Get("Add-Padding")
		fmt.Fprintf(w, "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n%s:251682\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n", h[5:])
	}))
	defer srv.Close()
	p := &Pwned{Base: srv.URL, Client: srv.Client()}
	n, err := p.Count(context.Background(), "password123")
	if err != nil || n != 251682 {
		t.Fatal(n, err)
	}
	if gotPath != "/range/"+h[:5] || padding != "true" {
		t.Fatalf("sent %s (padding %q): only the 5-character prefix may be sent", gotPath, padding)
	}
	if n, _ := p.Count(context.Background(), "a much better unique passphrase"); n != 0 {
		t.Fatal("not in the list should be 0")
	}
}

func TestBreachResultFollowsTheSecret(t *testing.T) {
	v := testVault(t)
	e, _ := v.Save(Entry{Title: "x", Secret: "password123"}, true)
	v.SetBreach(e.ID, "password123", 251682)
	list, _, _ := v.List()
	if list[0].BreachState != "found" {
		t.Fatal(list[0].BreachState)
	}
	v.Save(Entry{ID: e.ID, Title: "x", Secret: "a new and better secret"}, true)
	list, _, _ = v.List()
	if list[0].BreachState != "unchecked" {
		t.Fatal("a changed secret must show as unchecked")
	}
	v.SetBreach(e.ID, "password123", 5) // a stale result for the old secret
	list, _, _ = v.List()
	if list[0].BreachState != "unchecked" {
		t.Fatal("a stale result was recorded")
	}
}

func sha1hex(s string) string { h := sha1.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

func names(v *Vault, list []EntryView) []string {
	var n []string
	for _, e := range list {
		n = append(n, e.Title)
	}
	return n
}

// A crash between the steps of a save must never lose the vault.
func TestCrashDuringSaveIsRecovered(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "first", Secret: "1"}, true)
	v.Save(Entry{Title: "second", Secret: "2"}, true)
	v.Lock()
	// State after step 1 of a save (.new written) but before step 3, with the
	// main file gone too (the worst case): only .new and .bak remain.
	b, _ := os.ReadFile(v.path)
	os.WriteFile(v.path+".new", b, 0o600)
	os.Remove(v.path)
	if !v.Exists() {
		t.Fatal("a vault with only leftovers must still count as existing")
	}
	if err := v.Create(pass); !errors.Is(err, ErrExists) {
		t.Fatal("Create must refuse over the leftovers of a vault")
	}
	if err := v.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	list, _, _ := v.List()
	if len(list) != 2 {
		t.Fatalf("recovered: %v", names(v, list))
	}
	if !fileExists(v.path) || !strings.Contains(v.TakeNotice(), "missing") {
		t.Fatal("the vault file should be put back, with a notice")
	}
	// Only the .bak left: it opens (one change older).
	v.Lock()
	os.Remove(v.path)
	os.Remove(v.path + ".new")
	if err := v.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if list, _, _ = v.List(); len(list) != 1 {
		t.Fatalf("from .bak: %v", names(v, list))
	}
	// A half-written .new is ignored, not trusted.
	v.Lock()
	os.WriteFile(v.path+".new", b[:len(b)/2], 0o600)
	if err := v.Unlock(pass); err != nil {
		t.Fatal(err)
	}
}

// A changed byte in the encrypted data looks like a wrong password to
// AES-GCM; the backup copy must still be tried.
func TestCorruptedDataFallsBackToBackup(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "first", Secret: "1"}, true)
	v.Save(Entry{Title: "second", Secret: "2"}, true)
	v.Lock()
	raw, _ := os.ReadFile(v.path)
	var h fileHeader
	json.Unmarshal(raw, &h)
	d := []byte(h.Data)
	d[20] ^= 1
	if d[20] == '=' || d[20] == '+' || d[20] == '/' {
		d[20] = 'A'
	}
	h.Data = string(d)
	out, _ := json.Marshal(h)
	os.WriteFile(v.path, out, 0o600)
	if err := v.Unlock(pass); err != nil {
		t.Fatalf("should open the backup: %v", err)
	}
	if list, _, _ := v.List(); len(list) != 1 || !strings.Contains(v.TakeNotice(), "damaged") {
		t.Fatal("backup not opened or no notice")
	}
	if m, _ := filepath.Glob(v.path + ".damaged-*"); len(m) != 1 {
		t.Fatal("the damaged file must be kept")
	}
}

// After a password change, an older backup under the old password must not
// replace the vault when someone types the old password.
func TestOldPasswordDoesNotRestoreOldBackup(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "before", Secret: "1"}, true)
	old, _ := os.ReadFile(v.path) // a copy under the old password
	v.ChangeMaster(pass, "the new master password")
	v.Save(Entry{Title: "after", Secret: "2"}, true)
	os.WriteFile(v.path+".bak", old, 0o600) // as if replacing the backup had failed
	v.Lock()
	cur, _ := os.ReadFile(v.path)
	if err := v.Unlock(pass); !errors.Is(err, ErrWrongPass) {
		t.Fatalf("old password: %v", err)
	}
	if now, _ := os.ReadFile(v.path); string(now) != string(cur) {
		t.Fatal("the vault file was replaced by the old backup")
	}
	if err := v.Unlock("the new master password"); err != nil {
		t.Fatal(err)
	}
}

// Many wrong passwords at once must not get around the slowdown.
func TestSlowdownCannotBeRaced(t *testing.T) {
	v := testVault(t)
	v.Lock()
	var mu sync.Mutex
	tried, throttled := 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := v.Unlock("wrong wrong wrong")
			mu.Lock()
			defer mu.Unlock()
			if errors.Is(err, ErrTooManyTries) {
				throttled++
			} else {
				tried++
			}
		}()
	}
	wg.Wait()
	if tried > 5 {
		t.Fatalf("%d wrong passwords were checked in parallel; only 5 may be before the wait (%d throttled)", tried, throttled)
	}
}

func TestChangeMasterCountsWrongPasswords(t *testing.T) {
	v := testVault(t)
	for i := 0; i < 5; i++ {
		v.ChangeMaster("wrong wrong wrong", "a brand new master pw")
	}
	if err := v.ChangeMaster(pass, "a brand new master pw"); !errors.Is(err, ErrTooManyTries) {
		t.Fatalf("expected the slowdown, got %v", err)
	}
}

func TestFailedSaveChangesNothing(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "kept", Secret: "1"}, true)
	dir := filepath.Dir(v.path)
	// Make saving fail: a directory where the temporary file must go.
	os.Mkdir(v.path+".new", 0o700)
	os.WriteFile(filepath.Join(v.path+".new", "x"), []byte("x"), 0o600)
	if _, err := v.Save(Entry{Title: "lost", Secret: "2"}, true); err == nil {
		t.Fatal("expected the save to fail")
	}
	v.AddFolder("ghost")
	v.SetLockMinutes(99)
	os.RemoveAll(v.path + ".new")
	list, folders, _ := v.List()
	if len(list) != 1 || len(folders) != 0 || v.LockMinutes() != defaultLockMin {
		t.Fatalf("a failed save changed memory: %v %v %d", names(v, list), folders, v.LockMinutes())
	}
	// The next good save must not carry the failed changes either.
	v.Save(Entry{Title: "second", Secret: "3"}, true)
	w := NewVault(v.path)
	w.Unlock(pass)
	if list, _, _ = w.List(); len(list) != 2 {
		t.Fatalf("on disk: %v", names(w, list))
	}
	_ = dir
}

func TestVaultFullIsRefused(t *testing.T) {
	old := maxFileSize
	maxFileSize = 2 << 20
	defer func() { maxFileSize = old }()
	v := testVault(t)
	big := strings.Repeat("x", maxFieldLen)
	var err error
	for i := 0; i < 40 && err == nil; i++ { // 40 x 128 KB (more as base64) is past 2 MB
		_, err = v.Save(Entry{Title: fmt.Sprint(i), Secret: big, Notes: big}, true)
	}
	if !errors.Is(err, ErrVaultFull) {
		t.Fatalf("expected ErrVaultFull, got %v", err)
	}
	v.Lock()
	if err := v.Unlock(pass); err != nil {
		t.Fatalf("a full vault must still open: %v", err)
	}
}

func TestBreachSurvivesPasswordChange(t *testing.T) {
	v := testVault(t)
	e, _ := v.Save(Entry{Title: "x", Secret: "password123"}, true)
	v.SetBreach(e.ID, "password123", 9)
	v.ChangeMaster(pass, "the new master password")
	if list, _, _ := v.List(); list[0].BreachState != "found" {
		t.Fatal("breach result lost on password change")
	}
}

// After a password change whose backup couldn't be replaced, a damaged
// vault file must not let the old password roll everything back.
func TestDamagedAfterPasswordChangeDoesNotRollBack(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "before", Secret: "1"}, true)
	old, _ := os.ReadFile(v.path)
	v.ChangeMaster(pass, "the new master password")
	v.Save(Entry{Title: "after", Secret: "2"}, true)
	os.WriteFile(v.path+".bak", old, 0o600) // backup still under the old password
	v.Lock()
	cur, _ := os.ReadFile(v.path)
	os.WriteFile(v.path, cur[:len(cur)/3], 0o600) // then the vault file is damaged
	if err := v.Unlock(pass); err == nil {
		t.Fatal("the old password opened (and restored) a copy from before the password change")
	}
	if now, _ := os.ReadFile(v.path); string(now) != string(cur[:len(cur)/3]) {
		t.Fatal("the vault file was replaced")
	}
}

// One changed character in the salt of the header now recovers from the
// backup instead of looking like a wrong password forever.
func TestDamagedSaltRecovers(t *testing.T) {
	v := testVault(t)
	v.Save(Entry{Title: "first", Secret: "1"}, true)
	v.Save(Entry{Title: "second", Secret: "2"}, true)
	v.Lock()
	raw, _ := os.ReadFile(v.path)
	var h fileHeader
	json.Unmarshal(raw, &h)
	salt := []byte(h.KDF.Salt)
	if salt[3] == 'A' {
		salt[3] = 'B'
	} else {
		salt[3] = 'A'
	}
	h.KDF.Salt = string(salt)
	out, _ := json.Marshal(h)
	os.WriteFile(v.path, out, 0o600)
	if err := v.Unlock(pass); err != nil {
		t.Fatalf("should recover from the backup: %v", err)
	}
	if list, _, _ := v.List(); len(list) != 1 {
		t.Fatal("expected the backup's contents")
	}
}

func TestOlderVaultGetsATagKey(t *testing.T) {
	v := testVault(t)
	v.mu.Lock()
	c := v.data.clone()
	c.TagKey = nil
	v.write(v.hdr, v.key, c)
	v.data = c
	v.mu.Unlock()
	v.Lock()
	v.Unlock(pass)
	v.mu.Lock()
	n := len(v.data.TagKey)
	v.mu.Unlock()
	if n != 32 {
		t.Fatal("a vault without a tag key should get one on unlock")
	}
}

// Time the PC spends asleep counts: the clock Go measures with stands still then.
func TestAutoLockAfterSleep(t *testing.T) {
	v := testVault(t)
	now, wall := time.Now(), wallClock()
	v.now = func() time.Time { return now }
	v.wall = func() time.Time { return wall }
	v.SetLockMinutes(5)
	now, wall = now.Add(time.Minute), wall.Add(time.Minute)
	if v.AutoLock() {
		t.Fatal("locked too early")
	}
	now, wall = now.Add(time.Second), wall.Add(8*time.Hour) // asleep overnight
	if !v.AutoLock() || v.Unlocked() {
		t.Fatal("must lock after waking up")
	}
}

// A vault made by the published 1.1.1 (built with Go 1.24) opens, keeps its
// contents and can still be changed. Made-up contents.
func TestOpensVaultFromEarlierVersion(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "vault-1.1.1.golden"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "v.vault")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if NewVault(p).Unlock("made-up test words, wrong") == nil {
		t.Fatal("opened with a wrong password")
	}
	pass := "made-up test words, not real"
	for _, next := range []string{"another set of made-up words", pass} {
		v := NewVault(p)
		if err := v.Unlock(pass); err != nil {
			t.Fatal(err)
		}
		l, _, err := v.List()
		if err != nil || len(l) != 1 || l[0].Title != "Made-up router" {
			t.Fatalf("%+v %v", l, err)
		}
		if s, err := v.Secret(l[0].ID); err != nil || s != "not-a-real-secret é" {
			t.Fatalf("%q %v", s, err)
		}
		if err := v.ChangeMaster(pass, next); err != nil {
			t.Fatal(err)
		}
		v.Lock()
		pass = next
	}
}
