// Elucetic Vault: an encrypted store for the secrets of an engagement or a case
// (test accounts, VPN and Wi-Fi keys, API tokens, recovered passwords), kept
// in one file on this PC. This file is the vault file itself: format,
// encryption, crash-safe saving and recovery, unlocking. entries.go has the
// entries; the Windows clipboard is in clipboard_windows.go.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

const (
	fileFormat     = 1
	kdfName        = "pbkdf2-sha256"
	defaultIter    = 600_000 // OWASP's 2023 figure for PBKDF2-HMAC-SHA256
	minIter        = 100_000 // files claiming fewer are refused (a tampered header must not weaken the key)
	maxIter        = 10_000_000
	minMasterLen   = 12
	maxFieldLen    = 64 << 10
	maxEntries     = 10_000
	defaultLockMin = 10
)

var (
	ErrLocked       = errors.New("the vault is locked")
	ErrWrongPass    = errors.New("that master password is wrong")
	ErrNoVault      = errors.New("there is no vault yet")
	ErrExists       = errors.New("a vault already exists")
	ErrWeakMaster   = fmt.Errorf("the master password must be at least %d characters", minMasterLen)
	ErrNotFound     = errors.New("no such entry")
	ErrTooBig       = errors.New("too much text")
	ErrVaultFull    = errors.New("the vault is full (64 MB); remove entries or long notes first")
	ErrBadField     = errors.New("a field has invalid text")
	ErrDamaged      = errors.New("the vault file is damaged or not an Elucetic Vault file")
	ErrTooManyTries = errors.New("too many wrong passwords; wait a moment and try again")
)

// maxFileSize: a save that would be bigger is refused, so the vault always
// opens again (a variable so tests can use a small limit).
var maxFileSize int64 = 64 << 20

// fileHeader is what is stored on disk. "data" decrypts to a Payload. The
// header fields are bound to the ciphertext as additional authenticated
// data, so changing any of them makes decryption fail.
type fileHeader struct {
	Format int    `json:"format"`
	App    string `json:"app"`
	KDF    struct {
		Name       string `json:"name"`
		Iterations int    `json:"iterations"`
		Salt       string `json:"salt"`
	} `json:"kdf"`
	Cipher string `json:"cipher"`
	Nonce  string `json:"nonce"`
	Data   string `json:"data"`
}

func (h *fileHeader) aad() []byte {
	return []byte(fmt.Sprintf("%s/%d/%s/%d/%s/%s", h.App, h.Format, h.KDF.Name, h.KDF.Iterations, h.KDF.Salt, h.Cipher))
}

// appLabel names the app inside a vault file. It is part of the encryption's
// checked data, so it must never change: a vault opens only with the label it
// was made with.
const appLabel = "elucetic-vault"

// Payload is the decrypted content.
type Payload struct {
	Entries  []Entry  `json:"entries"`
	Folders  []string `json:"folders"`
	LockMins int      `json:"lock_minutes"`
	TagKey   []byte   `json:"tag_key"` // random; keys the breach-check tags (kept across password changes)
}

func (p *Payload) clone() *Payload {
	c := &Payload{Entries: make([]Entry, len(p.Entries)), Folders: append([]string{}, p.Folders...), LockMins: p.LockMins, TagKey: p.TagKey}
	copy(c.Entries, p.Entries)
	for i := range c.Entries {
		if b := c.Entries[i].Breach; b != nil {
			bb := *b
			c.Entries[i].Breach = &bb
		}
	}
	return c
}

// Vault is the open (or locked) vault file. Next to it on disk:
// <file>.bak, the version before the last save; <file>.new, a save in
// progress; <file>.damaged-<time>, a damaged file set aside; <file>.id, the
// salt (not secret) of the current master password, so recovery never
// restores a copy made under an older password.
type Vault struct {
	path string
	now  func() time.Time
	wall func() time.Time

	unlockMu sync.Mutex // one password check at a time, so the slowdown can't be raced

	mu       sync.Mutex
	key      []byte // nil when locked
	hdr      fileHeader
	data     *Payload
	lastUse  time.Time
	lastWall time.Time
	failures int
	waitTill time.Time
	notice   string // shown once after unlocking
}

func NewVault(path string) *Vault { return &Vault{path: path, now: time.Now, wall: wallClock} }

// wallClock is the time of day, which moves on while the PC sleeps.
func wallClock() time.Time { return time.Now().Round(0) }

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Exists reports whether there is a vault (or what is left of one after an
// interrupted save): the vault is never offered for creation over it.
func (v *Vault) Exists() bool {
	return fileExists(v.path) || fileExists(v.path+".bak") || fileExists(v.path+".new")
}

func (v *Vault) Unlocked() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.key != nil
}

// TakeNotice returns (and clears) a message for the examiner, if any.
func (v *Vault) TakeNotice() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := v.notice
	v.notice = ""
	return n
}

func (v *Vault) readID() string {
	b, err := os.ReadFile(v.path + ".id")
	if err != nil {
		return ""
	}
	return string(b)
}

func (v *Vault) writeID(salt string) error {
	if err := os.MkdirAll(filepath.Dir(v.path), 0o700); err != nil {
		return err
	}
	if err := writeFileSync(v.path+".id.new", []byte(salt)); err != nil {
		return err
	}
	return os.Rename(v.path+".id.new", v.path+".id")
}

func deriveKey(pass string, salt []byte, iter int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, pass, salt, iter, 32)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func checkMaster(pass string) error {
	if utf8.RuneCountInString(pass) < minMasterLen {
		return ErrWeakMaster
	}
	if !utf8.ValidString(pass) || len(pass) > 1024 {
		return ErrBadField
	}
	return nil
}

// Create makes a new vault with this master password and leaves it unlocked.
func (v *Vault) Create(pass string) error {
	if err := checkMaster(pass); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.Exists() {
		return ErrExists
	}
	hdr, key, err := newKey(pass, defaultIter)
	if err != nil {
		return err
	}
	tagKey := make([]byte, 32)
	if _, err := rand.Read(tagKey); err != nil {
		return err
	}
	data := &Payload{Entries: []Entry{}, Folders: []string{}, LockMins: defaultLockMin, TagKey: tagKey}
	if err := v.writeID(hdr.KDF.Salt); err != nil {
		return err
	}
	if err := v.write(hdr, key, data); err != nil {
		os.Remove(v.path + ".id")
		return err
	}
	v.key, v.data, v.lastUse, v.lastWall = key, data, v.now(), v.wall()
	return nil
}

func newKey(pass string, iter int) (fileHeader, []byte, error) {
	var h fileHeader
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return h, nil, err
	}
	key, err := deriveKey(pass, salt, iter)
	if err != nil {
		return h, nil, err
	}
	h = fileHeader{Format: fileFormat, App: appLabel, Cipher: "aes-256-gcm"}
	h.KDF.Name, h.KDF.Iterations, h.KDF.Salt = kdfName, iter, base64.StdEncoding.EncodeToString(salt)
	return h, key, nil
}

func readHeader(path string) (fileHeader, error) {
	var h fileHeader
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return h, ErrNoVault
	} else if err != nil {
		return h, err
	}
	if fi.Size() > maxFileSize {
		return h, ErrDamaged
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return h, err
	}
	if json.Unmarshal(b, &h) != nil || h.Format != fileFormat || h.App != appLabel || h.KDF.Name != kdfName ||
		h.Cipher != "aes-256-gcm" || h.KDF.Iterations < minIter || h.KDF.Iterations > maxIter {
		return h, ErrDamaged
	}
	return h, nil
}

func decrypt(h fileHeader, key []byte) (*Payload, error) {
	nonce, err1 := base64.StdEncoding.DecodeString(h.Nonce)
	data, err2 := base64.StdEncoding.DecodeString(h.Data)
	if err1 != nil || err2 != nil || len(nonce) != 12 {
		return nil, ErrDamaged
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, data, h.aad())
	if err != nil {
		// A wrong password and changed data look the same to AES-GCM.
		return nil, ErrWrongPass
	}
	defer wipe(plain)
	var p Payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, ErrDamaged
	}
	if p.Entries == nil {
		p.Entries = []Entry{}
	}
	if p.Folders == nil {
		p.Folders = []string{}
	}
	if p.LockMins <= 0 {
		p.LockMins = defaultLockMin
	}
	return &p, nil
}

// tryOpen opens one file with a password (slow on purpose: callers must not
// hold v.mu).
func tryOpen(path, pass string) (fileHeader, []byte, *Payload, error) {
	h, err := readHeader(path)
	if err != nil {
		return h, nil, nil, err
	}
	salt, err := base64.StdEncoding.DecodeString(h.KDF.Salt)
	if err != nil || len(salt) < 16 {
		return h, nil, nil, ErrDamaged
	}
	key, err := deriveKey(pass, salt, h.KDF.Iterations)
	if err != nil {
		return h, nil, nil, err
	}
	p, err := decrypt(h, key)
	if err != nil {
		wipe(key)
		return h, nil, nil, err
	}
	return h, key, p, nil
}

// openBest opens the vault file, or, if it is missing or won't open with
// this password, a newer complete save (.new) or the previous version
// (.bak) that does. The vault file is then replaced with what opened, and a
// file that was there is kept aside, never deleted. Returns ErrWrongPass
// only if nothing opens with the password.
func (v *Vault) openBest(pass string) (fileHeader, []byte, *Payload, error) {
	h, key, p, err := tryOpen(v.path, pass)
	if err == nil {
		return h, key, p, nil
	}
	mainErr := err
	if !errors.Is(err, ErrWrongPass) && !errors.Is(err, ErrDamaged) && !errors.Is(err, ErrNoVault) {
		return h, nil, nil, err // a read error: don't guess
	}
	// Which key the vault is under now: the .id file, or else the vault
	// file's own (sound) header. A copy under any other key is from before a
	// password change and must not replace the vault.
	expect := v.readID()
	if mainHdr, err := readHeader(v.path); expect == "" && err == nil {
		expect = mainHdr.KDF.Salt
	}
	for _, alt := range []string{v.path + ".new", v.path + ".bak"} {
		if !fileExists(alt) {
			continue
		}
		ah, akey, ap, aerr := tryOpen(alt, pass)
		if aerr != nil {
			continue
		}
		if expect != "" && ah.KDF.Salt != expect {
			wipe(akey) // made under another (older) password: never restore it
			continue
		}
		// The alternative opens with this password, so the vault file is
		// missing or damaged (if it had been encrypted with another password,
		// its backup would be too). Put the alternative in its place.
		aside := ""
		if fileExists(v.path) {
			aside = fmt.Sprintf("%s.damaged-%d", v.path, v.now().UnixNano())
			if err := os.Rename(v.path, aside); err != nil {
				wipe(akey)
				return h, nil, nil, err
			}
		}
		if err := copyFileAtomic(alt, v.path); err != nil {
			if aside != "" {
				_ = os.Rename(aside, v.path)
			}
			wipe(akey)
			return h, nil, nil, err
		}
		msg := "The vault file was missing, so the last complete save was opened."
		if aside != "" {
			msg = "The vault file was damaged, so the last complete save was opened (the very last change may be missing). The damaged file was kept as " + filepath.Base(aside) + "."
		}
		v.mu.Lock()
		v.notice = msg
		v.mu.Unlock()
		return ah, akey, ap, nil
	}
	if errors.Is(mainErr, ErrNoVault) && v.Exists() {
		return h, nil, nil, ErrWrongPass // only leftovers, none of which open with this password
	}
	return h, nil, nil, mainErr
}

// passwordCheck runs check (a password test) one at a time and counts
// failures: after 5 wrong passwords further tries must wait 5 to 30 seconds.
func (v *Vault) passwordCheck(check func() error) error {
	v.unlockMu.Lock()
	defer v.unlockMu.Unlock()
	v.mu.Lock()
	if v.now().Before(v.waitTill) {
		v.mu.Unlock()
		return ErrTooManyTries
	}
	v.mu.Unlock()
	err := check()
	v.mu.Lock()
	defer v.mu.Unlock()
	if errors.Is(err, ErrWrongPass) {
		v.failures++
		if v.failures >= 5 {
			v.waitTill = v.now().Add(time.Duration(min(v.failures-4, 6)) * 5 * time.Second)
		}
	} else if err == nil {
		v.failures, v.waitTill = 0, time.Time{}
	}
	return err
}

// Unlock opens the vault.
func (v *Vault) Unlock(pass string) error {
	return v.passwordCheck(func() error {
		h, key, p, err := v.openBest(pass)
		if err != nil {
			return err
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		wipe(v.key)
		v.key, v.hdr, v.data, v.lastUse, v.lastWall = key, h, p, v.now(), v.wall()
		if v.readID() != h.KDF.Salt {
			_ = v.writeID(h.KDF.Salt) // the key the vault is under now
		}
		if len(v.data.TagKey) == 0 { // vaults made before breach tags had their own key
			c := v.data.clone()
			c.TagKey = make([]byte, 32)
			if _, err := rand.Read(c.TagKey); err == nil && v.write(v.hdr, v.key, c) == nil {
				v.data = c
			}
		}
		return nil
	})
}

// Lock forgets the key and the decrypted entries.
func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.lockLocked()
}

func (v *Vault) lockLocked() {
	wipe(v.key)
	v.key, v.data = nil, nil
}

// AutoLock locks the vault if it has not been used for its lock time.
// Returns true if it locked.
func (v *Vault) AutoLock() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil || v.data == nil {
		return false
	}
	// Sub uses the clock that stands still while the PC sleeps. Time asleep
	// counts too, or the vault would still be open when someone wakes the PC.
	idle := v.now().Sub(v.lastUse)
	if wall := v.wall().Sub(v.lastWall); wall > idle {
		idle = wall
	}
	if idle >= time.Duration(v.data.LockMins)*time.Minute {
		v.lockLocked()
		return true
	}
	return false
}

// use runs fn with the vault unlocked, and counts as activity.
func (v *Vault) use(fn func(p *Payload) error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return ErrLocked
	}
	v.lastUse, v.lastWall = v.now(), v.wall()
	return fn(v.data)
}

// change runs fn on a copy of the entries and saves the copy. If fn or the
// save fails, nothing changes (in memory or on disk).
func (v *Vault) change(fn func(p *Payload) error) error {
	return v.use(func(p *Payload) error {
		c := p.clone()
		if err := fn(c); err != nil {
			return err
		}
		if err := v.write(v.hdr, v.key, c); err != nil {
			return err
		}
		v.data = c
		return nil
	})
}

// write encrypts data and saves it crash-safely:
//  1. the new file is written to <file>.new and flushed to disk;
//  2. the current file is copied to <file>.bak (via .bak.new, renamed);
//  3. <file>.new is renamed over <file>, which replaces it in one step.
//
// At every moment there is a complete vault file, or a complete .new or
// .bak that openBest recovers from.
func (v *Vault) write(h fileHeader, key []byte, data *Payload) error {
	plain, err := json.Marshal(data)
	if err != nil {
		return err
	}
	defer wipe(plain)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize()) // a fresh random nonce for every save
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	h.Nonce = base64.StdEncoding.EncodeToString(nonce)
	h.Data = base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plain, h.aad()))
	out, err := json.MarshalIndent(h, "", " ")
	if err != nil {
		return err
	}
	if int64(len(out)) > maxFileSize {
		return ErrVaultFull
	}
	if err := os.MkdirAll(filepath.Dir(v.path), 0o700); err != nil {
		return err
	}
	if err := writeFileSync(v.path+".new", out); err != nil {
		return err
	}
	if fileExists(v.path) {
		if err := copyFileAtomic(v.path, v.path+".bak"); err != nil {
			os.Remove(v.path + ".new")
			return err
		}
	}
	if err := os.Rename(v.path+".new", v.path); err != nil {
		return err // .new stays: complete, and recovered from on the next unlock
	}
	v.hdr = h
	return nil
}

func writeFileSync(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// copyFileAtomic copies src over dst so dst is always either the old or
// the new complete file.
func copyFileAtomic(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := writeFileSync(dst+".new", b); err != nil {
		return err
	}
	return os.Rename(dst+".new", dst)
}

// ChangeMaster re-encrypts the vault under a new password (and a new salt),
// and replaces the backup copy so the old password no longer opens it.
func (v *Vault) ChangeMaster(oldPass, newPass string) error {
	if err := checkMaster(newPass); err != nil {
		return err
	}
	if !v.Unlocked() {
		return ErrLocked
	}
	err := v.passwordCheck(func() error {
		_, k, _, err := tryOpen(v.path, oldPass)
		wipe(k)
		return err
	})
	if err != nil {
		return err
	}
	hdr, key, err := newKey(newPass, defaultIter)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		wipe(key)
		return ErrLocked
	}
	// Record the new key first: if the save below is cut off, recovery then
	// won't fall back to the old password's copies; if it fails, put it back.
	if err := v.writeID(hdr.KDF.Salt); err != nil {
		wipe(key)
		return err
	}
	if err := v.write(hdr, key, v.data); err != nil {
		_ = v.writeID(v.hdr.KDF.Salt)
		wipe(key)
		return err
	}
	wipe(v.key)
	v.key, v.lastUse, v.lastWall = key, v.now(), v.wall()
	if err := copyFileAtomic(v.path, v.path+".bak"); err != nil {
		return fmt.Errorf("the master password was changed, but the backup copy (%s) still opens with the old one and couldn't be replaced: delete it (%v)", filepath.Base(v.path)+".bak", err)
	}
	return nil
}

// Backup is the encrypted vault file as it is on disk (it still needs the
// master password to open).
func (v *Vault) Backup() ([]byte, error) {
	if !v.Unlocked() {
		return nil, ErrLocked
	}
	return os.ReadFile(v.path)
}
