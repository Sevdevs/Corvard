package main

// Updates. The control centre asks GitHub for the latest release of the
// Corvard repository. A release carries three files:
//
//	wodan-<version>.zip       every program file of that version
//	wodan-<version>.json      the manifest: version, notes, and the SHA-256
//	                          of the zip and of every file in it
//	wodan-<version>.json.sig  an Ed25519 signature of the manifest
//
// Corvard only offers a release whose manifest is signed by the key built in
// below, and only installs a zip whose every byte matches that manifest. It
// never writes outside the program files: cases, evidence, keys, logs and
// settings are refused by path, whatever a release contains. Before
// installing it backs up every file it replaces, so the version that was
// running can be put back.

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The public half of the release signing key (the private half stays on the
// maintainer's computer, outside the repository).
const releasePublicKeyB64 = "fwBGZAO6lfdbkhBcsTNdz0wM195IpFSmT76+2Qjx/qA="

const defaultReleaseRepo = "Sevdevs/Wodan"

func releasePublicKey() ed25519.PublicKey {
	b, err := base64.StdEncoding.DecodeString(releasePublicKeyB64)
	if err != nil || len(b) != ed25519.PublicKeySize {
		panic("bad built-in release key")
	}
	return ed25519.PublicKey(b)
}

// Manifest describes one release.
type Manifest struct {
	Format   int    `json:"format"`
	Version  string `json:"version"`
	Released string `json:"released"`
	Notes    string `json:"notes"`
	Zip      struct {
		Name   string `json:"name"`
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	} `json:"zip"`
	Files  []ManifestFile `json:"files"`
	Remove []string       `json:"remove,omitempty"` // files the new version no longer has
}

type ManifestFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

var (
	semverRE  = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	zipNameRE = regexp.MustCompile(`^(?:corvard|wodan)-\d{1,4}\.\d{1,4}\.\d{1,4}\.zip$`)
)

const maxReleaseZip = 2 << 30

// CompareVersions compares x.y.z versions: -1, 0 or 1. Anything that isn't
// x.y.z sorts below every real version.
func CompareVersions(a, b string) int {
	pa, pb := semverRE.FindStringSubmatch(strings.TrimPrefix(a, "v")), semverRE.FindStringSubmatch(strings.TrimPrefix(b, "v"))
	switch {
	case pa == nil && pb == nil:
		return 0
	case pa == nil:
		return -1
	case pb == nil:
		return 1
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Paths an update may never write, however a release is made: the examiner's
// cases, evidence, keys, logs and settings, and Corvard's own update records.
var protectedPrefixes = bothNames(
	"Wodan Forensics/data/", "Wodan Forensics/evidence-store/", "Wodan Forensics/evidence-inbox/",
	"Wodan Forensics/evidence-external/", "Wodan Forensics/.env",
	"Wodan Offense/data/", "Wodan Offense/.env", "Wodan Offense/.venv/",
	"Wodan Home/logs/", "Wodan Home/updates/", "Wodan Home/settings.json",
	"Wodan Console/console-logs/", "Wodan Collect/Wodan-Collections/", "Wodan Vault/vault/",
)

// bothNames lists each path as given and with the app folder's new name.
func bothNames(old ...string) []string {
	var out []string
	for _, p := range old {
		top, rest, _ := strings.Cut(p, "/")
		out = append(out, p, newFolderName(top)+"/"+rest)
	}
	return append(out, "Wodan Collect/Corvard-Collections/", "Corvard Collect/Corvard-Collections/")
}

// SafeReleasePath checks a path from a release: relative, forward slashes,
// inside the platform folder (Corvard.exe or Wodan.exe, README.md, docs/ or
// one of the "Corvard <app>" or "Wodan <app>" folders), and never a protected
// one.
func SafeReleasePath(p string) error {
	switch {
	case p == "" || len(p) > 240:
		return fmt.Errorf("%q: empty or too long", p)
	case strings.ContainsAny(p, "\\:*?\"<>|\x00") || strings.HasPrefix(p, "/"):
		return fmt.Errorf("%q: not a plain relative path", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return fmt.Errorf("%q: has an empty, dot or dot-dot part", p)
		}
		if strings.EqualFold(seg, ".git") {
			return fmt.Errorf("%q: git metadata", p)
		}
	}
	top := strings.SplitN(p, "/", 2)[0]
	switch {
	case p == "Corvard.exe" || p == "Wodan.exe" || p == "README.md":
	case top == "docs" && strings.Contains(p, "/"):
	case (strings.HasPrefix(top, "Corvard ") || strings.HasPrefix(top, "Wodan ")) && strings.Contains(p, "/"):
	default:
		return fmt.Errorf("%q: outside the Corvard program folders", p)
	}
	lp := strings.ToLower(p)
	for _, pre := range protectedPrefixes {
		lpre := strings.ToLower(pre)
		isDir := strings.HasSuffix(lpre, "/") // a folder: everything in it; a file: only that file
		if lp == strings.TrimSuffix(lpre, "/") || (isDir && strings.HasPrefix(lp, lpre)) {
			return fmt.Errorf("%q: belongs to your data, which updates never touch", p)
		}
	}
	return nil
}

// VerifyManifest checks the signature, then the manifest's own sanity.
func VerifyManifest(raw, sig []byte, pub ed25519.PublicKey) (*Manifest, error) {
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(s) != ed25519.SignatureSize {
		return nil, errors.New("the release's signature is unreadable")
	}
	if !ed25519.Verify(pub, raw, s) {
		return nil, errors.New("the release isn't signed by the Corvard release key, so it was not used")
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("the release manifest is unreadable: %v", err)
	}
	switch {
	case m.Format != 1:
		return nil, fmt.Errorf("release manifest format %d is newer than this Corvard understands", m.Format)
	case !semverRE.MatchString(m.Version):
		return nil, errors.New("the release has no proper version number")
	case (m.Zip.Name != "corvard-"+m.Version+".zip" && m.Zip.Name != "wodan-"+m.Version+".zip") || !zipNameRE.MatchString(m.Zip.Name):
		return nil, errors.New("the release's zip has an unexpected name")
	case m.Zip.Size <= 0 || m.Zip.Size > maxReleaseZip || !sha256RE.MatchString(m.Zip.SHA256):
		return nil, errors.New("the release's zip size or hash is missing")
	case len(m.Files) == 0:
		return nil, errors.New("the release lists no files")
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if err := SafeReleasePath(f.Path); err != nil {
			return nil, err
		}
		if seen[strings.ToLower(f.Path)] || !sha256RE.MatchString(f.SHA256) || f.Size < 0 {
			return nil, fmt.Errorf("%q: listed twice or without a hash", f.Path)
		}
		seen[strings.ToLower(f.Path)] = true
	}
	for _, r := range m.Remove {
		if err := SafeReleasePath(r); err != nil {
			return nil, err
		}
		if seen[strings.ToLower(r)] {
			return nil, fmt.Errorf("%q: both shipped and removed", r)
		}
	}
	newNames, oldNames := seen["corvard.exe"] && seen["corvard home/version"], seen["wodan.exe"] && seen["wodan home/version"]
	if !newNames && !oldNames {
		return nil, errors.New("the release is missing the platform program or Corvard Home's version")
	}
	// One set of names or the other: a release holding both would leave two
	// copies of an app, one of them without its data.
	for p := range seen {
		if (newNames && (p == "wodan.exe" || strings.HasPrefix(p, "wodan "))) || (!newNames && (p == "corvard.exe" || strings.HasPrefix(p, "corvard "))) {
			return nil, fmt.Errorf("%q: the release mixes old and new names", p)
		}
	}
	return &m, nil
}

func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// CheckZip makes sure the zip holds exactly the manifest's files, byte for byte.
func CheckZip(zipPath string, m *Manifest) error {
	sum, size, err := hashFile(zipPath)
	if err != nil {
		return err
	}
	if size != m.Zip.Size || sum != m.Zip.SHA256 {
		return errors.New("the downloaded update doesn't match its signed manifest (damaged or tampered with)")
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("the update isn't a readable zip: %v", err)
	}
	defer zr.Close()
	want := map[string]ManifestFile{}
	for _, f := range m.Files {
		want[f.Path] = f
	}
	got := map[string]bool{}
	for _, e := range zr.File {
		if e.FileInfo().IsDir() {
			continue
		}
		mf, ok := want[e.Name]
		if !ok || got[e.Name] {
			return fmt.Errorf("the update contains %q, which its manifest doesn't list", e.Name)
		}
		if !e.Mode().IsRegular() {
			return fmt.Errorf("the update's %q isn't a plain file", e.Name)
		}
		rc, err := e.Open()
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(rc, mf.Size+1))
		rc.Close()
		if err != nil || n != mf.Size || hex.EncodeToString(h.Sum(nil)) != mf.SHA256 {
			return fmt.Errorf("the update's %q doesn't match its manifest", e.Name)
		}
		got[e.Name] = true
	}
	if len(got) != len(want) {
		return errors.New("the update is missing files its manifest lists")
	}
	return nil
}

// UpdateRecord is what an install did, so it can be undone.
type UpdateRecord struct {
	From      string   `json:"from"`
	To        string   `json:"to"`
	Backup    string   `json:"backup"`              // folder holding the replaced files
	Existed   []string `json:"existed"`             // files that were replaced or removed (backed up)
	Added     []string `json:"added"`               // files the update created
	Leftovers []string `json:"leftovers,omitempty"` // running programs moved aside (deleted later)
	Moved     []Move   `json:"moved,omitempty"`     // folders that got their new name
	Installed string   `json:"installed_utc"`
	State     string   `json:"state"` // installed, kept, undone
}

// Move is one folder or file an update renamed, relative to the platform folder.
type Move struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// homeStays are Corvard Home's folders that are in use during an update (the
// open log, the download and the backup). They stay under the old name;
// TidyOldHome brings the logs over once the old backup isn't needed any more.
var homeStays = map[string]bool{"logs": true, "updates": true}

// planMoves lists the renames that bring root to the names release m uses.
// The app folders move whole, so evidence, cases, settings and anything else
// kept in them goes along; nothing is copied, whatever its size.
func planMoves(root string, m *Manifest) ([]Move, error) {
	ships := map[string]bool{}
	for _, f := range m.Files {
		top, _, _ := strings.Cut(f.Path, "/")
		ships[strings.ToLower(top)] = true
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []Move
	for _, e := range entries {
		to := newFolderName(e.Name())
		if to == "" || !e.IsDir() || !ships[strings.ToLower(to)] {
			continue
		}
		if e.Name() != oldBrand+" Home" {
			out = append(out, Move{e.Name(), to})
			continue
		}
		inside, err := os.ReadDir(filepath.Join(root, e.Name()))
		if err != nil {
			return nil, err
		}
		for _, x := range inside {
			if !homeStays[strings.ToLower(x.Name())] && !strings.Contains(x.Name(), ".old-") {
				out = append(out, Move{e.Name() + "/" + x.Name(), to + "/" + x.Name()})
			}
		}
	}
	return out, nil
}

// moveOne renames from to to inside root. It never replaces anything: an
// empty folder in the way is removed, anything else is an error. Windows can
// hold a folder for a moment after its programs stop, so it tries a few times.
func moveOne(root, from, to string) error {
	src, dst := filepath.Join(root, filepath.FromSlash(from)), filepath.Join(root, filepath.FromSlash(to))
	if _, err := os.Lstat(dst); err == nil {
		if !dirExists(dst) || os.Remove(dst) != nil { // Remove only succeeds on an empty folder
			return fmt.Errorf("%s already exists, so %s was not moved over it", to, from)
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	var err error
	for i := 0; i < moveTries; i++ {
		if i > 0 {
			time.Sleep(moveWait)
		}
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
	}
	return fmt.Errorf("renaming %s to %s: %v (is a file in it open?)", from, to, err)
}

var moveTries, moveWait = 10, 500 * time.Millisecond

// movedPath is where p is after the moves in rec.
func (rec *UpdateRecord) movedPath(p string) string {
	for _, mv := range rec.Moved {
		if p == mv.From || strings.HasPrefix(p, mv.From+"/") {
			return mv.To + p[len(mv.From):]
		}
	}
	return p
}

func copyInto(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".wodan-tmp"
	if err := copyFile(src, tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// replaceFile moves newPath over target. A program that is running (the
// control centre's own Wodan.exe) can't be overwritten on Windows but can be
// renamed, so it is moved aside first and deleted after the restart.
func replaceFile(newPath, target string) (leftover string, err error) {
	if err = os.Rename(newPath, target); err == nil {
		return "", nil
	}
	if _, statErr := os.Stat(target); statErr != nil {
		return "", err
	}
	aside := fmt.Sprintf("%s.old-%d", target, time.Now().UnixNano())
	if err2 := os.Rename(target, aside); err2 != nil {
		return "", fmt.Errorf("could not replace %s: %v", filepath.Base(target), err)
	}
	if err = os.Rename(newPath, target); err != nil {
		_ = os.Rename(aside, target)
		return "", err
	}
	return aside, nil
}

// ApplyUpdate backs up and replaces the program files of root with those in
// the (already checked) zip. On any error it puts back what it changed.
func ApplyUpdate(root, zipPath string, m *Manifest, from, backupDir string) (rec *UpdateRecord, err error) {
	rec = &UpdateRecord{From: from, To: m.Version, Backup: backupDir, Installed: time.Now().UTC().Format(time.RFC3339), State: "installed"}
	_ = os.RemoveAll(backupDir)
	moves, err := planMoves(root, m)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			if e := RestoreBackup(root, rec); e != nil {
				err = fmt.Errorf("%v; putting things back: %v", err, e)
			}
			rec = nil
		}
	}()
	for _, mv := range moves {
		if err = moveOne(root, mv.From, mv.To); err != nil {
			return rec, err
		}
		rec.Moved = append(rec.Moved, mv)
	}
	paths, shipped := []string{}, map[string]bool{}
	for _, f := range m.Files {
		paths = append(paths, f.Path)
		shipped[strings.ToLower(f.Path)] = true
	}
	// Files to remove are listed under the names the previous version had.
	var remove []string
	for _, r := range m.Remove {
		if r = rec.movedPath(r); !shipped[strings.ToLower(r)] {
			remove = append(remove, r)
		}
	}
	paths = append(paths, remove...)
	for _, p := range paths {
		if err = SafeReleasePath(p); err != nil { // checked again: never trust a caller
			return rec, err
		}
		src := filepath.Join(root, filepath.FromSlash(p))
		if st, e := os.Stat(src); e == nil && st.Mode().IsRegular() {
			if err = copyInto(src, filepath.Join(backupDir, filepath.FromSlash(p))); err != nil {
				return rec, fmt.Errorf("backing up %s: %v", p, err)
			}
			rec.Existed = append(rec.Existed, p)
		} else if !contains(remove, p) {
			rec.Added = append(rec.Added, p)
		}
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return rec, err
	}
	defer zr.Close()
	for _, e := range zr.File {
		if e.FileInfo().IsDir() {
			continue
		}
		if err = SafeReleasePath(e.Name); err != nil {
			return rec, err
		}
		target := filepath.Join(root, filepath.FromSlash(e.Name))
		if err = os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return rec, err
		}
		tmp := target + ".wodan-new"
		if err = extract(e, tmp); err != nil {
			os.Remove(tmp)
			return rec, fmt.Errorf("writing %s: %v", e.Name, err)
		}
		var left string
		if left, err = replaceFile(tmp, target); err != nil {
			os.Remove(tmp)
			return rec, fmt.Errorf("installing %s: %v", e.Name, err)
		}
		if left != "" {
			rec.Leftovers = append(rec.Leftovers, left)
		}
	}
	for _, r := range remove {
		t := filepath.Join(root, filepath.FromSlash(r))
		if err2 := os.Remove(t); err2 != nil && !os.IsNotExist(err2) {
			aside := fmt.Sprintf("%s.old-%d", t, time.Now().UnixNano())
			if os.Rename(t, aside) == nil {
				rec.Leftovers = append(rec.Leftovers, aside)
			}
		}
	}
	return rec, nil
}

func extract(e *zip.File, dst string) error {
	rc, err := e.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(rc, int64(e.UncompressedSize64)+1)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// RestoreBackup puts back the files an update replaced and removes the ones
// it added, then gives the folders it renamed their old names back (with
// whatever was added to them since).
func RestoreBackup(root string, rec *UpdateRecord) error {
	var errs []string
	for _, p := range rec.Added {
		if SafeReleasePath(p) != nil {
			continue
		}
		t := filepath.Join(root, filepath.FromSlash(p))
		if err := os.Remove(t); err != nil && !os.IsNotExist(err) {
			aside := fmt.Sprintf("%s.old-%d", t, time.Now().UnixNano())
			if os.Rename(t, aside) != nil {
				errs = append(errs, p)
			}
		}
	}
	for _, p := range rec.Existed {
		if SafeReleasePath(p) != nil {
			continue
		}
		t := filepath.Join(root, filepath.FromSlash(p))
		tmp := t + ".wodan-new"
		if err := copyInto(filepath.Join(rec.Backup, filepath.FromSlash(p)), tmp); err != nil {
			errs = append(errs, p)
			continue
		}
		if _, err := replaceFile(tmp, t); err != nil {
			os.Remove(tmp)
			errs = append(errs, p)
		}
	}
	for i := len(rec.Moved) - 1; i >= 0; i-- {
		mv := rec.Moved[i]
		if err := moveOne(root, mv.To, mv.From); err != nil {
			errs = append(errs, mv.From)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("these could not be put back: %s", strings.Join(errs, ", "))
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- finding releases ---------------------------------------------------------

// Available is a newer, correctly signed release.
type Available struct {
	Version  string    `json:"version"`
	Released string    `json:"released"`
	Notes    string    `json:"notes"`
	Page     string    `json:"page"`
	Size     int64     `json:"size"`
	ZipURL   string    `json:"-"`
	Manifest *Manifest `json:"-"`
}

// Updater talks to GitHub. Everything it fetches is size-limited and, for
// downloads, restricted to GitHub's own hosts over HTTPS.
type Updater struct {
	Repo      string
	API       string // https://api.github.com
	Client    *http.Client
	PubKey    ed25519.PublicKey
	Current   string
	AllowHTTP bool // tests only
	Hosts     []string
}

func NewUpdater(current string) *Updater {
	u := &Updater{Repo: defaultReleaseRepo, API: "https://api.github.com", PubKey: releasePublicKey(), Current: current,
		Hosts: []string{"api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}}
	u.Client = &http.Client{Timeout: 0, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("too many redirects")
		}
		return u.allowed(req.URL)
	}}
	return u
}

func (u *Updater) allowed(x *url.URL) error {
	if x.Scheme != "https" && !(u.AllowHTTP && x.Scheme == "http") {
		return fmt.Errorf("refusing a non-HTTPS address: %s", x.Host)
	}
	h := strings.ToLower(x.Hostname())
	for _, ok := range u.Hosts {
		if h == ok || (strings.HasPrefix(ok, ".") && strings.HasSuffix(h, ok)) {
			return nil
		}
	}
	return fmt.Errorf("refusing to download from %s", h)
}

func (u *Updater) get(ctx context.Context, raw string, limit int64) ([]byte, error) {
	x, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if err := u.allowed(x); err != nil {
		return nil, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	req.Header.Set("User-Agent", "Corvard/"+u.Current)
	req.Header.Set("Accept", "application/vnd.github+json")
	r, err := u.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode == http.StatusNotFound {
		return nil, errNoRelease
	}
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered %s", r.Status)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("answer too large")
	}
	return b, err
}

var errNoRelease = errors.New("no release published yet")

// Latest returns the newest release if it is newer than this Corvard and
// properly signed; nil if Corvard is up to date.
func (u *Updater) Latest(ctx context.Context) (*Available, error) {
	b, err := u.get(ctx, fmt.Sprintf("%s/repos/%s/releases/latest", u.API, u.Repo), 1<<20)
	if errors.Is(err, errNoRelease) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rel struct {
		Tag    string `json:"tag_name"`
		Page   string `json:"html_url"`
		Draft  bool   `json:"draft"`
		Pre    bool   `json:"prerelease"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
			Size int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(b, &rel); err != nil {
		return nil, fmt.Errorf("GitHub's answer is unreadable: %v", err)
	}
	v := strings.TrimPrefix(rel.Tag, "v")
	if rel.Draft || rel.Pre || !semverRE.MatchString(v) || CompareVersions(v, u.Current) <= 0 {
		return nil, nil
	}
	urls := map[string]string{}
	for _, a := range rel.Assets {
		urls[a.Name] = a.URL
	}
	base := "corvard-" + v
	if urls[base+".json"] == "" {
		base = "wodan-" + v // releases up to 1.6
	}
	if urls[base+".json"] == "" || urls[base+".json.sig"] == "" || urls[base+".zip"] == "" {
		return nil, fmt.Errorf("release %s is missing its files", rel.Tag)
	}
	raw, err := u.get(ctx, urls[base+".json"], 4<<20)
	if err != nil {
		return nil, err
	}
	sig, err := u.get(ctx, urls[base+".json.sig"], 4096)
	if err != nil {
		return nil, err
	}
	m, err := VerifyManifest(raw, sig, u.PubKey)
	if err != nil {
		return nil, err
	}
	if m.Version != v {
		return nil, fmt.Errorf("release %s carries the manifest of %s", rel.Tag, m.Version)
	}
	return &Available{Version: v, Released: m.Released, Notes: m.Notes, Page: rel.Page, Size: m.Zip.Size,
		ZipURL: urls[base+".zip"], Manifest: m}, nil
}

// Download fetches the release zip into dir, checking size and hash.
func (u *Updater) Download(ctx context.Context, a *Available, dir string, progress func(done, total int64)) (string, error) {
	x, err := url.Parse(a.ZipURL)
	if err != nil {
		return "", err
	}
	if err := u.allowed(x); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, a.ZipURL, nil)
	req.Header.Set("User-Agent", "Corvard/"+u.Current)
	r, err := u.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download failed: %s", r.Status)
	}
	dst := filepath.Join(dir, a.Manifest.Zip.Name)
	tmp := dst + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	total := a.Manifest.Zip.Size
	var done int64
	buf := make([]byte, 1<<20)
	body := io.LimitReader(r.Body, total+1)
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				os.Remove(tmp)
				return "", werr
			}
			h.Write(buf[:n])
			done += int64(n)
			if progress != nil {
				progress(done, total)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			os.Remove(tmp)
			return "", rerr
		}
	}
	f.Close()
	if done != total || hex.EncodeToString(h.Sum(nil)) != a.Manifest.Zip.SHA256 {
		os.Remove(tmp)
		return "", errors.New("the download doesn't match the signed manifest (damaged or tampered with)")
	}
	os.Remove(dst)
	return dst, os.Rename(tmp, dst)
}

// ---- settings -------------------------------------------------------------------

// Settings are this computer's update choices (Wodan Home/settings.json).
type Settings struct {
	CheckUpdates bool   `json:"check_updates"`
	Skipped      string `json:"skipped_version,omitempty"`
	RemindAfter  string `json:"remind_after,omitempty"`
	LastCheck    string `json:"last_check,omitempty"`
}

func LoadSettings(p string) Settings {
	s := Settings{CheckUpdates: true}
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func SaveSettings(p string, s Settings) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ShouldOffer: offer this version now, given the examiner's choices?
func (s Settings) ShouldOffer(version string, now time.Time) bool {
	if version == "" || version == s.Skipped {
		return false
	}
	if t, err := time.Parse(time.RFC3339, s.RemindAfter); err == nil && now.Before(t) {
		return false
	}
	return true
}

// LoadRecord / SaveRecord keep the last install (Wodan Home/updates/last.json).
func LoadRecord(p string) *UpdateRecord {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var r UpdateRecord
	if json.Unmarshal(b, &r) != nil || r.Backup == "" {
		return nil
	}
	return &r
}

func SaveRecord(p string, r *UpdateRecord) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	return os.WriteFile(p, b, 0o644)
}

// CleanLeftovers deletes programs moved aside during an install (they were
// still running then) and older backups than the one kept.
func CleanLeftovers(rec *UpdateRecord, updatesDir string) {
	var left []string
	for _, p := range rec.Leftovers {
		if os.Remove(p) != nil && fileExists(p) {
			left = append(left, p)
		}
	}
	rec.Leftovers = left
	entries, _ := os.ReadDir(updatesDir)
	keep := filepath.Base(rec.Backup)
	var old []string
	for _, e := range entries {
		// Backups older than the last one, and downloads of versions that were
		// never installed or no longer matter.
		if e.IsDir() && e.Name() != keep && (strings.HasPrefix(e.Name(), "backup-") || semverRE.MatchString(e.Name())) {
			old = append(old, e.Name())
		}
	}
	sort.Strings(old)
	for _, o := range old {
		_ = os.RemoveAll(filepath.Join(updatesDir, o))
	}
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// trimNotes keeps release notes to a sensible length.
func trimNotes(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if len(s) > 20000 {
		s = s[:20000] + "\n…"
	}
	return s
}

// CleanAside deletes programs an earlier install or restore moved aside
// ("Wodan.exe.old-…" and the like) once nothing runs them any more.
func CleanAside(root string) {
	pats := []string{filepath.Join(root, "*.old-*"), filepath.Join(root, "Wodan *", "*.old-*"), filepath.Join(root, "Corvard *", "*.old-*")}
	for _, pat := range pats {
		m, _ := filepath.Glob(pat)
		for _, f := range m {
			_ = os.Remove(f)
		}
	}
}

// TidyOldHome clears what an update left in "Wodan Home" once the backup
// there is no longer the one kept: old backups and downloads go, the logs
// move to Corvard Home, and the folder goes if nothing else is in it.
func TidyOldHome(root string, rec *UpdateRecord) {
	oldHome, home := filepath.Join(root, oldBrand+" Home"), filepath.Join(root, brand+" Home")
	if !dirExists(oldHome) || homeDir(root) != home || fileExists(filepath.Join(oldHome, manifestName)) {
		return
	}
	if rec != nil {
		if rel, err := filepath.Rel(oldHome, rec.Backup); err != nil || !strings.HasPrefix(rel, "..") {
			return // going back still needs it
		}
	}
	_ = os.RemoveAll(filepath.Join(oldHome, "updates"))
	if dirExists(filepath.Join(oldHome, "logs")) {
		_ = os.MkdirAll(filepath.Join(home, "logs"), 0o755)
		_ = os.Rename(filepath.Join(oldHome, "logs"), filepath.Join(home, "logs", "before-corvard"))
	}
	_ = os.Remove(oldHome) // only if empty
}
