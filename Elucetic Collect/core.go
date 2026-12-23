package main

// Cross-platform core of Elucetic Collect: the artefacts to collect, path
// matching, hashing and the collection record. Free of Windows calls so it is
// unit-tested on any OS.

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

const toolName = "Elucetic Collect"

// Target is one set of artefacts, as path patterns relative to the system
// drive using "/" separators. "*" matches within one path segment (case-
// insensitive, like NTFS); a final "**" matches everything below.
type Target struct {
	Name     string
	Patterns []string
	Locked   bool // usually held open by Windows: needs a shadow copy (or a fallback)
}

var Targets = []Target{
	{"Registry hives", []string{
		"Windows/System32/config/SYSTEM", "Windows/System32/config/SYSTEM.LOG1", "Windows/System32/config/SYSTEM.LOG2",
		"Windows/System32/config/SOFTWARE", "Windows/System32/config/SOFTWARE.LOG1", "Windows/System32/config/SOFTWARE.LOG2",
		"Windows/System32/config/SAM", "Windows/System32/config/SAM.LOG1", "Windows/System32/config/SAM.LOG2",
		"Windows/System32/config/SECURITY", "Windows/System32/config/SECURITY.LOG1", "Windows/System32/config/SECURITY.LOG2",
		"Windows/System32/config/DEFAULT", "Windows/System32/config/DEFAULT.LOG1", "Windows/System32/config/DEFAULT.LOG2",
	}, true},
	{"User registry hives", []string{
		"Users/*/NTUSER.DAT", "Users/*/NTUSER.DAT.LOG1", "Users/*/NTUSER.DAT.LOG2",
		"Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat",
		"Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG1",
		"Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG2",
	}, true},
	{"Event logs", []string{"Windows/System32/winevt/Logs/*.evtx"}, true},
	{"Amcache", []string{"Windows/appcompat/Programs/Amcache.hve", "Windows/appcompat/Programs/Amcache.hve.LOG1",
		"Windows/appcompat/Programs/Amcache.hve.LOG2", "Windows/appcompat/pca/*"}, true},
	{"Prefetch", []string{"Windows/Prefetch/*.pf"}, false},
	{"Scheduled tasks", []string{"Windows/System32/Tasks/**", "Windows/Tasks/*.job"}, false},
	{"SRUM", []string{"Windows/System32/sru/SRUDB.dat"}, true},
	{"WMI repository", []string{"Windows/System32/wbem/Repository/OBJECTS.DATA", "Windows/System32/wbem/Repository/INDEX.BTR",
		"Windows/System32/wbem/Repository/MAPPING*.MAP"}, true},
	{"Startup folders", []string{"ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/**",
		"Users/*/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/**"}, false},
	{"PowerShell history", []string{"Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"}, false},
	{"Recent files and jump lists", []string{"Users/*/AppData/Roaming/Microsoft/Windows/Recent/**"}, false},
	{"Chrome", []string{"Users/*/AppData/Local/Google/Chrome/User Data/*/History",
		"Users/*/AppData/Local/Google/Chrome/User Data/*/Preferences"}, true},
	{"Edge", []string{"Users/*/AppData/Local/Microsoft/Edge/User Data/*/History",
		"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Preferences"}, true},
	{"Firefox", []string{"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite",
		"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/downloads.sqlite"}, true},
	{"Recycle Bin index", []string{"$Recycle.Bin/*/$I*"}, false},
	{"Defender", []string{"ProgramData/Microsoft/Windows Defender/Support/MPLog-*.log",
		"ProgramData/Microsoft/Windows Defender/Support/MPDetection-*.log",
		"ProgramData/Microsoft/Windows Defender/Quarantine/**"}, false},
	{"Remote access tools", []string{"ProgramData/AnyDesk/*.trace", "Users/*/AppData/Roaming/AnyDesk/*.trace",
		"Program Files (x86)/TeamViewer/*.log", "Program Files/TeamViewer/*.log"}, false},
	{"Hosts file", []string{"Windows/System32/drivers/etc/hosts"}, false},
}

// MaxFileSize skips anything larger in a triage (event logs and hives are far smaller).
const MaxFileSize = 4 << 30

// Expand resolves a pattern against a directory tree using list(dir) to read
// directories. Matching is case-insensitive; results use the real names.
func Expand(pattern string, list func(dir string) ([]os.DirEntry, error)) []string {
	parts := strings.Split(pattern, "/")
	var out []string
	var walk func(dir string, i int)
	walk = func(dir string, i int) {
		if i == len(parts) {
			return
		}
		entries, err := list(dir)
		if err != nil {
			return
		}
		seg, last := parts[i], i == len(parts)-1
		if seg == "**" {
			var all func(d string)
			all = func(d string) {
				es, err := list(d)
				if err != nil {
					return
				}
				for _, e := range es {
					p := join(d, e.Name())
					if e.IsDir() {
						all(p)
					} else if e.Type().IsRegular() {
						out = append(out, p)
					}
				}
			}
			all(dir)
			return
		}
		for _, e := range entries {
			ok, _ := path.Match(strings.ToLower(seg), strings.ToLower(e.Name()))
			if !ok {
				continue
			}
			p := join(dir, e.Name())
			if last {
				if e.Type().IsRegular() {
					out = append(out, p)
				}
			} else if e.IsDir() {
				walk(p, i+1)
			}
		}
	}
	walk("", 0)
	sort.Strings(out)
	return out
}

func join(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// HashWriter computes SHA-256 and MD5 of everything written through it.
type HashWriter struct {
	w      io.Writer
	sha    hash.Hash
	md5    hash.Hash
	Copied int64
}

func NewHashWriter(w io.Writer) *HashWriter {
	return &HashWriter{w: w, sha: sha256.New(), md5: md5.New()}
}

func (h *HashWriter) Write(p []byte) (int, error) {
	n, err := h.w.Write(p)
	h.sha.Write(p[:n])
	h.md5.Write(p[:n])
	h.Copied += int64(n)
	return n, err
}

func (h *HashWriter) SHA256() string { return hex.EncodeToString(h.sha.Sum(nil)) }
func (h *HashWriter) MD5() string    { return hex.EncodeToString(h.md5.Sum(nil)) }

// Record is collection.json: what was collected, from where, how and by whom.
type Record struct {
	Tool        string      `json:"tool"`
	Version     string      `json:"version"`
	Examiner    string      `json:"examiner"`
	CaseRef     string      `json:"case_reference"`
	Notes       string      `json:"notes,omitempty"`
	Host        HostInfo    `json:"host"`
	StartedUTC  string      `json:"started_utc"`
	FinishedUTC string      `json:"finished_utc,omitempty"`
	Outputs     []Output    `json:"outputs"`
	Triage      *TriageInfo `json:"triage,omitempty"`
	Warnings    []string    `json:"warnings"`
}

type HostInfo struct {
	Hostname  string `json:"hostname"`
	Domain    string `json:"domain,omitempty"`
	OS        string `json:"os,omitempty"`
	User      string `json:"collected_as,omitempty"`
	Timezone  string `json:"timezone,omitempty"`
	ClockUTC  string `json:"clock_utc"`
	BootTime  string `json:"boot_time_utc,omitempty"`
	SystemDrv string `json:"system_drive,omitempty"`
}

// Output is one evidence file Elucetic Collect produced.
type Output struct {
	File        string            `json:"file"`
	Kind        string            `json:"kind"` // memory | triage | disk
	Size        int64             `json:"size"`
	SHA256      string            `json:"sha256"`
	MD5         string            `json:"md5"`
	Method      string            `json:"method"`
	StartedUTC  string            `json:"started_utc"`
	FinishedUTC string            `json:"finished_utc"`
	Details     map[string]string `json:"details,omitempty"`
}

type TriageInfo struct {
	Source  string         `json:"source"` // shadow copy device, or "live system"
	Files   []TriageFile   `json:"files"`
	Skipped []TriageSkip   `json:"skipped,omitempty"`
	Counts  map[string]int `json:"counts"`
}

type TriageFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Method string `json:"method,omitempty"`
}

type TriageSkip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

func NowUTC() string { return time.Now().UTC().Format(time.RFC3339) }

func (r *Record) Save(file string) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := file + ".part"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// SafeName keeps folder names to letters, digits, '-' and '_'.
func SafeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// PhysicalRange is one range of physical memory reported by the driver.
type PhysicalRange struct {
	Base   uint64
	Length uint64
}

// ReadAtFunc reads len(p) bytes at an absolute offset of a device.
type ReadAtFunc func(p []byte, offset uint64) (int, error)

// CopyRanges writes physical memory as a raw image: every range at its own
// address, gaps zero-filled, so file offset = physical address. A failed
// large read is retried page by page, each page into its own place; pages
// that still fail are zero-filled and counted.
func CopyRanges(w io.Writer, ranges []PhysicalRange, read ReadAtFunc, chunk, page uint64,
	progress func(done, total uint64)) (badPages int, err error) {
	if len(ranges) == 0 {
		return 0, nil
	}
	total := ranges[len(ranges)-1].Base + ranges[len(ranges)-1].Length
	zero := make([]byte, chunk)
	buf := make([]byte, chunk)
	var offset uint64
	for _, r := range ranges {
		if r.Base < offset {
			return badPages, fmt.Errorf("memory ranges overlap or are out of order at %#x", r.Base)
		}
		for offset < r.Base {
			k := minU(r.Base-offset, chunk)
			if _, err := w.Write(zero[:k]); err != nil {
				return badPages, err
			}
			offset += k
			if progress != nil {
				progress(offset, total)
			}
		}
		end := r.Base + r.Length
		for offset < end {
			k := minU(end-offset, chunk)
			n, rerr := read(buf[:k], offset)
			if rerr != nil || uint64(n) != k {
				for p := uint64(0); p < k; p += page {
					pg := buf[p:minU(p+page, k)]
					if g, e := read(pg, offset+p); e != nil || g != len(pg) {
						copy(pg, zero)
						badPages++
					}
				}
			}
			if _, err := w.Write(buf[:k]); err != nil {
				return badPages, err
			}
			offset += k
			if progress != nil {
				progress(offset, total)
			}
		}
	}
	return badPages, nil
}

// CopyLinear writes a whole device of `total` bytes, retrying failed chunks
// sector by sector and zero-filling sectors that cannot be read. Returns the
// unreadable sector numbers (at most `keep` of them) and how many there were.
func CopyLinear(w io.Writer, total uint64, read ReadAtFunc, chunk, sector uint64, keep int,
	progress func(done, total uint64)) (bad []uint64, badCount int, err error) {
	buf := make([]byte, chunk)
	var offset uint64
	for offset < total {
		k := minU(total-offset, chunk)
		n, rerr := read(buf[:k], offset)
		if rerr != nil || uint64(n) != k {
			for s := uint64(0); s < k; s += sector {
				sec := buf[s:minU(s+sector, k)]
				if g, e := read(sec, offset+s); e != nil || g != len(sec) {
					for i := range sec {
						sec[i] = 0
					}
					badCount++
					if len(bad) < keep {
						bad = append(bad, (offset+s)/sector)
					}
				}
			}
		}
		if _, err := w.Write(buf[:k]); err != nil {
			return bad, badCount, err
		}
		offset += k
		if progress != nil {
			progress(offset, total)
		}
	}
	return bad, badCount, nil
}

// discardOnError closes an output file and, if making it failed, removes it: a
// half-written image has no hash in the record, only takes up space, and could
// later be mistaken for evidence.
func discardOnError(f *os.File, failed *error) {
	f.Close()
	if *failed != nil {
		os.Remove(f.Name())
	}
}

func minU(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

// ---- physical memory map from the registry ----------------------------------
//
// Windows publishes the RAM ranges in
// HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory\.Translated as a
// CM_RESOURCE_LIST. It is the same map the kernel returns from
// MmGetPhysicalMemoryRanges, and is used when the WinPmem driver's own range
// table is too small (the production-signed driver holds at most 20 ranges).

const (
	cmResourceTypeMemory      = 3
	cmResourceTypeMemoryLarge = 7
	cmMemoryLarge40           = 0x0200
	cmMemoryLarge48           = 0x0400
	cmMemoryLarge64           = 0x0800
)

// ParseResourceList reads the memory ranges from a REG_RESOURCE_LIST value:
// a count of full descriptors (16-byte header each: interface type, bus
// number, version, revision, partial count), each followed by partial
// descriptors (type, share, flags, 8-byte start, 4-byte length, rest of the
// union). A partial descriptor is 20 bytes on 64-bit Windows (its union holds
// an 8-byte interrupt affinity) and 16 bytes on 32-bit Windows. The layout is
// accepted only if it accounts for every byte of the value, so a wrong layout
// can never yield a plausible but wrong map.
// Ranges come back sorted, with overlaps and empty ranges removed.
func ParseResourceList(b []byte) ([]PhysicalRange, error) {
	var firstErr error
	for _, stride := range []int{20, 16} {
		rs, err := parseResourceList(b, stride)
		if err == nil {
			return rs, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

func parseResourceList(b []byte, stride int) ([]PhysicalRange, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("resource list is %d bytes", len(b))
	}
	le := binary.LittleEndian
	full := le.Uint32(b)
	if full == 0 || full > 64 {
		return nil, fmt.Errorf("resource list claims %d descriptors", full)
	}
	off := 4
	var out []PhysicalRange
	for f := uint32(0); f < full; f++ {
		if off+16 > len(b) {
			return nil, fmt.Errorf("resource list ends inside descriptor %d", f)
		}
		parts := le.Uint32(b[off+12:])
		off += 16
		if parts > 4096 || off+int(parts)*stride > len(b) {
			return nil, fmt.Errorf("resource list claims %d ranges of %d bytes but has %d bytes left", parts, stride, len(b)-off)
		}
		for p := uint32(0); p < parts; p++ {
			typ, flags := b[off], le.Uint16(b[off+2:])
			start, length := le.Uint64(b[off+4:]), uint64(le.Uint32(b[off+12:]))
			off += stride
			switch typ {
			case cmResourceTypeMemory:
			case cmResourceTypeMemoryLarge:
				switch {
				case flags&cmMemoryLarge64 != 0:
					length <<= 32
				case flags&cmMemoryLarge48 != 0:
					length <<= 16
				case flags&cmMemoryLarge40 != 0:
					length <<= 8
				}
			default:
				continue
			}
			if length > 0 {
				out = append(out, PhysicalRange{Base: start, Length: length})
			}
		}
	}
	if off != len(b) {
		return nil, fmt.Errorf("resource list layout (%d-byte ranges) leaves %d of %d bytes unread", stride, len(b)-off, len(b))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no memory ranges in the resource list")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Base < out[j].Base })
	merged := out[:1]
	for _, r := range out[1:] {
		last := &merged[len(merged)-1]
		if r.Base <= last.Base+last.Length {
			if end := r.Base + r.Length; end > last.Base+last.Length {
				last.Length = end - last.Base
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

// TotalLength is the number of bytes the ranges cover.
func TotalLength(rs []PhysicalRange) (n uint64) {
	for _, r := range rs {
		n += r.Length
	}
	return n
}
