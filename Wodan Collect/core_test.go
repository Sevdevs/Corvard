package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func tree(t *testing.T, files ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func lister(root string) func(string) ([]os.DirEntry, error) {
	return func(dir string) ([]os.DirEntry, error) {
		return os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
	}
}

func TestExpandMatchesCaseInsensitivelyAndKeepsRealNames(t *testing.T) {
	root := tree(t,
		"WINDOWS/system32/Config/SYSTEM", "Windows/System32/config/SYSTEM.LOG1", "Windows/System32/config/systemprofile/x",
		"Users/Pepper/NTUSER.DAT", "Users/Public/NTUSER.DAT", "Users/Pepper/ntuser.ini",
		"Windows/System32/winevt/Logs/Security.evtx", "Windows/System32/winevt/Logs/Microsoft-Windows-Sysmon%4Operational.evtx",
		"Windows/System32/winevt/Logs/readme.txt",
		"Windows/System32/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag", "Windows/System32/Tasks/OneDriveUpdate",
		"$Recycle.Bin/S-1-5-21-1/$IABC123.docx", "$Recycle.Bin/S-1-5-21-1/$RABC123.docx")
	l := lister(root)
	got := Expand("Windows/System32/config/SYSTEM", l)
	if !reflect.DeepEqual(got, []string{"WINDOWS/system32/Config/SYSTEM"}) {
		t.Fatalf("exact (case-insensitive) = %v", got)
	}
	if got := Expand("Users/*/NTUSER.DAT", l); !reflect.DeepEqual(got, []string{"Users/Pepper/NTUSER.DAT", "Users/Public/NTUSER.DAT"}) {
		t.Fatalf("wildcard user = %v", got)
	}
	if got := Expand("Windows/System32/winevt/Logs/*.evtx", l); len(got) != 2 {
		t.Fatalf("evtx = %v", got)
	}
	if got := Expand("Windows/System32/Tasks/**", l); len(got) != 2 {
		t.Fatalf("recursive tasks = %v", got)
	}
	if got := Expand("$Recycle.Bin/*/$I*", l); !reflect.DeepEqual(got, []string{"$Recycle.Bin/S-1-5-21-1/$IABC123.docx"}) {
		t.Fatalf("recycle index only = %v", got)
	}
	if got := Expand("Windows/Nope/*", l); len(got) != 0 {
		t.Fatalf("missing dirs must give nothing, got %v", got)
	}
}

func TestEveryTargetPatternIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, tg := range Targets {
		if tg.Name == "" || len(tg.Patterns) == 0 {
			t.Fatalf("empty target %+v", tg)
		}
		for _, p := range tg.Patterns {
			if strings.Contains(p, "\\") || strings.HasPrefix(p, "/") || seen[p] {
				t.Fatalf("bad or duplicate pattern %q", p)
			}
			if i := strings.Index(p, "**"); i >= 0 && i != len(p)-2 {
				t.Fatalf("** must be last: %q", p)
			}
			seen[p] = true
		}
	}
}

func TestHashWriter(t *testing.T) {
	var buf bytes.Buffer
	h := NewHashWriter(&buf)
	h.Write([]byte("abc"))
	if h.SHA256() != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || h.MD5() != "900150983cd24fb0d6963f7d28e17f72" {
		t.Fatalf("hashes %s %s", h.SHA256(), h.MD5())
	}
	if h.Copied != 3 || buf.String() != "abc" {
		t.Fatal("passthrough")
	}
}

func TestRecordRoundTrip(t *testing.T) {
	f := filepath.Join(t.TempDir(), "collection.json")
	r := &Record{Tool: toolName, Version: "1.0.0", Examiner: "H. Jager", CaseRef: "WF-2026-0001",
		Host: HostInfo{Hostname: "WKS-1", ClockUTC: NowUTC()}, Warnings: []string{},
		Outputs: []Output{{File: "memory.raw", Kind: "memory", Size: 4096, SHA256: strings.Repeat("a", 64)}}}
	if err := r.Save(f); err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	b, _ := os.ReadFile(f)
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	outs := back["outputs"].([]any)
	if back["case_reference"] != "WF-2026-0001" || outs[0].(map[string]any)["sha256"] != strings.Repeat("a", 64) {
		t.Fatalf("record = %s", b)
	}
	if _, err := os.Stat(f + ".part"); !os.IsNotExist(err) {
		t.Fatal("temporary file left behind")
	}
}

func TestSafeName(t *testing.T) {
	if SafeName("WKS-01 (Bob's)") != "WKS-01__Bob_s_" || SafeName("") != "unknown" {
		t.Fatal(SafeName("WKS-01 (Bob's)"))
	}
}

// fakeDevice serves bytes = low byte of the absolute offset's page number+1,
// and fails reads touching any page in badPages.
type fakeDevice struct {
	size     uint64
	badPages map[uint64]bool
	page     uint64
	calls    int
}

func (f *fakeDevice) read(p []byte, off uint64) (int, error) {
	f.calls++
	for i := range p {
		a := off + uint64(i)
		if a >= f.size {
			return i, errors.New("EOF")
		}
		if f.badPages[a/f.page] {
			return 0, errors.New("unreadable")
		}
		p[i] = byte(a/f.page + 1)
	}
	return len(p), nil
}

func TestCopyRangesPadsGapsAndKeepsOffsets(t *testing.T) {
	const page, chunk = 16, 64
	dev := &fakeDevice{size: 1 << 20, page: page, badPages: map[uint64]bool{5: true}}
	ranges := []PhysicalRange{{Base: 32, Length: 96}, {Base: 256, Length: 48}}
	var out bytes.Buffer
	var last uint64
	bad, err := CopyRanges(&out, ranges, dev.read, chunk, page, func(done, total uint64) { last = done })
	if err != nil {
		t.Fatal(err)
	}
	img := out.Bytes()
	if len(img) != 304 || last != 304 {
		t.Fatalf("image size %d (progress %d), want 304", len(img), last)
	}
	for a := 0; a < len(img); a++ {
		inRange := (a >= 32 && a < 128) || (a >= 256 && a < 304)
		want := byte(0)
		if inRange && uint64(a)/page != 5 {
			want = byte(a/page + 1)
		}
		if img[a] != want {
			t.Fatalf("offset %d = %d, want %d (file offset must equal physical address)", a, img[a], want)
		}
	}
	if bad != 1 {
		t.Fatalf("bad pages = %d, want 1", bad)
	}
}

func TestCopyRangesRejectsOverlap(t *testing.T) {
	dev := &fakeDevice{size: 1024, page: 16, badPages: map[uint64]bool{}}
	_, err := CopyRanges(io.Discard, []PhysicalRange{{0, 64}, {32, 64}}, dev.read, 64, 16, nil)
	if err == nil {
		t.Fatal("overlapping ranges must be refused")
	}
}

func TestCopyLinearZeroFillsBadSectors(t *testing.T) {
	const sector = 8
	dev := &fakeDevice{size: 100, page: sector, badPages: map[uint64]bool{2: true, 5: true, 6: true}}
	var out bytes.Buffer
	bad, n, err := CopyLinear(&out, 100, dev.read, 32, sector, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	img := out.Bytes()
	if len(img) != 100 || n != 3 || len(bad) != 2 || bad[0] != 2 || bad[1] != 5 {
		t.Fatalf("size %d bad %v count %d", len(img), bad, n)
	}
	for a := 0; a < 100; a++ {
		want := byte(a/sector + 1)
		if s := a / sector; s == 2 || s == 5 || s == 6 {
			want = 0
		}
		if img[a] != want {
			t.Fatalf("offset %d = %d want %d", a, img[a], want)
		}
	}
}

func resourceList(full [][]struct {
	typ   byte
	flags uint16
	start uint64
	len   uint32
}) []byte {
	return resourceListStride(full, 20)
}

func resourceListStride(full [][]struct {
	typ   byte
	flags uint16
	start uint64
	len   uint32
}, stride int) []byte {
	le := binary.LittleEndian
	b := make([]byte, 4)
	le.PutUint32(b, uint32(len(full)))
	for _, parts := range full {
		h := make([]byte, 16)
		le.PutUint32(h[0:], 15) // InterfaceType: PNPBus
		le.PutUint16(h[8:], 1)  // version
		le.PutUint16(h[10:], 1) // revision
		le.PutUint32(h[12:], uint32(len(parts)))
		b = append(b, h...)
		for _, p := range parts {
			d := make([]byte, stride)
			d[0], d[1] = p.typ, 1
			le.PutUint16(d[2:], p.flags)
			le.PutUint64(d[4:], p.start)
			le.PutUint32(d[12:], p.len)
			b = append(b, d...)
		}
	}
	return b
}

func TestParseResourceList(t *testing.T) {
	type part = struct {
		typ   byte
		flags uint16
		start uint64
		len   uint32
	}
	// A 32 GB machine with more than 20 ranges, as on the live-test PC: small
	// ranges below 4 GB, then large ranges in 256-byte (40-bit) and 64 KB
	// (48-bit) units, one overlap, one empty range and one I/O port entry.
	parts := []part{{3, 0, 0x1000, 0x9e000}}
	for i := 0; i < 22; i++ {
		parts = append(parts, part{3, 0, 0x100000 + uint64(i)*0x2000000, 0x1000000})
	}
	parts = append(parts,
		part{7, cmMemoryLarge48, 0x100000000, 0x70000},   // 0x70000 << 16 = 28 GiB
		part{7, cmMemoryLarge40, 0x800000000, 0x1000000}, // 4 GiB in 256-byte units
		part{3, 0, 0x100000000 + 0x1000, 0x2000},         // inside the 28 GiB range
		part{3, 0, 0xc0000000, 0},                        // empty
		part{1, 0, 0x3f8, 8},                             // I/O ports, not memory
		part{7, cmMemoryLarge64, 0x1000000000, 1},        // 4 GiB in 4 GiB units
	)
	rs, err := ParseResourceList(resourceList([][]part{parts[:10], parts[10:]}))
	if err != nil {
		t.Fatal(err)
	}
	// 1 + 22 small ranges; the 28 GiB range ends where the next 4 GiB range
	// starts, so those two merge; the 64-bit-unit range stays separate.
	if len(rs) != 25 {
		t.Fatalf("got %d ranges, want 25: %+v", len(rs), rs)
	}
	for i := 1; i < len(rs); i++ {
		if rs[i].Base < rs[i-1].Base+rs[i-1].Length {
			t.Fatalf("ranges overlap or are unsorted at %d", i)
		}
	}
	want := uint64(0x9e000) + 22*0x1000000 + 28<<30 + 4<<30 + 4<<30
	if TotalLength(rs) != want {
		t.Fatalf("total %#x, want %#x", TotalLength(rs), want)
	}
	// The same map in 32-bit layout (16-byte ranges) parses to the same ranges.
	rs16, err := ParseResourceList(resourceListStride([][]part{parts[:10], parts[10:]}, 16))
	if err != nil || len(rs16) != len(rs) || TotalLength(rs16) != want {
		t.Fatalf("16-byte layout: %v, %d ranges", err, len(rs16))
	}
	// A value with stray bytes fits neither layout and is refused, never misread.
	good := resourceList([][]part{parts[:10], parts[10:]})
	if _, err := ParseResourceList(append(good, 0, 0, 0, 0, 0, 0, 0, 0)); err == nil {
		t.Fatal("value with trailing bytes accepted")
	}
	// Reading a 64-bit value with a 16-byte stride is what went wrong on the
	// live-test PC; it must now be rejected, not half-parsed.
	if _, err := parseResourceList(good, 16); err == nil {
		t.Fatal("64-bit value accepted with a 16-byte layout")
	}
	if _, err := ParseResourceList([]byte{1, 0, 0, 0, 1, 2}); err == nil {
		t.Fatal("truncated list accepted")
	}
	if _, err := ParseResourceList(resourceList([][]part{{{1, 0, 0x3f8, 8}}})); err == nil {
		t.Fatal("list without memory accepted")
	}
}
