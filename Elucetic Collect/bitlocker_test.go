package main

import (
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestBitLockerVolumes(t *testing.T) {
	const part = 40 // first partition's sector
	boot := func(d []byte, off uint64) { copy(d[off+3:], "-FVE-FS-") }
	gpt := func(sector uint64, locked ...int) []byte {
		d := make([]byte, 100*sector)
		h := d[sector:]
		copy(h, "EFI PART")
		binary.LittleEndian.PutUint64(h[72:], 2)
		binary.LittleEndian.PutUint32(h[80:], 128)
		binary.LittleEndian.PutUint32(h[84:], 128)
		for i := uint64(0); i < 3; i++ {
			e := d[2*sector+i*128:]
			e[0] = 0xa2
			binary.LittleEndian.PutUint64(e[32:], part+10*i)
		}
		for _, n := range locked {
			boot(d, (part+10*uint64(n-1))*sector)
		}
		return d
	}
	mbr := make([]byte, 100*512)
	mbr[510], mbr[511], mbr[446+16+4] = 0x55, 0xaa, 7
	binary.LittleEndian.PutUint32(mbr[446+16+8:], part)
	toGo := append([]byte{}, mbr...)
	boot(mbr, part*512)
	copy(toGo[part*512+424:], bitLockerGUID)
	whole := make([]byte, 100*512)
	boot(whole, 0)
	silly := gpt(512, 1)
	binary.LittleEndian.PutUint32(silly[512+80:], 0xffffffff)
	far := gpt(512)
	binary.LittleEndian.PutUint64(far[1024+32:], 1<<60)

	for name, c := range map[string]struct {
		disk   []byte
		sector uint64
		want   []int
	}{
		"none": {gpt(512), 512, nil}, "gpt": {gpt(512, 1, 3), 512, []int{1, 3}}, "4K sectors": {gpt(4096, 2), 4096, []int{2}},
		"mbr": {mbr, 512, []int{2}}, "to go": {toGo, 512, []int{2}}, "no partitions": {whole, 512, []int{0}},
		"blank": {make([]byte, 100*512), 512, nil}, "damaged table": {silly, 512, nil}, "start beyond the disk": {far, 512, nil},
	} {
		read := func(p []byte, off uint64) (int, error) {
			if off%c.sector != 0 || uint64(len(p))%c.sector != 0 {
				t.Fatalf("%s: a disk can't be read at %d for %d", name, off, len(p))
			}
			if off+uint64(len(p)) > uint64(len(c.disk)) {
				return 0, errors.New("past the end")
			}
			return copy(p, c.disk[off:]), nil
		}
		if got := BitLockerVolumes(read, c.sector); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if w := bitLockerWarning(1, 1); !strings.Contains(w, "disk 1") || !strings.Contains(w, "recovery key") {
		t.Error(w)
	}
}
