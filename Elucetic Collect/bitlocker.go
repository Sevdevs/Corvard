package main

// BitLocker on a disk about to be imaged. An image of the whole disk holds the
// encrypted bytes, even while Windows has the drive unlocked, so the examiner
// needs the recovery key to read it: better said before hours of imaging.

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// bitLockerSign is in the boot sector of every BitLocker volume, BitLocker To
// Go included (which keeps a FAT32-like boot sector, with this GUID further on).
var (
	bitLockerSign = []byte("-FVE-FS-")
	bitLockerGUID = []byte{0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01}
)

// BitLockerVolumes returns the partition numbers (from 1; 0 is a disk without
// a partition table) that hold a BitLocker volume.
func BitLockerVolumes(read ReadAtFunc, sector uint64) []int {
	get := func(off, n uint64) []byte {
		n = (n + sector - 1) / sector * sector // disks are read in whole sectors
		b := make([]byte, n)
		if got, err := read(b, off); err != nil || uint64(got) != n {
			return nil
		}
		return b
	}
	locked := func(off uint64) bool {
		b := get(off, 512)
		return b != nil && (bytes.Equal(b[3:11], bitLockerSign) || bytes.Equal(b[424:440], bitLockerGUID))
	}
	if locked(0) {
		return []int{0}
	}
	var found []int
	if h := get(sector, 512); h != nil && string(h[:8]) == "EFI PART" {
		table := binary.LittleEndian.Uint64(h[72:])
		count, size := uint64(binary.LittleEndian.Uint32(h[80:])), uint64(binary.LittleEndian.Uint32(h[84:]))
		if count > 1024 || size < 128 || size > 4096 || table > 1<<50/sector {
			return nil
		}
		entries := get(table*sector, count*size)
		for i := uint64(0); entries != nil && i < count; i++ {
			e := entries[i*size:]
			start := binary.LittleEndian.Uint64(e[32:])
			if !bytes.Equal(e[:16], make([]byte, 16)) && start < 1<<50/sector && locked(start*sector) {
				found = append(found, int(i)+1)
			}
		}
		return found
	}
	mbr := get(0, 512)
	if mbr == nil || mbr[510] != 0x55 || mbr[511] != 0xaa {
		return nil
	}
	for i := 0; i < 4; i++ {
		e := mbr[446+16*i:]
		if start := uint64(binary.LittleEndian.Uint32(e[8:])); e[4] != 0 && start != 0 && locked(start*sector) {
			found = append(found, i+1)
		}
	}
	return found
}

func bitLockerWarning(disk, volumes int) string {
	what := "a BitLocker volume"
	if volumes > 1 {
		what = fmt.Sprintf("%d BitLocker volumes", volumes)
	}
	return fmt.Sprintf("disk %d holds %s, so its image is encrypted too: reading it in Elucetic Forensics needs the recovery key", disk, what)
}
