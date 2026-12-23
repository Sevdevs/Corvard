//go:build windows

package main

// Full physical-disk imaging to a raw (dd) file. Unreadable sectors are
// zero-filled and listed, as forensic imagers do, so offsets stay correct.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type Disk struct {
	Number       int    `json:"Number"`
	FriendlyName string `json:"FriendlyName"`
	SerialNumber string `json:"SerialNumber"`
	Size         int64  `json:"Size"`
	BusType      string `json:"BusType"`
	IsBoot       bool   `json:"IsBoot"`
	Sector       int64  `json:"LogicalSectorSize"`
}

func ListDisks() ([]Disk, error) {
	out, err := powershell(time.Minute, `Get-Disk | Select-Object Number,FriendlyName,SerialNumber,Size,LogicalSectorSize,`+
		`@{n='BusType';e={[string]$_.BusType}},IsBoot | ConvertTo-Json -Compress`)
	if err != nil {
		return nil, fmt.Errorf("listing disks: %s", lastLine(out, err))
	}
	out = strings.TrimSpace(out)
	if strings.HasPrefix(out, "{") {
		out = "[" + out + "]"
	}
	var disks []Disk
	if err := json.Unmarshal([]byte(out), &disks); err != nil {
		return nil, fmt.Errorf("reading the disk list: %w", err)
	}
	for i := range disks {
		disks[i].SerialNumber = strings.TrimSpace(disks[i].SerialNumber)
	}
	return disks, nil
}

// DiskOfPath returns the physical disk number holding a folder (-1 if unknown).
func DiskOfPath(dir string) int {
	vol := filepath.VolumeName(dir)
	if len(vol) != 2 || vol[1] != ':' {
		return -1
	}
	out, err := powershell(time.Minute, fmt.Sprintf(`(Get-Partition -DriveLetter %c).DiskNumber`, vol[0]))
	if err != nil {
		return -1
	}
	var n int
	if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d", &n); err != nil {
		return -1
	}
	return n
}

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpace  = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetVolumeInfo     = kernel32.NewProc("GetVolumeInformationW")
	procGlobalMemoryStatu = kernel32.NewProc("GlobalMemoryStatusEx")
)

func FreeSpace(dir string) uint64 {
	var free uint64
	procGetDiskFreeSpace.Call(uintptr(unsafe.Pointer(utf16(dir))), uintptr(unsafe.Pointer(&free)), 0, 0)
	return free
}

// FileSystem returns the file system name of the volume holding dir (e.g. NTFS, exFAT, FAT32).
func FileSystem(dir string) string {
	root := filepath.VolumeName(dir) + `\`
	buf := make([]uint16, 64)
	ok, _, _ := procGetVolumeInfo.Call(uintptr(unsafe.Pointer(utf16(root))), 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if ok == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

// PhysicalMemory returns the installed RAM in bytes.
func PhysicalMemory() uint64 {
	var m struct {
		Length, MemoryLoad                        uint32
		TotalPhys, AvailPhys, TotalPageFile       uint64
		AvailPageFile, TotalVirtual, AvailVirtual uint64
		AvailExtendedVirtual                      uint64
	}
	m.Length = uint32(unsafe.Sizeof(m))
	procGlobalMemoryStatu.Call(uintptr(unsafe.Pointer(&m)))
	return m.TotalPhys
}

// sectorSize is what the drive reads in: one with 4096-byte sectors refuses
// anything smaller.
func (d Disk) sectorSize() uint64 {
	if d.Sector > 512 && d.Sector <= 64<<10 && d.Sector%512 == 0 {
		return uint64(d.Sector)
	}
	return 512
}

// BitLocker returns how many BitLocker volumes the disk holds.
func (d Disk) BitLocker() int {
	h, err := syscall.CreateFile(utf16(fmt.Sprintf(`\\.\PhysicalDrive%d`, d.Number)), syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0
	}
	defer syscall.CloseHandle(h)
	return len(BitLockerVolumes(func(p []byte, off uint64) (int, error) { return readAt(h, p, off) }, d.sectorSize()))
}

func ImageDisk(d Disk, dest string, progress func(done, total uint64)) (_ *Output, failed error) {
	started := NowUTC()
	h, err := syscall.CreateFile(utf16(fmt.Sprintf(`\\.\PhysicalDrive%d`, d.Number)), syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("opening disk %d: %w", d.Number, err)
	}
	defer syscall.CloseHandle(h)
	out, err := os.Create(dest)
	if err != nil {
		return nil, err
	}
	defer discardOnError(out, &failed)
	bw := bufio.NewWriterSize(out, 8<<20)
	hw := NewHashWriter(bw)
	// Around a bad spot the disk is read sector by sector; too small a read would
	// blank the good ones as well.
	sector := d.sectorSize()
	bad, badCount, err := CopyLinear(hw, uint64(d.Size), func(p []byte, off uint64) (int, error) { return readAt(h, p, off) },
		4<<20, sector, 1000, progress)
	if err != nil {
		return nil, err
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	if err := out.Sync(); err != nil {
		return nil, err
	}
	details := map[string]string{"disk_number": fmt.Sprint(d.Number), "model": d.FriendlyName, "serial": d.SerialNumber,
		"bus": d.BusType, "bytes": fmt.Sprint(d.Size), "sector_size": fmt.Sprint(sector), "unreadable_sectors": fmt.Sprint(badCount)}
	if badCount > 0 {
		list := make([]string, len(bad))
		for i, b := range bad {
			list[i] = fmt.Sprint(b)
		}
		details["unreadable_sector_list"] = strings.Join(list, ",")
		if badCount > len(bad) {
			details["unreadable_sector_list"] += fmt.Sprintf(" (first %d of %d)", len(bad), badCount)
		}
	}
	return &Output{File: filepath.Base(dest), Kind: "disk", Size: hw.Copied, SHA256: hw.SHA256(), MD5: hw.MD5(),
		Method:     "raw (dd) image of \\\\.\\PhysicalDrive" + fmt.Sprint(d.Number) + ", unreadable sectors zero-filled",
		StartedUTC: started, FinishedUTC: NowUTC(), Details: details}, nil
}
