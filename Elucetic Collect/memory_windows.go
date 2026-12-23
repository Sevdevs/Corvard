//go:build windows

package main

// RAM acquisition with the WinPmem driver (Velocidex, Apache-2.0), ported
// from go-winpmem to Go's standard library. The driver is signed by Microsoft
// (Windows Hardware Compatibility Publisher). Elucetic Collect loads it as a
// temporary kernel service, reads physical memory through \\.\pmem, and
// removes the service and the driver file afterwards.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

//go:embed embed/winpmem_x64.sys.gz
var winpmemDriverGz []byte

const (
	pmemService = "eluceticpmem"
	pageSize    = 0x1000
	readChunk   = pageSize * 1024 // 4 MiB
	numberRuns  = 20
	modePTE     = 2
)

func ctlCode(deviceType, function, method, access uint32) uint32 {
	return (deviceType << 16) | (access << 14) | (function << 2) | method
}

var (
	ioctlSetMode = ctlCode(0x22, 0x101, 3, 3)
	ioctlGetInfo = ctlCode(0x22, 0x103, 3, 3)

	advapi32           = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManager  = advapi32.NewProc("OpenSCManagerW")
	procCreateService  = advapi32.NewProc("CreateServiceW")
	procOpenService    = advapi32.NewProc("OpenServiceW")
	procStartService   = advapi32.NewProc("StartServiceW")
	procControlService = advapi32.NewProc("ControlService")
	procDeleteService  = advapi32.NewProc("DeleteService")
	procCloseSvcHandle = advapi32.NewProc("CloseServiceHandle")
)

// winpmemInfo mirrors WINPMEM_MEMORY_INFO_64 as the driver returns it.
type winpmemInfo struct {
	CR3                 uint64
	NtBuildNumber       uint64
	KernelBase          uint64
	KDBG                uint64
	KPCR                [64]uint64
	PfnDataBase         uint64
	PsLoadedModuleList  uint64
	PsActiveProcessHead uint64
	NtBuildNumberAddr   uint64
	Padding             [0xfe]uint64
	NumberOfRuns        uint64
	Run                 [numberRuns]PhysicalRange
}

func utf16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func scManager() (syscall.Handle, error) {
	h, _, err := procOpenSCManager.Call(0, 0, 0xF003F) // SC_MANAGER_ALL_ACCESS
	if h == 0 {
		return 0, fmt.Errorf("opening the service manager: %w", err)
	}
	return syscall.Handle(h), nil
}

// removeDriverService stops and deletes the service if it exists.
func removeDriverService() {
	scm, err := scManager()
	if err != nil {
		return
	}
	defer procCloseSvcHandle.Call(uintptr(scm))
	h, _, _ := procOpenService.Call(uintptr(scm), uintptr(unsafe.Pointer(utf16(pmemService))), 0xF01FF)
	if h == 0 {
		return
	}
	defer procCloseSvcHandle.Call(h)
	var status [7]uint32
	procControlService.Call(h, 1, uintptr(unsafe.Pointer(&status[0]))) // SERVICE_CONTROL_STOP
	time.Sleep(500 * time.Millisecond)
	procDeleteService.Call(h)
}

func installDriver(path string) error {
	removeDriverService()
	scm, err := scManager()
	if err != nil {
		return err
	}
	defer procCloseSvcHandle.Call(uintptr(scm))
	h, _, cerr := procCreateService.Call(uintptr(scm), uintptr(unsafe.Pointer(utf16(pmemService))),
		uintptr(unsafe.Pointer(utf16(pmemService))), 0xF01FF,
		1, // SERVICE_KERNEL_DRIVER
		3, // SERVICE_DEMAND_START
		1, // SERVICE_ERROR_NORMAL
		uintptr(unsafe.Pointer(utf16(path))), 0, 0, 0, 0, 0)
	if h == 0 {
		return fmt.Errorf("creating the driver service: %w", cerr)
	}
	defer procCloseSvcHandle.Call(h)
	ok, _, serr := procStartService.Call(h, 0, 0)
	if ok == 0 && serr != syscall.Errno(1056) { // ERROR_SERVICE_ALREADY_RUNNING
		return fmt.Errorf("starting the WinPmem driver: %w (if Memory Integrity or a security product blocks drivers, use another acquisition tool)", serr)
	}
	return nil
}

type MemoryResult struct {
	Output
	Ranges  []PhysicalRange
	BadPage int
}

// CaptureMemory writes a raw image of physical memory (gaps zero-filled, so
// file offset = physical address) and returns its hashes.
func CaptureMemory(dest string, progress func(done, total uint64)) (_ *MemoryResult, failed error) {
	started := NowUTC()
	drv, err := gzip.NewReader(bytes.NewReader(winpmemDriverGz))
	if err != nil {
		return nil, fmt.Errorf("embedded driver is damaged: %w", err)
	}
	driverPath := filepath.Join(os.TempDir(), fmt.Sprintf("elucetic_pmem_%d.sys", time.Now().UnixNano()))
	f, err := os.Create(driverPath)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(f, drv); err != nil {
		f.Close()
		return nil, err
	}
	f.Close()
	defer os.Remove(driverPath)
	if err := installDriver(driverPath); err != nil {
		return nil, err
	}
	defer removeDriverService()

	dev, err := syscall.CreateFile(utf16(`\\.\pmem`), syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("opening the WinPmem device: %w", err)
	}
	defer syscall.CloseHandle(dev)

	mode := make([]byte, 4)
	binary.LittleEndian.PutUint32(mode, modePTE)
	var n uint32
	if err := syscall.DeviceIoControl(dev, ioctlSetMode, &mode[0], 4, nil, 0, &n, nil); err != nil {
		return nil, fmt.Errorf("setting the acquisition mode: %w", err)
	}
	// The driver's own range table holds at most 20 ranges in the signed
	// build; machines with more (often large-RAM PCs) get ERROR_BAD_LENGTH.
	// Then the same map is read from the registry.
	var info winpmemInfo
	var ranges []PhysicalRange
	source := "driver"
	buf := make([]byte, 64*1024)
	if ierr := syscall.DeviceIoControl(dev, ioctlGetInfo, nil, 0, &buf[0], uint32(len(buf)), &n, nil); ierr != nil {
		regRanges, rerr := registryMemoryRanges()
		if rerr != nil {
			return nil, fmt.Errorf("reading the memory layout: %v; the registry memory map could not be used either: %v", ierr, rerr)
		}
		if inst := PhysicalMemory(); inst > 0 && TotalLength(regRanges) < inst/2 {
			return nil, fmt.Errorf("reading the memory layout: %v; the registry memory map covers only %d of %d bytes installed, "+
				"so no image was written", ierr, TotalLength(regRanges), inst)
		}
		ranges, source = regRanges, fmt.Sprintf("registry (driver range table unavailable: %v)", ierr)
	} else {
		if err := binary.Read(bytes.NewReader(buf), binary.LittleEndian, &info); err != nil {
			return nil, err
		}
		runs := int(info.NumberOfRuns)
		if runs <= 0 || runs > numberRuns {
			return nil, fmt.Errorf("the driver reported %d memory ranges", runs)
		}
		ranges = append([]PhysicalRange(nil), info.Run[:runs]...)
	}
	runs := len(ranges)

	out, err := os.Create(dest)
	if err != nil {
		return nil, err
	}
	defer discardOnError(out, &failed)
	bw := bufio.NewWriterSize(out, 8<<20)
	hw := NewHashWriter(bw)
	res := &MemoryResult{Ranges: ranges}
	res.BadPage, err = CopyRanges(hw, ranges, func(p []byte, off uint64) (int, error) { return readAt(dev, p, off) },
		readChunk, pageSize, progress)
	if err != nil {
		return nil, err
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	if err := out.Sync(); err != nil {
		return nil, err
	}
	res.Output = Output{File: filepath.Base(dest), Kind: "memory", Size: hw.Copied, SHA256: hw.SHA256(), MD5: hw.MD5(),
		Method: "WinPmem driver (PTE mode), raw image, gaps zero-filled", StartedUTC: started, FinishedUTC: NowUTC(),
		Details: map[string]string{
			"memory_ranges":       fmt.Sprint(runs),
			"memory_range_source": source,
			"memory_mapped_bytes": fmt.Sprint(TotalLength(ranges)),
			"unreadable_pages":    fmt.Sprint(res.BadPage),
		}}
	if source == "driver" {
		res.Output.Details["nt_build"] = fmt.Sprint(info.NtBuildNumber)
		res.Output.Details["kernel_base"] = fmt.Sprintf("%#x", info.KernelBase)
		res.Output.Details["dtb_cr3"] = fmt.Sprintf("%#x", info.CR3)
	} else {
		res.Output.Method += "; memory map from the registry (Physical Memory\\.Translated)"
	}
	return res, nil
}

// registryMemoryRanges reads the RAM map Windows publishes in the registry.
func registryMemoryRanges() ([]PhysicalRange, error) {
	var key syscall.Handle
	path := `HARDWARE\RESOURCEMAP\System Resources\Physical Memory`
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf16(path), 0, syscall.KEY_READ, &key); err != nil {
		return nil, fmt.Errorf("opening HKLM\\%s: %w", path, err)
	}
	defer syscall.RegCloseKey(key)
	var typ, size uint32
	if err := syscall.RegQueryValueEx(key, utf16(".Translated"), nil, &typ, nil, &size); err != nil {
		return nil, fmt.Errorf("reading .Translated: %w", err)
	}
	if size == 0 || size > 1<<20 {
		return nil, fmt.Errorf(".Translated is %d bytes", size)
	}
	b := make([]byte, size)
	if err := syscall.RegQueryValueEx(key, utf16(".Translated"), nil, &typ, &b[0], &size); err != nil {
		return nil, fmt.Errorf("reading .Translated: %w", err)
	}
	return ParseResourceList(b[:size])
}

func readAt(h syscall.Handle, p []byte, offset uint64) (int, error) {
	if _, err := syscall.Seek(h, int64(offset), 0); err != nil {
		return 0, err
	}
	var n uint32
	err := syscall.ReadFile(h, p, &n, nil)
	return int(n), err
}
