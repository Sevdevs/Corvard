//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32          = syscall.NewLazyDLL("kernel32.dll")
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	procGetCommState  = kernel32.NewProc("GetCommState")
	procSetCommState  = kernel32.NewProc("SetCommState")
	procSetTimeouts   = kernel32.NewProc("SetCommTimeouts")
	procSetupComm     = kernel32.NewProc("SetupComm")
	procEscapeComm    = kernel32.NewProc("EscapeCommFunction")
	procPurgeComm     = kernel32.NewProc("PurgeComm")
	procSetCommBreak  = kernel32.NewProc("SetCommBreak")
	procClearBreak    = kernel32.NewProc("ClearCommBreak")
	procCancelIoEx    = kernel32.NewProc("CancelIoEx")
	procRegEnumValueW = advapi32.NewProc("RegEnumValueW")
)

// DCB (winbase.h), 28 bytes.
type dcb struct {
	DCBlength  uint32
	BaudRate   uint32
	Flags      uint32
	wReserved  uint16
	XonLim     uint16
	XoffLim    uint16
	ByteSize   byte
	Parity     byte
	StopBits   byte
	XonChar    byte
	XoffChar   byte
	ErrorChar  byte
	EofChar    byte
	EvtChar    byte
	wReserved1 uint16
}

type commTimeouts struct {
	ReadIntervalTimeout, ReadTotalTimeoutMultiplier, ReadTotalTimeoutConstant uint32
	WriteTotalTimeoutMultiplier, WriteTotalTimeoutConstant                    uint32
}

const (
	fBinary        = 1 << 0
	dtrControlOn   = 1 << 4  // fDtrControl = DTR_CONTROL_ENABLE
	rtsControlOn   = 1 << 12 // fRtsControl = RTS_CONTROL_ENABLE
	escSetRTS      = 3
	escSetDTR      = 5
	purgeTxRxClear = 0x4 | 0x8
	maxDWORD       = 0xFFFFFFFF
	errNoMoreItems = 259
	createNoWindow = 0x08000000
)

type winPort struct {
	h      syscall.Handle
	closed atomic.Bool
	wmu    sync.Mutex
}

func call(p *syscall.LazyProc, args ...uintptr) error {
	r, _, err := p.Call(args...)
	if r == 0 {
		return err
	}
	return nil
}

func openSerial(name string, baud int) (Port, error) {
	if !strings.HasPrefix(strings.ToUpper(name), "COM") {
		return nil, fmt.Errorf("%q is not a COM port", name)
	}
	path, _ := syscall.UTF16PtrFromString(`\\.\` + name)
	h, err := syscall.CreateFile(path, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("%s is in use by another program (close PuTTY or any other terminal) ", name)
		}
		return nil, fmt.Errorf("opening %s: %v", name, err)
	}
	ok := false
	defer func() {
		if !ok {
			syscall.CloseHandle(h)
		}
	}()
	_ = call(procSetupComm, uintptr(h), 4096, 4096)
	var d dcb
	d.DCBlength = uint32(unsafe.Sizeof(d))
	if err := call(procGetCommState, uintptr(h), uintptr(unsafe.Pointer(&d))); err != nil {
		return nil, fmt.Errorf("reading %s settings: %v", name, err)
	}
	d.BaudRate = uint32(baud)
	d.Flags = fBinary | dtrControlOn | rtsControlOn
	d.ByteSize, d.Parity, d.StopBits = 8, 0, 0 // 8N1
	if err := call(procSetCommState, uintptr(h), uintptr(unsafe.Pointer(&d))); err != nil {
		return nil, fmt.Errorf("setting %s to %d 8N1: %v", name, baud, err)
	}
	// Reads return as soon as data arrives, or after 250 ms with nothing.
	t := commTimeouts{maxDWORD, maxDWORD, 250, 0, 2000}
	if err := call(procSetTimeouts, uintptr(h), uintptr(unsafe.Pointer(&t))); err != nil {
		return nil, fmt.Errorf("setting %s timeouts: %v", name, err)
	}
	_ = call(procEscapeComm, uintptr(h), escSetDTR)
	_ = call(procEscapeComm, uintptr(h), escSetRTS)
	_ = call(procPurgeComm, uintptr(h), purgeTxRxClear)
	ok = true
	return &winPort{h: h}, nil
}

func (p *winPort) Read(b []byte) (int, error) {
	if p.closed.Load() {
		return 0, io.EOF
	}
	var n uint32
	if err := syscall.ReadFile(p.h, b, &n, nil); err != nil {
		if p.closed.Load() {
			return 0, io.EOF
		}
		return int(n), err
	}
	return int(n), nil
}

func (p *winPort) Write(b []byte) (int, error) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if p.closed.Load() {
		return 0, errors.New("port is closed")
	}
	written := 0
	for written < len(b) {
		var n uint32
		if err := syscall.WriteFile(p.h, b[written:], &n, nil); err != nil {
			return written, err
		}
		if n == 0 {
			return written, errors.New("the switch is not accepting input (write timed out)")
		}
		written += int(n)
	}
	return written, nil
}

func (p *winPort) Break(d time.Duration) error {
	if err := call(procSetCommBreak, uintptr(p.h)); err != nil {
		return err
	}
	time.Sleep(d)
	return call(procClearBreak, uintptr(p.h))
}

func (p *winPort) Close() error {
	if p.closed.Swap(true) {
		return nil
	}
	_, _, _ = procCancelIoEx.Call(uintptr(p.h), 0) // end a pending read at once
	time.Sleep(100 * time.Millisecond)
	return syscall.CloseHandle(p.h)
}

// listPorts reads HKLM\HARDWARE\DEVICEMAP\SERIALCOMM: device -> COMx.
func listPorts() ([]PortInfo, error) {
	var key syscall.Handle
	kp, _ := syscall.UTF16PtrFromString(`HARDWARE\DEVICEMAP\SERIALCOMM`)
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, kp, 0, syscall.KEY_READ, &key); err != nil {
		return nil, nil // no serial ports at all: the key does not exist
	}
	defer syscall.RegCloseKey(key)
	var out []PortInfo
	for i := uint32(0); ; i++ {
		name := make([]uint16, 256)
		data := make([]uint16, 128)
		nlen, dlen := uint32(len(name)), uint32(len(data)*2)
		var typ uint32
		r, _, _ := procRegEnumValueW.Call(uintptr(key), uintptr(i), uintptr(unsafe.Pointer(&name[0])),
			uintptr(unsafe.Pointer(&nlen)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&data[0])),
			uintptr(unsafe.Pointer(&dlen)))
		if r == errNoMoreItems {
			break
		}
		if r != 0 {
			return out, syscall.Errno(r)
		}
		out = append(out, PortInfo{Name: syscall.UTF16ToString(data[:dlen/2]), Device: syscall.UTF16ToString(name[:nlen])})
	}
	return out, nil
}

var (
	diagMu   sync.Mutex
	diagAt   time.Time
	diagLast any
	diagErr  error
)

// usbDiag lists serial ports, USB devices and anything Windows reports a
// problem with (a missing driver shows up here), via Plug and Play.
func usbDiag() (any, error) {
	diagMu.Lock()
	defer diagMu.Unlock()
	if time.Since(diagAt) < 5*time.Second {
		return diagLast, diagErr
	}
	script := `Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\*' -or $_.Class -eq 'Ports' -or $_.Status -ne 'OK' } | ` +
		`Select-Object FriendlyName, Class, Status, @{n='Problem';e={"$($_.Problem)"}}, InstanceId | ConvertTo-Json -Compress`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	diagAt = time.Now()
	if err != nil {
		diagLast, diagErr = nil, fmt.Errorf("could not list devices: %v", err)
		return diagLast, diagErr
	}
	var v any
	if s := strings.TrimSpace(string(out)); s != "" {
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			diagLast, diagErr = nil, fmt.Errorf("could not read the device list: %v", err)
			return diagLast, diagErr
		}
	}
	diagLast, diagErr = v, nil
	return v, nil
}

// The Win32 structures must match their C layout exactly: fail the build otherwise.
var (
	_ [28 - unsafe.Sizeof(dcb{})]byte
	_ [unsafe.Sizeof(dcb{}) - 28]byte
	_ [20 - unsafe.Sizeof(commTimeouts{})]byte
	_ [unsafe.Sizeof(commTimeouts{}) - 20]byte
)
