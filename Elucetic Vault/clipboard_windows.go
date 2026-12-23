//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	user32                = syscall.NewLazyDLL("user32.dll")
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	pOpenClipboard        = user32.NewProc("OpenClipboard")
	pCloseClipboard       = user32.NewProc("CloseClipboard")
	pEmptyClipboard       = user32.NewProc("EmptyClipboard")
	pSetClipboardData     = user32.NewProc("SetClipboardData")
	pRegisterClipboardFmt = user32.NewProc("RegisterClipboardFormatW")
	pGetClipboardData     = user32.NewProc("GetClipboardData")
	pGlobalAlloc          = kernel32.NewProc("GlobalAlloc")
	pGlobalFree           = kernel32.NewProc("GlobalFree")
	pGlobalLock           = kernel32.NewProc("GlobalLock")
	pGlobalUnlock         = kernel32.NewProc("GlobalUnlock")
	pGlobalSize           = kernel32.NewProc("GlobalSize")
	pRtlMoveMemory        = kernel32.NewProc("RtlMoveMemory")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

// winClipboard is the Windows clipboard. Each copy is marked so that
// Windows' clipboard history (Win+V), the cloud clipboard and clipboard
// monitors leave it out, and is cleared after a while if it is still there.
type winClipboard struct {
	mu     sync.Mutex
	marker []byte // random marker put on the clipboard with our last copy; nil once cleared
	timer  *time.Timer
}

// markerFormat is a private clipboard format that carries a random marker
// with each copy. If the marker is still there, the clipboard still holds
// our copy; anything copied since replaces the whole clipboard, marker
// included. (Clipboard sequence numbers can't be used for this: Windows may
// change them again when the clipboard is closed.)
const markerFormat = "EluceticVault.Copy"

func newClipboard() Clipboard { return &winClipboard{} }

func regFormat(name string) uintptr {
	p, _ := syscall.UTF16PtrFromString(name)
	f, _, _ := pRegisterClipboardFmt.Call(uintptr(unsafe.Pointer(p)))
	return f
}

func openClipboard() error {
	for i := 0; i < 20; i++ { // another program may hold it for a moment
		if r, _, _ := pOpenClipboard.Call(0); r != 0 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return errors.New("the clipboard is busy")
}

// setData copies b into a movable global block and hands it to the clipboard
// (which then owns it).
func setData(format uintptr, b []byte) error {
	n := len(b)
	if n == 0 {
		n = 1
	}
	h, _, _ := pGlobalAlloc.Call(gmemMoveable, uintptr(n))
	if h == 0 {
		return errors.New("out of memory")
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		pGlobalFree.Call(h)
		return errors.New("couldn't lock memory")
	}
	if len(b) > 0 {
		pRtlMoveMemory.Call(p, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	}
	pGlobalUnlock.Call(h)
	if r, _, _ := pSetClipboardData.Call(format, h); r == 0 {
		pGlobalFree.Call(h)
		return errors.New("couldn't set the clipboard")
	}
	return nil
}

func (c *winClipboard) Copy(text string, clearAfter time.Duration) error {
	runtime.LockOSThread() // the clipboard belongs to the thread that opened it
	defer runtime.UnlockOSThread()
	u := utf16.Encode([]rune(text + "\x00"))
	defer func() {
		for i := range u {
			u[i] = 0
		}
	}()
	marker := make([]byte, 16)
	if _, err := rand.Read(marker); err != nil {
		return err
	}
	if err := put(unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2), marker); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.marker = marker
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timer = time.AfterFunc(clearAfter, c.ClearIfOurs)
	return nil
}

// put replaces the clipboard with this UTF-16 text, marked so that clipboard
// history, the cloud clipboard and clipboard monitors leave it out. If a
// marking can't be set, the clipboard is emptied and the copy fails rather
// than letting the secret into clipboard history.
func put(text, marker []byte) error {
	if err := openClipboard(); err != nil {
		return err
	}
	defer pCloseClipboard.Call()
	pEmptyClipboard.Call()
	zero := []byte{0, 0, 0, 0}
	for _, f := range []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"} {
		id := regFormat(f)
		if id == 0 || setData(id, zero) != nil {
			pEmptyClipboard.Call()
			return errors.New("couldn't keep it out of clipboard history, so it wasn't copied")
		}
	}
	if id := regFormat(markerFormat); id == 0 || setData(id, marker) != nil {
		pEmptyClipboard.Call()
		return errors.New("couldn't set the clipboard")
	}
	if err := setData(cfUnicodeText, text); err != nil {
		pEmptyClipboard.Call()
		return err
	}
	return nil
}

// ourMarker reads the marker format from the open clipboard.
func ourMarker() []byte {
	id := regFormat(markerFormat)
	if id == 0 {
		return nil
	}
	h, _, _ := pGetClipboardData.Call(id)
	if h == 0 {
		return nil
	}
	if n, _, _ := pGlobalSize.Call(h); n < 16 {
		return nil
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		return nil
	}
	defer pGlobalUnlock.Call(h)
	buf := make([]byte, 16)
	pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), p, 16)
	return buf
}

// ClearIfOurs empties the clipboard if nothing has been copied since our
// last copy (called 30 seconds after a copy, and when the vault locks).
func (c *winClipboard) ClearIfOurs() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	c.mu.Lock()
	want := c.marker
	c.marker = nil
	c.mu.Unlock()
	if want == nil {
		return
	}
	if openClipboard() != nil {
		return
	}
	defer pCloseClipboard.Call()
	if !bytes.Equal(ourMarker(), want) {
		return // the examiner copied something else meanwhile: leave it alone
	}
	pEmptyClipboard.Call()
}
