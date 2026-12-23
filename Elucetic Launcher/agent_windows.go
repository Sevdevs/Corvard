//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	shell32       = syscall.NewLazyDLL("shell32.dll")
	shellExecuteW = shell32.NewProc("ShellExecuteW")
	getDrivesW    = kernel32.NewProc("GetLogicalDrives")
	getDriveTypeW = kernel32.NewProc("GetDriveTypeW")
	getVolInfoW   = kernel32.NewProc("GetVolumeInformationW")
	diskFreeExW   = kernel32.NewProc("GetDiskFreeSpaceExW")
	setErrMode    = kernel32.NewProc("SetErrorMode")
)

const (
	driveRemovable = 2
	driveFixed     = 3
)

func collectApp(mods []App) (App, error) {
	for _, m := range mods {
		if m.ID == "collect" && m.tool() {
			return m, nil
		}
	}
	return App{}, errors.New("Elucetic Collect wasn't found in the platform folder")
}

// collectHere starts Elucetic Collect on this PC with the job's answers. Windows
// asks the examiner for administrator rights (needed to read memory).
func collectHere(mods []App, job CollectJob) error {
	c, err := collectApp(mods)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	job.Created, job.By = time.Now().UTC().Format(time.RFC3339), "Elucetic Home on "+host
	f, err := os.CreateTemp("", "elucetic-collect-job-*.json")
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(job, "", "  ")
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(f.Name())
		return werr
	}
	exe := filepath.Join(c.dir, c.Exe)
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(`-job "` + f.Name() + `"`)
	dir, _ := syscall.UTF16PtrFromString(c.dir)
	r, _, _ := shellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)), uintptr(unsafe.Pointer(dir)), 1 /* SW_SHOWNORMAL */)
	if r <= 32 {
		os.Remove(f.Name())
		if r == 5 { // SE_ERR_ACCESSDENIED: the administrator prompt was declined
			return errors.New("Windows' administrator prompt was declined, so Elucetic Collect didn't start")
		}
		return fmt.Errorf("Windows could not start Elucetic Collect (code %d)", r)
	}
	return nil
}

func utf16At(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

// listDrives lists drives a collection kit could go on: removable and fixed
// drives other than the one Windows is on.
func listDrives() ([]Drive, error) {
	setErrMode.Call(0x0001) // SEM_FAILCRITICALERRORS: no "insert a disk" dialogs for empty card readers
	mask, _, _ := getDrivesW.Call()
	sys := strings.ToUpper(strings.TrimSuffix(os.Getenv("SystemDrive"), `\`))
	var out []Drive
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		letter := string(rune('A'+i)) + ":"
		root := letter + `\`
		t, _, _ := getDriveTypeW.Call(uintptr(unsafe.Pointer(utf16At(root))))
		if (t != driveRemovable && t != driveFixed) || strings.EqualFold(letter, sys) {
			continue
		}
		label := make([]uint16, 261)
		fs := make([]uint16, 261)
		r, _, _ := getVolInfoW.Call(uintptr(unsafe.Pointer(utf16At(root))), uintptr(unsafe.Pointer(&label[0])), 261, 0, 0, 0,
			uintptr(unsafe.Pointer(&fs[0])), 261)
		if r == 0 {
			continue // no medium, or unreadable (for example a locked BitLocker drive)
		}
		var free, total, totalFree uint64
		diskFreeExW.Call(uintptr(unsafe.Pointer(utf16At(root))), uintptr(unsafe.Pointer(&free)),
			uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&totalFree)))
		out = append(out, Drive{Letter: letter, Label: syscall.UTF16ToString(label), FS: syscall.UTF16ToString(fs),
			Free: free, Size: total, Removable: t == driveRemovable})
	}
	return out, nil
}

// prepareUSB puts Elucetic Collect and the job's answers on the drive.
func prepareUSB(mods []App, d Drive, job CollectJob) (string, error) {
	c, err := collectApp(mods)
	if err != nil {
		return "", err
	}
	if err := DriveSuits(d, job); err != nil {
		return "", err
	}
	host, _ := os.Hostname()
	job.Created, job.By = time.Now().UTC().Format(time.RFC3339), "Elucetic Home on "+host
	dest := filepath.Join(d.Letter+`\`, "Elucetic Collect")
	if err := WriteKit(filepath.Join(c.dir, c.Exe), dest, job, c.Version); err != nil {
		return "", err
	}
	return dest, nil
}
