//go:build windows

package main

// Triage collection. A Volume Shadow Copy gives a consistent, readable view
// of files Windows keeps locked (registry hives, event logs, browser
// databases). Files are written into a zip in the KAPE layout (C/Windows/...),
// which Elucetic Forensics (Dissect) reads directly. Without a shadow copy,
// locked hives are exported with `reg save` and locked logs with `wevtutil epl`.

import (
	"archive/zip"
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func powershell(timeout time.Duration, script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

type shadow struct{ ID, Device string }

func createShadow(drive string) (*shadow, error) {
	script := fmt.Sprintf(`$ErrorActionPreference='Stop';
$r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{Volume='%s\'; Context='ClientAccessible'}
if ($r.ReturnValue -ne 0) { Write-Output ("ERR " + $r.ReturnValue); exit 1 }
$s = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
Write-Output $r.ShadowID; Write-Output $s.DeviceObject`, drive)
	out, err := powershell(3*time.Minute, script)
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	if err != nil || len(lines) < 2 || !strings.HasPrefix(lines[len(lines)-1], `\\?\GLOBALROOT\Device\`) {
		return nil, fmt.Errorf("shadow copy could not be created: %s", lastLine(out, err))
	}
	return &shadow{ID: strings.TrimSpace(lines[len(lines)-2]), Device: strings.TrimSpace(lines[len(lines)-1])}, nil
}

func (s *shadow) remove() error {
	_, err := powershell(2*time.Minute, fmt.Sprintf(
		`Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq '%s' } | Remove-CimInstance`, s.ID))
	return err
}

func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(out, "\r", "")), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	if err != nil {
		return err.Error()
	}
	return "no output"
}

// hiveKey maps a locked system hive to the key `reg save` can export.
var hiveKey = map[string]string{
	"windows/system32/config/system": `HKLM\SYSTEM`, "windows/system32/config/software": `HKLM\SOFTWARE`,
	"windows/system32/config/sam": `HKLM\SAM`, "windows/system32/config/security": `HKLM\SECURITY`,
	"windows/system32/config/default": `HKU\.DEFAULT`,
}

type triageWriter struct {
	zw   *zip.Writer
	info *TriageInfo
	log  func(string, ...any)
}

func (t *triageWriter) add(rel string, src io.Reader, mod time.Time, method string) error {
	hdr := &zip.FileHeader{Name: "C/" + rel, Method: zip.Deflate, Modified: mod.UTC()}
	w, err := t.zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	hw := NewHashWriter(w)
	if _, err := io.Copy(hw, src); err != nil {
		return err
	}
	t.info.Files = append(t.info.Files, TriageFile{Path: "C:/" + rel, Size: hw.Copied, SHA256: hw.SHA256(), Method: method})
	return nil
}

func (t *triageWriter) skip(rel, reason string) {
	t.info.Skipped = append(t.info.Skipped, TriageSkip{Path: "C:/" + rel, Reason: reason})
}

// CollectTriage writes triage.zip and returns its record.
func CollectTriage(dest, drive string, log func(string, ...any)) (*Output, *TriageInfo, []string, error) {
	started := NowUTC()
	var warnings []string
	root := drive + `\`
	source := "live system (no shadow copy)"
	sh, err := createShadow(drive)
	if err != nil {
		warnings = append(warnings, err.Error()+"; locked files were exported with reg save / wevtutil instead")
		log("  ! %v", err)
	} else {
		root = sh.Device + `\`
		source = "Volume Shadow Copy " + sh.Device
		log("  shadow copy created: %s", sh.Device)
		defer func() {
			if err := sh.remove(); err != nil {
				log("  ! could not delete the shadow copy %s: %v", sh.ID, err)
			} else {
				log("  shadow copy deleted")
			}
		}()
	}

	out, err := os.Create(dest)
	if err != nil {
		return nil, nil, warnings, err
	}
	defer out.Close()
	bw := bufio.NewWriterSize(out, 4<<20)
	hw := NewHashWriter(bw)
	info := &TriageInfo{Source: source, Counts: map[string]int{}}
	tw := &triageWriter{zw: zip.NewWriter(hw), info: info, log: log}
	list := func(dir string) ([]os.DirEntry, error) { return os.ReadDir(root + filepath.FromSlash(dir)) }
	tmp, _ := os.MkdirTemp("", "elucetic-triage")
	defer os.RemoveAll(tmp)

	for _, tg := range Targets {
		before := len(info.Files)
		for _, pat := range tg.Patterns {
			for _, rel := range Expand(pat, list) {
				full := root + filepath.FromSlash(rel)
				st, err := os.Stat(full)
				if err != nil {
					tw.skip(rel, err.Error())
					continue
				}
				if st.Size() > MaxFileSize {
					tw.skip(rel, fmt.Sprintf("larger than %d GB", MaxFileSize>>30))
					continue
				}
				f, err := os.Open(full)
				if err == nil {
					err = tw.add(rel, f, st.ModTime(), "")
					f.Close()
					if err != nil {
						return nil, nil, warnings, err
					}
					continue
				}
				if sh != nil || !tg.Locked {
					tw.skip(rel, err.Error())
					continue
				}
				// Live fallback for files Windows holds open.
				if m, ferr := exportLocked(rel, tmp); ferr == nil {
					ef, _ := os.Open(m)
					aerr := tw.add(rel, ef, st.ModTime(), exportMethod(rel))
					ef.Close()
					os.Remove(m)
					if aerr != nil {
						return nil, nil, warnings, aerr
					}
				} else {
					tw.skip(rel, "locked: "+ferr.Error())
				}
			}
		}
		info.Counts[tg.Name] = len(info.Files) - before
		log("  %-28s %d file(s)", tg.Name, info.Counts[tg.Name])
	}
	if err := tw.zw.Close(); err != nil {
		return nil, nil, warnings, err
	}
	if err := bw.Flush(); err != nil {
		return nil, nil, warnings, err
	}
	if err := out.Sync(); err != nil {
		return nil, nil, warnings, err
	}
	if len(info.Skipped) > 0 {
		warnings = append(warnings, fmt.Sprintf("%d file(s) could not be collected; see triage.skipped in collection.json",
			len(info.Skipped)))
	}
	return &Output{File: filepath.Base(dest), Kind: "triage", Size: hw.Copied, SHA256: hw.SHA256(), MD5: hw.MD5(),
		Method: "Elucetic Collect triage (" + source + "), KAPE folder layout in zip", StartedUTC: started,
		FinishedUTC: NowUTC(), Details: map[string]string{"files": fmt.Sprint(len(info.Files)),
			"skipped": fmt.Sprint(len(info.Skipped))}}, info, warnings, nil
}

func exportMethod(rel string) string {
	if strings.HasSuffix(strings.ToLower(rel), ".evtx") {
		return "wevtutil epl"
	}
	return "reg save"
}

// exportLocked produces a copy of a locked hive or event log on the live system.
func exportLocked(rel, tmp string) (string, error) {
	lower := strings.ToLower(rel)
	dest := filepath.Join(tmp, fmt.Sprintf("x%d", time.Now().UnixNano()))
	var cmd *exec.Cmd
	switch {
	case strings.HasSuffix(lower, ".evtx"):
		channel := strings.ReplaceAll(strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel)), "%4", "/")
		cmd = exec.Command("wevtutil.exe", "epl", channel, dest+".evtx")
		dest += ".evtx"
	case hiveKey[lower] != "":
		cmd = exec.Command("reg.exe", "save", hiveKey[lower], dest, "/y")
	default:
		return "", errors.New("no live export method for this file")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%s: %s", filepath.Base(cmd.Path), lastLine(string(out), err))
	}
	return dest, nil
}
