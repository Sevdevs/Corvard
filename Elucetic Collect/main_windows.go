//go:build windows

// Elucetic Collect: run on a suspect Windows PC, as administrator, from a USB
// drive. Captures RAM, a triage collection of key artefacts and optionally a
// full disk image, in order of volatility, and writes a collection record
// (collection.json) with every hash. Copy the output folder into Elucetic
// Forensics' evidence-inbox.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var version = "1.3.1"

var (
	stdin              = bufio.NewReader(os.Stdin)
	logFile  io.Writer = io.Discard
	vtOK     bool
	k32      = syscall.NewLazyDLL("kernel32.dll")
	procMode = k32.NewProc("SetConsoleMode")
	procGetM = k32.NewProc("GetConsoleMode")
	procStdH = k32.NewProc("GetStdHandle")
	procTitl = k32.NewProc("SetConsoleTitleW")
	adv      = syscall.NewLazyDLL("advapi32.dll")
	procTokI = adv.NewProc("GetTokenInformation")
)

func setupConsole() {
	procTitl.Call(uintptr(unsafe.Pointer(utf16("Elucetic Collect"))))
	h, _, _ := procStdH.Call(uintptr(0xFFFFFFF5))
	var m uint32
	if r, _, _ := procGetM.Call(h, uintptr(unsafe.Pointer(&m))); r != 0 {
		if r, _, _ := procMode.Call(h, uintptr(m|4)); r != 0 {
			vtOK = true
		}
	}
}

func c(code, s string) string {
	if !vtOK {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

var colourRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

// keepAwake stops Windows from going to sleep during a capture, which can take
// hours without anyone touching the PC. It ends with the program.
func keepAwake() {
	runtime.LockOSThread() // the request belongs to this thread
	const continuous, systemRequired = 0x80000000, 0x00000001
	k32.NewProc("SetThreadExecutionState").Call(continuous | systemRequired)
}

// logf writes to the console and to collection.log.
func logf(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	fmt.Println(line)
	fmt.Fprintf(logFile, "%s  %s\n", time.Now().UTC().Format("2006-01-02 15:04:05Z"), colourRE.ReplaceAllString(line, ""))
}

func ask(prompt, def string) string {
	if def != "" {
		fmt.Printf("  %s [%s]: ", prompt, def)
	} else {
		fmt.Printf("  %s: ", prompt)
	}
	s, _ := stdin.ReadString('\n')
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	return s
}

func pause(msg string) {
	fmt.Print("\n  " + msg)
	stdin.ReadString('\n')
}

func elevated() bool {
	var token syscall.Token
	if err := syscall.OpenProcessToken(mustProc(), syscall.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	var elev, n uint32
	r, _, _ := procTokI.Call(uintptr(token), 20, uintptr(unsafe.Pointer(&elev)), 4, uintptr(unsafe.Pointer(&n))) // TokenElevation
	return r != 0 && elev != 0
}

func mustProc() syscall.Handle { h, _ := syscall.GetCurrentProcess(); return h }

func hostInfo() HostInfo {
	h := HostInfo{ClockUTC: NowUTC(), SystemDrv: os.Getenv("SystemDrive")}
	h.Hostname, _ = os.Hostname()
	out, err := powershell(time.Minute, `$o=Get-CimInstance Win32_OperatingSystem; $c=Get-CimInstance Win32_ComputerSystem;`+
		`[pscustomobject]@{os="$($o.Caption) $($o.Version) build $($o.BuildNumber)"; domain=$c.Domain;`+
		` user="$env:USERDOMAIN\$env:USERNAME"; tz=(Get-TimeZone).Id;`+
		` boot=$o.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')} | ConvertTo-Json -Compress`)
	if err == nil {
		var v struct{ OS, Domain, User, TZ, Boot string }
		if json.Unmarshal([]byte(out), &v) == nil {
			h.OS, h.Domain, h.User, h.Timezone, h.BootTime = v.OS, v.Domain, v.User, v.TZ, v.Boot
		}
	}
	return h
}

func gb(n uint64) string { return fmt.Sprintf("%.1f GB", float64(n)/(1<<30)) }

func progressBar(label string) func(done, total uint64) {
	last := time.Time{}
	return func(done, total uint64) {
		if time.Since(last) < 500*time.Millisecond && done < total {
			return
		}
		last = time.Now()
		pct := 0.0
		if total > 0 {
			pct = float64(done) / float64(total) * 100
		}
		fmt.Printf("\r  %s %5.1f%%  %s of %s   ", label, pct, gb(done), gb(total))
		if done >= total {
			fmt.Println()
		}
	}
}

func main() {
	jobPath := flag.String("job", "", "answers saved by Elucetic Home (collect-job.json)")
	flag.Parse()
	setupConsole()
	keepAwake()
	fmt.Println()
	fmt.Println(c("1;38;5;141", "  ELUCETIC COLLECT") + c("90", "  ·  version "+version))
	fmt.Println(c("90", "  Captures memory, key artefacts and (optionally) a full disk image for Elucetic Forensics."))
	fmt.Println()
	if !elevated() {
		fmt.Println(c("31", "  × Elucetic Collect must run as administrator."))
		fmt.Println("    Right-click EluceticCollect.exe and choose 'Run as administrator'.")
		pause("Press Enter to close.")
		os.Exit(1)
	}

	host := hostInfo()
	fmt.Printf("  This computer: %s", c("1", host.Hostname))
	if host.Domain != "" {
		fmt.Printf(" (%s)", host.Domain)
	}
	fmt.Printf("\n  %s · clock %s\n\n", host.OS, host.ClockUTC)

	// Saved answers: from Elucetic Home on this PC (-job), or on a USB drive
	// prepared by Elucetic Home (collect-job.json beside this program).
	exe, _ := os.Executable()
	var job *Job
	if *jobPath == "" {
		if p := filepath.Join(filepath.Dir(exe), JobFile); fileExists(p) {
			*jobPath = p
		}
	}
	if *jobPath != "" {
		j, err := LoadJob(*jobPath)
		if !strings.EqualFold(filepath.Base(*jobPath), JobFile) {
			_ = os.Remove(*jobPath) // a one-off job from Elucetic Home
		}
		if err != nil {
			fmt.Println(c("33", "  ! The saved settings could not be used ("+err.Error()+"), so Elucetic Collect will ask instead."))
			fmt.Println()
		} else {
			job = &j
		}
	}

	var examiner, caseRef, notes, diskChoice string
	var doMem, doTriage, doDisk bool
	if job != nil {
		examiner, caseRef, notes = job.Examiner, job.CaseRef, job.Notes
		doMem, doTriage, doDisk, diskChoice = job.Memory, job.Triage, job.Disk != "", job.Disk
		fmt.Println("  Settings from Elucetic Home:")
		fmt.Printf("    Examiner: %s\n", examiner)
		if caseRef != "" {
			fmt.Printf("    Case reference: %s\n", caseRef)
		}
		fmt.Printf("    Collecting: %s\n", job.What())
	} else {
		for examiner == "" {
			examiner = ask("Examiner (your name)", "")
		}
		caseRef = ask("Case reference (e.g. WF-2026-0001)", "")
		notes = ask("Notes (optional)", "")
		fmt.Println()
		fmt.Println("  What should be collected?")
		fmt.Println("    1) Memory and triage artefacts (recommended)")
		fmt.Println("    2) Memory only")
		fmt.Println("    3) Triage artefacts only")
		fmt.Println("    4) Memory, triage artefacts and a full disk image")
		choice := ask("Choose 1-4", "1")
		doMem, doTriage, doDisk, diskChoice = choice != "3", choice != "2", choice == "4", "ask"
	}

	base := filepath.Join(filepath.Dir(exe), "Elucetic-Collections")
	if job != nil && job.Output != "" {
		base = job.Output
	}
	outDir := filepath.Join(base, SafeName(host.Hostname)+"_"+time.Now().UTC().Format("20060102T150405Z"))
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Println(c("31", "  × Could not create the output folder: "+err.Error()))
		pause("Press Enter to close.")
		os.Exit(1)
	}
	lf, _ := os.Create(filepath.Join(outDir, "collection.log"))
	if lf != nil {
		logFile = lf
		defer lf.Close()
	}
	rec := &Record{Tool: toolName, Version: version, Examiner: examiner, CaseRef: caseRef, Notes: notes, Host: host,
		StartedUTC: NowUTC(), Outputs: []Output{}, Warnings: []string{}}
	save := func() {
		if err := rec.Save(filepath.Join(outDir, "collection.json")); err != nil {
			logf("  ! could not write collection.json: %v", err)
		}
	}
	save()
	logf("")
	logf("  Output folder: %s", outDir)

	var disk *Disk
	if doDisk {
		disks, err := ListDisks()
		if err != nil {
			rec.Warnings = append(rec.Warnings, err.Error())
			logf("  ! %v (disk image skipped)", err)
		} else {
			outDisk := DiskOfPath(outDir)
			fmt.Println()
			fmt.Println("  Disks:")
			for _, d := range disks {
				tag := ""
				if d.IsBoot {
					tag = " (Windows is on this disk)"
				}
				if d.Number == outDisk {
					tag = " (the output folder is on this disk: cannot image it)"
				}
				fmt.Printf("    %d) %s  %s  %s%s\n", d.Number, d.FriendlyName, gb(uint64(d.Size)), d.BusType, tag)
			}
			def := ""
			for _, d := range disks {
				if d.IsBoot && d.Number != outDisk {
					def = strconv.Itoa(d.Number)
				}
			}
			pick := -1
			if diskChoice == "boot" {
				for _, d := range disks {
					if d.IsBoot {
						pick = d.Number
					}
				}
				logf("  Imaging the disk Windows is on (disk %d), as set in Elucetic Home", pick)
			} else {
				if n, err := strconv.Atoi(ask("Disk number to image", def)); err == nil {
					pick = n
				}
			}
			for i := range disks {
				if disks[i].Number == pick {
					disk = &disks[i]
				}
			}
			// The memory image and the triage zip are written first, to the same drive.
			need := uint64(1 << 30)
			if disk != nil {
				need += uint64(disk.Size)
			}
			if doMem {
				need += PhysicalMemory()
			}
			if doTriage {
				need += 2 << 30
			}
			switch {
			case disk == nil:
				logf("  ! no such disk; disk image skipped")
				rec.Warnings = append(rec.Warnings, "disk image skipped: no disk chosen")
			case disk.Number == outDisk:
				logf("  ! the output folder is on disk %d; the image would overwrite evidence. Disk image skipped.", disk.Number)
				rec.Warnings = append(rec.Warnings, "disk image skipped: output folder is on the disk to be imaged")
				disk = nil
			case FreeSpace(outDir) < need:
				logf("  ! not enough free space: everything together needs %s and %s is free. Disk image skipped.", gb(need), gb(FreeSpace(outDir)))
				rec.Warnings = append(rec.Warnings, "disk image skipped: not enough free space on the output drive")
				disk = nil
			case strings.HasPrefix(strings.ToUpper(FileSystem(outDir)), "FAT") && disk.Size >= 4<<30:
				logf("  ! the output drive is %s, which cannot hold files over 4 GB. Format it as exFAT or NTFS. Disk image skipped.",
					FileSystem(outDir))
				rec.Warnings = append(rec.Warnings, "disk image skipped: output drive is FAT32")
				disk = nil
			default:
				if n := disk.BitLocker(); n > 0 {
					w := bitLockerWarning(disk.Number, n)
					logf("  ! %s.", w)
					logf("    If this PC has the drive unlocked, this shows its key (as administrator): manage-bde -protectors -get <drive letter>:")
					rec.Warnings = append(rec.Warnings, w)
				}
			}
		}
	}

	// 1. Memory: most volatile, first.
	if doMem {
		logf("")
		logf("  » Capturing memory (%s installed)", gb(PhysicalMemory()))
		if FreeSpace(outDir) < PhysicalMemory()+(512<<20) {
			logf("  ! not enough free space for the memory image (free: %s). Memory skipped.", gb(FreeSpace(outDir)))
			rec.Warnings = append(rec.Warnings, "memory skipped: not enough free space on the output drive")
		} else if strings.HasPrefix(strings.ToUpper(FileSystem(outDir)), "FAT") && PhysicalMemory() >= 4<<30 {
			logf("  ! the output drive is FAT32 and cannot hold a %s memory image. Use an exFAT or NTFS drive. Memory skipped.",
				gb(PhysicalMemory()))
			rec.Warnings = append(rec.Warnings, "memory skipped: output drive is FAT32")
		} else if res, err := CaptureMemory(filepath.Join(outDir, "memory.raw"), progressBar("memory")); err != nil {
			logf("  × memory capture failed: %v", err)
			rec.Warnings = append(rec.Warnings, "memory capture failed: "+err.Error())
		} else {
			rec.Outputs = append(rec.Outputs, res.Output)
			logf("  √ memory.raw  %s  sha256 %s", gb(uint64(res.Size)), res.SHA256)
			if strings.HasPrefix(res.Details["memory_range_source"], "registry") {
				logf("    %d memory ranges, read from the Windows registry (the driver's own table holds at most 20)", len(res.Ranges))
			}
			if mapped, inst := TotalLength(res.Ranges), PhysicalMemory(); inst > 0 && mapped < inst*3/4 {
				w := fmt.Sprintf("memory map covers %s of %s installed; firmware or graphics may reserve the rest, but check the image",
					gb(mapped), gb(inst))
				logf("    ! %s", w)
				rec.Warnings = append(rec.Warnings, w)
			}
			if res.BadPage > 0 {
				logf("    %d page(s) could not be read and were zero-filled", res.BadPage)
			}
		}
		save()
	}

	// 2. Triage artefacts.
	if doTriage {
		logf("")
		logf("  » Collecting triage artefacts from %s", host.SystemDrv)
		out, info, warns, err := CollectTriage(filepath.Join(outDir, "triage.zip"), host.SystemDrv, logf)
		rec.Warnings = append(rec.Warnings, warns...)
		if err != nil {
			logf("  × triage collection failed: %v", err)
			rec.Warnings = append(rec.Warnings, "triage collection failed: "+err.Error())
		} else {
			rec.Outputs = append(rec.Outputs, *out)
			rec.Triage = info
			logf("  √ triage.zip  %d files, %d skipped  sha256 %s", len(info.Files), len(info.Skipped), out.SHA256)
		}
		save()
	}

	// 3. Full disk image.
	if disk != nil {
		logf("")
		logf("  » Imaging disk %d: %s (%s). This takes a long time.", disk.Number, disk.FriendlyName, gb(uint64(disk.Size)))
		out, err := ImageDisk(*disk, filepath.Join(outDir, fmt.Sprintf("disk%d.raw", disk.Number)), progressBar("disk"))
		if err != nil {
			logf("  × disk imaging failed: %v", err)
			rec.Warnings = append(rec.Warnings, "disk imaging failed: "+err.Error())
		} else {
			rec.Outputs = append(rec.Outputs, *out)
			logf("  √ %s  %s  sha256 %s", out.File, gb(uint64(out.Size)), out.SHA256)
			if out.Details["unreadable_sectors"] != "0" {
				logf("    %s sector(s) could not be read and were zero-filled", out.Details["unreadable_sectors"])
			}
		}
		save()
	}

	rec.FinishedUTC = NowUTC()
	save()
	logf("")
	if len(rec.Outputs) == 0 {
		logf("%s", c("31", "  × Nothing was collected. See the messages above."))
	} else {
		logf("%s", c("32", "  √ Collection complete."))
		if job != nil && job.Output != "" {
			logf("    Saved where Elucetic Forensics looks for evidence. Open Forensics to add it to a case:")
		} else {
			logf("    Copy this folder into Elucetic Forensics' evidence folder, then open Forensics to add it to a case:")
		}
		logf("    %s", outDir)
	}
	for _, w := range rec.Warnings {
		logf("%s", c("33", "    ! "+w))
	}
	pause("Press Enter to close.")
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}
