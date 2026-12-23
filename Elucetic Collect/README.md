# Elucetic Collect

A field acquisition tool for Windows. Run it on the computer you are investigating, from a USB drive, as administrator. Windows asks for permission when it starts.

It collects in order of volatility:

1. **Memory (RAM)** with the WinPmem driver.
   - The driver is signed by Microsoft (Windows Hardware Compatibility Publisher) and embedded in the exe.
   - Elucetic Collect loads it as a temporary driver service and removes it afterwards.
   - Output: `memory.raw`, where gaps between memory ranges are zero-filled, so file offsets equal physical addresses. Volatility 3 reads it directly.
   - The signed WinPmem driver lists at most 20 physical memory ranges. PCs with more (common with large amounts of RAM) are captured using the same map read from the registry (`HARDWARE\RESOURCEMAP\System Resources\Physical Memory`). `collection.json` records which map was used (`memory_range_source`) and how many bytes it covers.
2. **Triage artefacts**, read from a Volume Shadow Copy so files Windows keeps locked (registry hives, event logs, browser databases) are copied consistently.
   - Covers registry hives with their transaction logs, user hives, all event logs, Amcache, prefetch, scheduled tasks, SRUM, the WMI repository, startup folders, PowerShell history, recent files and jump lists, Chrome/Edge/Firefox history, the Recycle Bin index, Defender logs and quarantine, remote-access tool logs, and the hosts file.
   - Output: `triage.zip`, in the KAPE folder layout (`C/Windows/...`).
   - If no shadow copy can be made, locked hives are exported with `reg save` and locked logs with `wevtutil epl`.
3. **Full disk image** (optional): a raw (dd) image of a whole physical disk.
   - Unreadable sectors are zero-filled and listed.
   - A disk with BitLocker is imaged encrypted, even while Windows has it unlocked. Elucetic Collect says so before it starts, because reading the image needs the recovery key.
   - It refuses to image the disk the output folder is on, refuses when there isn't enough free space, and refuses to write images over 4 GB to a FAT32 drive.

Everything lands in `Elucetic-Collections\<HOST>_<UTC time>\` next to the exe, along with:
- **collection.json**: who collected, for which case, from which host (OS, domain, boot time, clock); each output's SHA-256, MD5, method and UTC start and finish times; every triage file's hash; everything that was skipped, and why.
- **collection.log**: everything shown on screen, timestamped.

## Started from Elucetic Home

Elucetic Home's **Collect** tile does the usual cases without the questions:
- **This PC:** Elucetic Home starts Elucetic Collect with your answers (`-job`), Windows asks for administrator rights, and the collection is saved straight into Elucetic Forensics' evidence folder.
- **Another PC:** Elucetic Home copies `EluceticCollect.exe` and your answers (`collect-job.json`) into an `Elucetic Collect` folder on a USB drive, with a `READ ME.txt`. On the other PC, double-click it and choose Yes when Windows asks: it collects without asking anything. Delete `collect-job.json` to be asked instead.

Settings it can't use (a damaged or edited job file) are reported, and Elucetic Collect asks the questions instead.

## Into Elucetic Forensics

Copy the collection folder into Elucetic Forensics' `evidence-inbox` (or the external evidence folder). Forensics shows it as a new collection that can be added to a case in one click. When you add `memory.raw`, `triage.zip` or `disk*.raw` to a case, Elucetic reads `collection.json`. It fills in the type, examiner, host, tool and acquisition time, and checks the file against the SHA-256 recorded at collection time.

## Building

Go 1.27, standard library only:

```
go test ./                       # path matching, hashing, the record, and the memory/disk copy logic with simulated faulty devices
python ../Elucetic\ Launcher/make_resources.py 1.3.1 --product "Elucetic Collect" --filename EluceticCollect.exe \
       --description "Elucetic Collect: forensic acquisition" --admin --out .
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=1.3.1" -o EluceticCollect.exe .
```

`embed/winpmem_x64.sys.gz` is from WinPmem (Velocidex), Apache-2.0: see `embed/WINPMEM-LICENSE.txt` and `embed/WINPMEM-SOURCE.txt`. The acquisition code is a standard-library port of go-winpmem. It also fixes go-winpmem's page-by-page retry, which wrote each retried page to the start of the buffer.
