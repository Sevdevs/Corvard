# Changelog

## 3.0.0.dev19

- **A drive without Windows is no longer a failed analysis.** A second drive used
  only for files now finishes with a note saying what was and wasn't looked at.
- Every library is installed at the exact version that was tested
  (`requirements.lock`), so a rebuild can't bring in an untested one.

## 3.0.0.dev18

- **Reports describe evidence handling truthfully.** Evidence analysed in place was
  described as copied; the report now says how each item was handled, and says so
  when key events are left out.
- **Evidence whose intake failed or was cut off can be tried again** (Try again on
  the Evidence tab); half-written copies are removed.
- **No job stays "running" forever**, and jobs still waiting when the PC went off
  start again by themselves, once.
- A file still being written is refused instead of sealed half-finished.
- Copying stops with a clear message when the drive fills up.
- Analysing evidence on a drive that isn't connected says to connect it.
- Fraud: row numbers are those of your file, employee accounts match with or without
  leading zeros, and "N/A" is no shared account.
- Search boxes keep the cursor while an analysis runs.

## 3.0.0.dev17

- The folder is now `Elucetic Forensics`.

## 3.0.0.dev16 — Elucetic

- **The platform is called Elucetic.**

## 3.0.0.dev15 — full check

- **Your reviews survive a new analysis.** Re-analyse, adding a BitLocker key or adding an employee list used to replace the findings and lose every decision and note on them. They are carried over to the same finding, and the chain of custody says how many.
- **Odd values in evidence no longer stop an analysis.** Zero bytes, damaged characters, over-long names and impossible numbers (common in memory images) are stored in a safe form; the tool's raw output is kept unchanged.
- Switching tabs right after typing in a search box no longer draws the old tab's results over the new one.
- The dashboard's findings count open cases only, as it says.
- A request with an unusable value gets a clear answer instead of an internal error.

## 3.0.0.dev14 — review fixes

- **Other websites can't reach the API**, not even with a plain link or image: the browser's `Sec-Fetch-Site` header must say the request comes from Elucetic's own page (or a typed address). Before, a page elsewhere could load a report link in the background, building a report and writing "report generated / issued" into the chain of custody.
- A source Dissect can't read is described in plain words ("could not be read, so it is missing from the results; the other sources were read") with Dissect's own message after it.

## 3.0.0.dev13 — collections in one click

- **Collections from Elucetic Collect** in the evidence inbox or the external evidence folder are recognised from their `collection.json`. The dashboard, the inbox and the case show "New collection from HOST" with what it holds; one click adds every new file to a case, with the examiner, host, tool, acquisition time and SHA-256 Elucetic Collect recorded. Each file is checked against that hash, sealed into the chain of custody and analysed. Files already in a case, missing files and unsafe names are skipped and listed; unfinished collections are refused. The case's custody records "collection added".
- The collection offers the case whose number the examiner gave in Elucetic Collect.
- The Elucetic app switcher (Alt+W) sits in the top bar when Elucetic.exe is running.

## 3.0.0.dev12

- Docker Desktop's storage reports the maximum size of its virtual disk (about 1 TB), not the free space on the drive it lives on. Elucetic.exe now measures the real free space there and passes it in; Forensics uses the smaller figure, less what it has stored since, to decide whether evidence can be copied or must be analysed in place, so it never fills the system drive.

## 3.0.0.dev11 — large and encrypted disks

- **External evidence folder** (`ELUCETIC_EXTERNAL_EVIDENCE` in `.env`), mounted read-only: files there appear in the inbox marked External.
- **Analysis in place:** evidence from the external folder, or larger than the free space in the evidence store, or where the examiner ticks the option, is hashed once, checked against the acquisition record, sealed and analysed from the read-only original, never copied. Split E01 segments are hashed in place too.
- **Re-verification** re-hashes in-place originals; items over 2 GB are re-hashed as a background job with progress. A disconnected drive is recorded as "evidence not reachable", not as a failed verification.
- **BitLocker:** locked volumes are detected from Dissect's own log and named in a clear message. **Add key** on the evidence card stores a recovery key (checked group by group for typos) or password in a protected key file passed to Dissect with `-K`. Only the key type and a fingerprint are recorded; tool output is scrubbed of the key.
- A wrong key gets its own message, naming the fingerprint of the key that failed.

## 3.0.0.dev10

- The timeline applies the same rule as the process view when it is shown: a process that started during the capture is tagged "during capture", not HIDDEN. Existing cases are corrected without re-running Volatility.

## 3.0.0.dev9

- The process tree, process details and timeline no longer mark a process as hidden when it only looks hidden because it started during the capture; it is tagged "started during capture" instead, matching its P4 finding. Processes hidden before the capture keep the red HIDDEN tag and their P1 finding.

## 3.0.0.dev8 — memory rules tuned on a real 32 GB Windows 11 capture

The live test captured 32.7 GB with Elucetic Collect and analysed it with Volatility (about an hour, most of it malfind). Of its 10 findings, the two P1s and several P2s were artefacts of capturing a live machine or of runtime compilers:
- **Memory smear:** a process that started while the capture was running can be missing from the active process list (copied earlier) yet found by the memory scan (copied later). If it was created between the start of the capture (the image's own system clock) and the end recorded by the acquisition tool, it is a P4 note explaining this, not a P1 hidden process. Processes hidden before the capture are still P1.
- **Volatility truncates process names to 14 characters** (`msedgewebview2`, `MSPCManager.ex`), so the list of programs that compile code at runtime never matched long names. Names are now matched with the truncation allowed for.
- **Runtime-compiler pattern:** 50 or more writable, executable regions with no executable header (here 520 to 903 per process, from a .NET app) is P3, not P2. Injected shellcode is a handful of regions. An executable (MZ) header is still P1 whatever the count.
- **PowerShell** (a .NET program) is P3 with a reminder that it is also a common shellcode loader and its command line is shown; encoded commands remain P2 through their own rule.
- More runtime-compiling programs are known: .NET (`dotnet`), Electron, Steam's web helper, Spotify, Windows Search and Widgets, new Teams.

## 3.0.0.dev7 — tuned on a real Windows 11 PC

The first live test (an Elucetic Collect triage of a real Windows 11 PC: 26,212 artefacts, 387 event logs) raised 119 disk findings, 111 of them P3 and almost all routine software. On the same data the rules now raise 20, with every P1 and P2 unchanged:
- **Installers and updaters** that run from Temp or Downloads are recognised by name (setup, installer, updater, redist…) or by the folders their frameworks unpack into (NSIS, Inno Setup, MSI/WiX, 7-Zip, Edge Update, WinGet, DirectX), and reported as one P4 summary. Other programs run from these folders stay P3.
- **One finding per program**, listing every folder it ran from, instead of one per folder.
- **Downloads:** executables over HTTPS from named sites are one P4 summary. Bare IP or plain HTTP stays P2; anonymous file-sharing and paste sites (transfer.sh, raw.githubusercontent.com, Discord CDN, ngrok and others) are now P3.
- **Startup entries:** Defender's own platform folder is not flagged; programs installed per user (AppData\Local\Programs) are one P4 summary. Suspicious commands are still P1 wherever they run from.

## 3.0.0.dev6 — Forensics phase 6: PDF and Word reports

- **Report menu:** open the report in the browser, or download it as a **PDF** (A4, page numbers, case number on every page) or a **Word** document (.docx) you can edit.
- Each PDF or Word file's SHA-256 is sealed into the chain of custody as "report issued", so any copy can later be matched to what was issued. The hash is also returned in the `X-Report-SHA256` header.
- The PDF renderer never loads anything: no network, no local files, even if evidence text contains markup. Control characters in evidence text are replaced, so Word always opens the file.
- Findings now print their evidence fields for every source, not only memory: payee, rows, account, totals and so on.
- **Key events** include payments flagged P1 or P2.
- The methodology shows one section per evidence item and analysis (the latest run) and says how many runs there were.
- Fixed: the report menu opened behind the case tabs.

## 3.0.0.dev5 — Forensics phase 5: fraud analysis

- **Transactions** evidence: CSV or Excel payment exports. Columns are found by name. South African amounts and day/month/year dates are understood; the date order is decided per file.
- **Employee list** evidence: staff bank accounts. Adding one re-tests every transaction file in the case.
- **Ten fraud tests:** employee bank account (P1), duplicate payment (P1), split payments under an approval limit (P1), shared bank account (P2), near-duplicate (P2), consecutive invoices, round amounts, large payment to a new payee, weekend payments and Benford's law (P3).
- Measured on clean simulated ledgers: about 0.2 false findings per ledger.
- New **Transactions** tab (flagged only or all, search), a fraud summary on each evidence card, and flagged payments on the timeline.
- The examination report describes the fraud tests in its methodology.

## 3.0.0.dev4 — Forensics phase 4: Elucetic Collect integration

- **Elucetic Collect** is the new field acquisition tool (in its own folder). It captures memory, triage artefacts and full disk images, and writes `collection.json`.
- In the evidence inbox, files recorded by Elucetic Collect are marked. Adding one fills in the type, examiner, host, tool and acquisition time from the record, and passes the SHA-256 recorded at collection time, so Elucetic checks the file received against it.

## 3.0.0.dev3 — Forensics phase 3: disk images and triage collections

- **Disk images:** E01/Ex01, raw/dd, VMDK and VHD/VHDX, through Dissect (Fox-IT).
  - Split E01 images: pick the `.E01` and every segment (`.E02` … `.E99`, `.EAA` …) is taken in alongside it.
  - Each segment is hashed, copied, verified and sealed separately. Re-verify checks every segment.
- **Triage collections:** a zip of a KAPE, Velociraptor or Elucetic Collect folder.
- **Windows artefacts** from 20 sources:
  - Persistence: Run keys, services, scheduled tasks, WMI consumers.
  - Execution: prefetch, Amcache, Shimcache, BAM, UserAssist.
  - User activity: PowerShell history, browser history and downloads, LNK files, the Recycle Bin.
  - USB devices, accounts, Defender quarantine and exclusions, remote-access tool logs.
- **System summary:** hostname, domain, OS version, IP addresses, time zone, install date.
- **Event logs found inside the image** are copied out and scanned by Hayabusa in the same run.
- **New detection rules:**
  - Attacker tools by name, from any execution source (Mimikatz, Rubeus, SharpHound, rclone, chisel, PsExec and others).
  - Look-alike system-binary names.
  - Services that launch a command shell.
  - Persistence that runs encoded or hidden PowerShell, script hosts or download utilities.
  - Persistence and execution from high-risk folders. Common per-user locations are summarised, not flagged one by one.
  - PowerShell history showing credential theft, downloads, encoded commands, staging and exfiltration, reconnaissance, or Defender tampering.
  - Executable downloads, judged riskier when served from a bare IP or plain HTTP.
  - Defender exclusions and quarantined items.
  - USB storage.
- New **Artefacts** tab: filter by category, and search by program, path, user or URL. Artefacts appear on the timeline.
- A Dissect source that crashes on unusual data becomes a warning; the rest of the analysis carries on.
- Tested with real Dissect on a triage zip, a raw MBR+NTFS disk image and a 14-segment E01. All three were built from real registry hives (the SANS "shieldbase" workstation) and real prefetch files, plus intrusion artefacts written in their genuine Windows formats. Real-data catch: the user ran `C:\dllhot.exe`, a look-alike of `dllhost.exe`.

## 3.0.0.dev2 — Forensics phase 2: Windows event logs

- Event-log evidence: one `.evtx` file, or a `.zip` of them. Zips are unpacked safely: only `.evtx` files, no path tricks, with a size cap.
- **Hayabusa** 4.4.0, with the Sigma and Hayabusa rule sets pinned to a fixed commit, scans every log. It is built from source into the image.
- Each rule matched on a computer becomes one finding. Priority follows the rule level: critical → P1, high → P2, medium → P3, low → P4. Each finding carries its MITRE ATT&CK tactics and techniques, first and last time seen, example events and record IDs.
- New **Event logs** tab: every match, worst first, filterable by level and searchable by rule or computer. Click a match to see all its fields.
- Log alerts and log events appear on the case timeline. Critical and high alerts appear in the report's key events.
- The report's methodology section names the Hayabusa version, the rules commit, the match counts and the output hash.
- Every time is UTC. Database sessions are forced to UTC, so times never depend on the server's time zone.
- Tested against the real Hayabusa and the public EVTX-ATTACK-SAMPLES library. On its 278 attack logs: 5,393 matches, 573 findings, 12 at P1.

## 3.0.0.dev1 — Elucetic platform, Forensics phase 1

- New platform: shared core plus modules. Forensics is the first module; Offense follows.
- Cases with authority, legal basis, reference and scope; case numbers `WF-YYYY-NNNN`.
- Evidence intake from a read-only inbox:
  - SHA-256 and MD5 hashes, a verified read-only working copy, an optional acquisition-hash check;
  - re-verification on demand.
- Chain of custody sealed in a keyed hash chain; report anchors can be checked later.
- Windows memory analysis with Volatility 3:
  - processes (list + scan + tree + command lines), network, injected code;
  - "Hunt Evil" detection rules ranked P1–P4, each with reasons;
  - finding review;
  - unified UTC timeline.
- Forensic examination report (HTML).
- Same interface and theme as Elucetic.
- `Elucetic.exe`: one-click start, open and stop on Windows. No batch files.
