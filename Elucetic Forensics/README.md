# Elucetic Forensics

The forensics app of the Elucetic platform: cases, evidence intake, chain of custody, memory analysis, timeline and examination reports.

## Start it

Double-click **`Elucetic.exe`** in the Elucetic Platform folder, one level up. It starts every Elucetic app and opens Elucetic Home, where you pick **Forensics**. You can also go directly to http://127.0.0.1:8770. The Elucetic logo and **All Elucetic apps** lead back to Elucetic Home.

Elucetic only listens on 127.0.0.1. Its database and queue are not reachable from outside the Docker network.

## Forensics, phase 1

**Cases.** A case records the title, the investigator, who authorised the work, the legal basis (consent, court order, employer policy, contract or incident-response mandate), the reference and the scope. A case cannot be opened without them.

**Evidence intake.** Copy acquired files into `evidence-inbox/`. Elucetic mounts that folder read-only, so it cannot change an original. When you add a file to a case, Elucetic:
- streams it once and computes SHA-256 and MD5;
- writes a working copy into its evidence store and re-hashes the copy;
- makes the copy read-only.

It also checks the hash from your acquisition tool if you supply one. Every step is sealed into the chain of custody. **Re-verify** proves later that the working copy is unchanged.

**Memory analysis (Windows).** Uses Volatility 3 to run `info`, `pslist`, `psscan`, `pstree`, `cmdline`, `netscan` and `malfind`. The raw output is fingerprinted, then correlated with "Hunt Evil" rules that rank findings P1 (investigate now) to P4 (note):

| Rule | Tier |
|---|---|
| Process hidden from the active list (found only by scanning memory) | P1 |
| Executable (MZ) injected into another process | P1 |
| More than one copy of a singleton (lsass, services, wininit…) | P1 |
| Name one character away from a system binary (`scvhost.exe`) | P1 |
| System binary running from the wrong folder | P1 |
| Office application spawning a shell, escalated if the shell talks to the internet | P2 → P1 |
| System process with the wrong parent (PID-reuse aware) | P2 |
| Encoded / hidden PowerShell (the command is decoded for you) | P2 |
| Living-off-the-land binary with an internet connection | P2 |
| Executable private memory, and browser JIT regions | P2 / P3 |
| Program running from a user-writable folder | P3 |

Each finding states why it fired. Review each one as confirmed, benign or false positive. Reviews are sealed too.

**Windows event logs.** Add one `.evtx` file, or a `.zip` of them (for example a whole `winevt\Logs` folder), as evidence of type **Logs**. Hayabusa scans them with the Sigma and Hayabusa rule sets (several thousand rules). Repeated matches of one rule on one computer are grouped into a single finding, ranked by the rule's level: critical → P1, high → P2, medium → P3, low → P4. Each finding carries its MITRE ATT&CK tactics and techniques, when it was first and last seen, and example events. The **Event logs** tab lists every match and opens each one's full event fields.

**Disk images and triage collections.** Add an E01, raw/dd, VMDK or VHDX image as evidence of type **Disk image**. For a split E01, pick the `.E01`: the other segments come along automatically. Add a zip of a KAPE, Velociraptor or Elucetic Collect folder as **Triage collection**. Dissect identifies the system (hostname, domain, OS, IP addresses, time zone) and extracts Windows artefacts from 20 sources:
- persistence: Run keys, services, scheduled tasks, WMI consumers;
- execution: prefetch, Amcache, Shimcache, BAM, UserAssist;
- user activity: PowerShell history, browser history and downloads, LNK files, the Recycle Bin;
- USB devices, accounts, Defender quarantine and exclusions, remote-access logs.

The event logs inside the image go through Hayabusa automatically. Detection rules then flag:
- attacker tools by name;
- look-alike system binaries;
- services that launch a command shell;
- suspicious persistence;
- dangerous PowerShell history;
- risky downloads;
- Defender exclusions;
- USB storage.

The **Artefacts** tab lists everything, by category, with search.

**Fraud analysis.** Add a payment or transaction export (CSV or Excel, as exported from Sage, Pastel, SAP, a bank or a claims system) as evidence of type **Transactions**. Elucetic recognises the columns by name (date, amount, payee, bank account, reference, captured by) and reads South African amounts (`R 1 234,56`) and day/month/year dates. Add a list of staff bank accounts as **Employee list**, and every transaction file in the case is checked against it. Tests:

| Test | Tier |
|---|---|
| Payee paid into an employee's bank account | P1 |
| Same payee, amount and reference paid twice | P1 |
| Payments split to stay under an approval limit (3+ within 14 days) | P1 |
| Different payees sharing one bank account | P2 |
| Same payee and amount within 30 days | P2 |
| Consecutive invoice numbers from one supplier | P3 |
| Mostly round-thousand amounts | P3 |
| Large first payment to a little-used payee | P3 |
| Weekend payments | P3 |
| Benford's law first-digit test (300+ amounts) | P3 |

The approval limit is taken from the data (the most common round ceiling). On clean simulated ledgers, these tests raise about one false finding in five ledgers. The **Transactions** tab lists every payment and the tests it failed, with row numbers from the original file.

**Views:** process tree (hidden and exited processes marked), network connections (internet addresses highlighted), a UTC timeline across processes, network, event logs, artefacts, flagged payments, findings and acquisition, and the full custody record.

**Report.** Open it in the browser, or download it as a PDF (A4) or a Word document to edit. Each downloaded file's SHA-256 is sealed into the chain of custody. The examination report contains:
- case and authority;
- evidence inventory with hashes;
- findings with reasons;
- key events;
- methodology and tool versions, with artifact hashes;
- chain of custody;
- an integrity anchor that the Integrity page can check later.

**Large evidence, analysed in place.** Disk images are often too large to copy into Elucetic's evidence store (it lives in Docker's storage on the system drive). Keep them on an external drive and point Elucetic at that folder: create a file named `.env` in the Elucetic Forensics folder containing

    ELUCETIC_EXTERNAL_EVIDENCE=E:/Elucetic-Collections

and open Elucetic.exe again. The folder is mounted read-only, and its files appear in the evidence inbox marked **External**. Evidence from there, and any file larger than the free space in the evidence store, is hashed once (SHA-256 and MD5), checked against the acquisition record, sealed, and analysed directly from the read-only original instead of being copied. Re-verify re-hashes the original; large items are re-hashed as a background job. If the drive is not connected, Elucetic says so instead of reporting a failed verification, and the launcher starts Forensics without the external folder.

**BitLocker.** A disk whose volumes are encrypted with BitLocker is recognised as such: the analysis says which volumes are locked, and the evidence card offers **Add key**. Enter the 48-digit recovery key (from the owner's Microsoft account, Active Directory, Intune or a printout) or the password; each group of the recovery key is checked for typos before it is used. The key is kept in a protected file in Elucetic's data folder and given to Dissect as a key file, never on a command line. The case, reports and chain of custody record only that a key was added and a 12-character fingerprint of it, and any tool output Elucetic keeps is scrubbed of it.

## Integrity

Every case, evidence, analysis and review event is sealed into a keyed hash chain (HMAC-SHA-256). Editing or deleting a sealed record breaks the chain, and the Integrity page shows where. The key lives in the Elucetic data volume.

## Development

```
pip install -r requirements.txt pytest httpx
python -m pytest            # SQLite, tasks inline, a fake Volatility replaying real output shapes
```

`elucetic-app.json` describes this app to the platform launcher (name, tile, URL, health check, Docker project). Elucetic.exe's source is in the `Elucetic Launcher` folder.

## Licences of bundled tools

Volatility 3 is under the Volatility Software License. Elucetic runs it as a separate program and does not modify it.
