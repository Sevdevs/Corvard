# Corvard Platform

*Formerly Wodan.*

A local security workbench for Windows: digital forensics, authorised
penetration testing, serial console access to network gear, and evidence
collection, behind one launcher. Everything runs on this computer and listens
on 127.0.0.1 only.

▶ **[Watch the 3-minute demo](docs/corvard-platform-demo.mp4)**: start-up, evidence collection, a full
forensic case from collection to report, a penetration test, the serial console and shutting down
(all on demo data).

## Get it

```
git clone https://github.com/Sevdevs/Wodan.git
```

Then install Docker Desktop and double-click `Corvard.exe` in the folder.
(Corvard Offense, the first Corvard app, now lives in `Corvard Offense/`, with its full history.)

Or download `corvard-<version>.zip` from the latest
[release](https://github.com/Sevdevs/Wodan/releases/latest) and unzip it.

## Updates

When a new version is released, Corvard Home shows it with what changed, and
you choose: **Update now**, **Later**, or stay on the version you have.
Nothing is installed without that click. Updates are signed; Corvard checks the
signature and every file before installing, backs up the current version
first, never touches your cases, evidence or settings, and goes back by
itself if the new version doesn't start. The ↻ button in Home checks now or
turns automatic checks off. (`release/` has how releases are made.)

## Start and stop

- **Start:** double-click `Corvard.exe`. The browser opens Corvard Home at
  http://127.0.0.1:8760 straight away, and each app comes online on its tile.
  (Docker Desktop is started if needed; the first start after an update builds
  the apps, which takes a few minutes.)
- **Move between apps:** the **Apps** button in every app's top bar, or
  **Alt+W**; **Alt+1** to **Alt+5** jump to Home, Forensics, Offense, Console, Vault.
- **Stop:** **Stop Corvard** in Corvard Home. It warns if work is still running,
  stops every app and closes Corvard. Cases, evidence and records are kept.

## The apps

| Folder | What it is | Runs as |
|---|---|---|
| `Corvard Home` | The start page, app switcher, Stop button, Collect dialog | served by `Corvard.exe` |
| `Corvard Forensics` | Cases, evidence intake with chain of custody, memory (Volatility 3), disk and triage (Dissect), event logs (Hayabusa), fraud analysis, PDF/Word reports | Docker, port 8770 |
| `Corvard Offense` | Authorised penetration testing: engagements and scope, scanning engines, findings, reports | Docker, port 8765 |
| `Corvard Console` | Serial console for switches and routers (for example Cisco over USB or RJ45 console cables) | Windows program, port 8790 |
| `Corvard Vault` | Encrypted secrets for engagements and cases: test accounts, VPN and Wi-Fi keys, API tokens, recovered passwords; auto-lock, self-clearing clipboard, generator, breach check | Windows program, port 8780 |
| `Corvard Collect` | Evidence collector for Windows PCs: memory, triage artefacts, full disk images, every file hashed | run on the PC being examined |
| `Corvard Launcher` | Source of `Corvard.exe` | |

## Collecting evidence

In Corvard Home, click **Collect**:
- **This PC:** answer three questions; Windows asks for administrator rights
  and Corvard Collect saves the collection where Forensics finds it.
- **Another PC:** pick a USB drive; Corvard puts Corvard Collect and your answers
  on it. On the other PC: double-click, choose Yes, done.

Forensics then shows **New collection from <computer>**: one click adds every
file to a case, each checked against the hash recorded at collection.

## Requirements

Windows 10 or 11 and Docker Desktop. The Go programs (`Corvard.exe`, Corvard
Console, Corvard Collect) use the standard library only; see each folder's README
for building and testing.

## Safety

- Every app listens on 127.0.0.1 only and refuses requests addressed to any
  other host name (DNS rebinding).
- Changes need a per-launch token held only by the app's own page, and requests
  from other websites are refused (`Sec-Fetch-Site`).
- Forensics never modifies evidence: it hashes, copies or verifies in place,
  makes copies read-only, and seals every step into an HMAC hash chain.
- Offense refuses to scan anything outside the scope of an active, dated
  engagement, checked both when a scan is submitted and again just before it runs.
