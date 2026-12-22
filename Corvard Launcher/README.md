# Corvard Launcher

Source of `Corvard.exe` (Go, standard library only).

Corvard.exe sits in the Corvard Platform folder and treats every subfolder that has a `corvard-app.json` as a Corvard app.

**Double-click:** starts the Corvard control centre (`Corvard.exe -agent`, in the background with no window) unless it is already running, and opens Corvard Home in the browser straight away. The window closes by itself.

**The control centre** (`agent.go`, `agent_windows.go`, `main.go`):
1. Serves Corvard Home on http://127.0.0.1:8760 (from `Corvard Home/site`), plus `nav.js`, the app switcher every app includes.
2. Starts the native apps first (Console and Vault don't need Docker, so they are usable straight away). Then starts Docker Desktop if needed (and resumes it if paused), runs `docker compose up -d --build` for each Docker app, and starts each native app (`"kind": "native"`, such as Corvard Console) in the background.
3. Checks every app's health every two seconds; Home shows each one as Starting, Online, Not running or Didn't start, with the reasons under Activity. It also logs to `Corvard Home/logs/corvard.log`.
4. **Stop Corvard** in Home warns if Forensics is still working (hashing or analysing evidence), then stops the native apps and runs `docker compose down` for each Docker app (data volumes are kept), and the control centre ends. If an app is still being started (a Docker build, say), Stop waits for that step instead of running both at once.
5. **Start again** under a tile restarts one app that failed or stopped on its own, without restarting the rest.
6. **Collect** in Home: starts Corvard Collect on this PC with the examiner's answers (Windows asks for administrator rights; the collection is saved into Forensics' evidence folder), or writes a collection kit to a USB drive (`kit.go`: Corvard Collect, checked against the original by SHA-256, its answers in `collect-job.json`, and a `READ ME.txt`).

7. **Updates** (`update.go`, `update_windows.go`): about every six hours (and 20 seconds after starting) the control centre asks GitHub for the latest release of Sevdevs/Corvard. Home then shows the new version and what changed, and the examiner chooses **Update now**, **Later** (asks again tomorrow) or **Stay on** the current version (not offered again until a newer one comes out). The ↻ button in Home turns automatic checks off or on, checks now, and installs a version that was skipped. Nothing is ever installed without that click, and nothing about the examiner or their cases is sent.

   Installing: the release's manifest must carry a valid Ed25519 signature from the Corvard release key (its public half is built into Corvard.exe), may only name Corvard's program files (never cases, evidence, settings, logs or `.env`), and every file in the downloaded zip must match its size and SHA-256 in the manifest. Only then are the apps stopped; the files being replaced are copied to `Corvard Home/updates/backup-<version>` first, and the new Corvard.exe is started. If it doesn't answer within three minutes, the backup is put back and the previous version started again. If it starts but an app doesn't, Home offers **Go back**. Releases are made with `release/` at the top of the repository.

Updating from Corvard 1.0: the old Corvard Home container (nginx on port 8760) is removed automatically.

Tools (`"kind": "tool"`, such as Corvard Collect) are never started by the control centre on its own.

Build it on any OS with Go and Python (with Pillow):

```
python make_resources.py 2.0.0                 # icon, manifest and version details -> rsrc_windows_amd64.syso
go test ./                                      # discovery, the control centre API, collection kits
CORVARD_DEV=300 go test -run TestDevServer ./     # optional: Corvard Home with pretend apps on :8760, to look at
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "../Corvard.exe" .
```
