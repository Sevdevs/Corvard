# Wodan Launcher

Source of `Wodan.exe` (Go, standard library only).

Wodan.exe sits in the Wodan Platform folder and treats every subfolder that has a `wodan-app.json` as a Wodan app.

**Double-click:** starts the Wodan control centre (`Wodan.exe -agent`, in the background with no window) unless it is already running, and opens Wodan Home in the browser straight away. The window closes by itself.

**The control centre** (`agent.go`, `agent_windows.go`, `main.go`):
1. Serves Wodan Home on http://127.0.0.1:8760 (from `Wodan Home/site`), plus `nav.js`, the app switcher every app includes.
2. Starts Docker Desktop if needed (and resumes it if paused), runs `docker compose up -d --build` for each Docker app, and starts each native app (`"kind": "native"`, such as Wodan Console) in the background.
3. Checks every app's health every two seconds; Home shows each one as Starting, Online, Not running or Didn't start, with the reasons under Activity. It also logs to `Wodan Home/logs/wodan.log`.
4. **Stop Wodan** in Home warns if Forensics is still working (hashing or analysing evidence), then stops the native apps and runs `docker compose down` for each Docker app (data volumes are kept), and the control centre ends. If an app is still being started (a Docker build, say), Stop waits for that step instead of running both at once.
5. **Start again** under a tile restarts one app that failed or stopped on its own, without restarting the rest.
6. **Collect** in Home: starts Wodan Collect on this PC with the examiner's answers (Windows asks for administrator rights; the collection is saved into Forensics' evidence folder), or writes a collection kit to a USB drive (`kit.go`: Wodan Collect, checked against the original by SHA-256, its answers in `collect-job.json`, and a `READ ME.txt`).

Updating from Wodan 1.0: the old Wodan Home container (nginx on port 8760) is removed automatically.

Tools (`"kind": "tool"`, such as Wodan Collect) are never started by the control centre on its own.

Build it on any OS with Go and Python (with Pillow):

```
python make_resources.py 1.2.0                 # icon, manifest and version details -> rsrc_windows_amd64.syso
go test ./                                      # discovery, the control centre API, collection kits
WODAN_DEV=300 go test -run TestDevServer ./     # optional: Wodan Home with pretend apps on :8760, to look at
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "../Wodan.exe" .
```
