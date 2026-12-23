# Elucetic Console

A serial console for switches, routers and firewalls (for example a Cisco
Catalyst 3560-CX), shown as a web page on this PC. Double-click
`EluceticConsole.exe`: it opens `http://127.0.0.1:8790/` in your browser.
It is also part of the Elucetic Platform: `Elucetic.exe` starts it in the background
(`-background`: no window, no new browser tab) and Elucetic Home has a Console
tile. Stopping Elucetic from `Elucetic.exe` stops it too.

- **Connect:** pick the COM port and speed (Cisco: 9600 baud, 8N1, no flow
  control) and click Connect. Type straight into the black area, or use the
  command line at the bottom. Buttons send keys a browser can't easily send:
  Break, Ctrl+C, Ctrl+Z, Ctrl+Shift+6, Tab, `?` and Space for `--More--`.
- **What Windows sees:** COM ports and USB devices, including devices without a
  working driver (shown in red), so you can tell a cable problem from a driver
  problem.
- **Session log:** everything the device sends is saved to
  `console-logs\<time>_<port>.log` beside the program, a record of the session
  and an easy way to keep a `show running-config`.

If a port stops answering (a USB console that has wedged, for example), opening
it gives up after 6 seconds with a message instead of freezing.

Safety: the page listens on 127.0.0.1 only, every request needs the page's own
token (except `/healthz`, which only says that it is running), and requests addressed to any other host name are refused, so no website
can send commands to the device through it.

Build (from any OS, Go standard library only):

    python3 ../Elucetic\ Launcher/make_resources.py 1.2.2 --product "Elucetic Console" --filename EluceticConsole.exe --description "Elucetic Console: serial console" --out .
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=1.2.2" -o EluceticConsole.exe .

`go run .` on Linux or macOS serves the same page with a simulated switch.
