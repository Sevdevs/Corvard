//go:build windows

// Elucetic.exe: one-click launcher for the whole Elucetic platform on Windows.
//
// It lives in the Elucetic Platform folder. Every subfolder holding a
// elucetic-app.json is an Elucetic app. Double-clicking Elucetic.exe:
//   - starts the Elucetic control centre (this same program, run as
//     "Elucetic.exe -agent", in the background with no window) unless it is
//     already running;
//   - opens Elucetic Home in the browser straight away.
//
// The control centre serves Elucetic Home, starts Docker Desktop if needed,
// builds and starts every app, and watches them. Elucetic Home shows each app
// coming online and has the Stop button, which stops everything and ends the
// control centre.
//
// Apps are Docker apps (the default), "native" Windows programs started in the
// background (Elucetic Console, which needs this PC's COM ports), or "tool"s the
// examiner runs themselves (Elucetic Collect), which Elucetic Home lists and can
// start or put on a USB drive. Adding a module is adding a folder.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const download = "https://www.docker.com/products/docker-desktop/"

// ---- Windows plumbing --------------------------------------------------------

var (
	user32      = syscall.NewLazyDLL("user32.dll")
	kernel32    = syscall.NewLazyDLL("kernel32.dll")
	messageBoxW = user32.NewProc("MessageBoxW")
	setTitleW   = kernel32.NewProc("SetConsoleTitleW")
	diskFreeW   = kernel32.NewProc("GetDiskFreeSpaceExW")
	getStdH     = kernel32.NewProc("GetStdHandle")
	getMode     = kernel32.NewProc("GetConsoleMode")
	setMode     = kernel32.NewProc("SetConsoleMode")
	vt          bool
)

const (
	mbOK         = 0x0
	mbYesNo      = 0x4
	mbOKCancel   = 0x1
	mbIconError  = 0x10
	mbIconQ      = 0x20
	mbIconWarn   = 0x30
	mbIconInfo   = 0x40
	mbForeground = 0x10000
	mbTopmost    = 0x40000
	idOK         = 1
	idYes        = 6

	createNoWindow        = 0x08000000
	createNewProcessGroup = 0x00000200
)

func msgBox(text, title string, flags uintptr) int {
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString(title)
	r, _, _ := messageBoxW.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), flags|mbForeground|mbTopmost)
	return int(r)
}

func setupConsole() {
	if p, err := syscall.UTF16PtrFromString("Elucetic"); err == nil {
		setTitleW.Call(uintptr(unsafe.Pointer(p)))
	}
	h, _, _ := getStdH.Call(uintptr(0xFFFFFFF5)) // STD_OUTPUT_HANDLE
	var mode uint32
	if r, _, _ := getMode.Call(h, uintptr(unsafe.Pointer(&mode))); r != 0 {
		if r, _, _ := setMode.Call(h, uintptr(mode|0x0004)); r != 0 { // ENABLE_VIRTUAL_TERMINAL_PROCESSING
			vt = true
		}
	}
}

func color(code, s string) string {
	if !vt {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// Messages go to the window (when there is one) and, in the control centre,
// to Elucetic Home's activity list and the log file.
var (
	sinkMu sync.Mutex
	sink   func(level, text string)
)

func emit(level, prefix, code, format string, a ...any) {
	text := fmt.Sprintf(format, a...)
	fmt.Println(color(code, prefix) + text)
	sinkMu.Lock()
	s := sink
	sinkMu.Unlock()
	if s != nil {
		s(level, text)
	}
}

func step(format string, a ...any) { emit("info", "  » ", "38;5;141", format, a...) }
func ok(format string, a ...any)   { emit("ok", "  √ ", "32", format, a...) }
func bad(format string, a ...any)  { emit("bad", "  × ", "31", format, a...) }
func note(format string, a ...any) { emit("info", "    ", "90", format, a...) }

func openURL(u string) { _ = exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start() }

func exeDir() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return filepath.Dir(p), nil
}

// ---- docker ------------------------------------------------------------------

func findDocker() string {
	if p, err := exec.LookPath("docker"); err == nil {
		return p
	}
	for _, base := range []string{os.Getenv("ProgramFiles"), `C:\Program Files`} {
		if base == "" {
			continue
		}
		p := filepath.Join(base, "Docker", "Docker", "resources", "bin", "docker.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func dockerDesktopExe() string {
	for _, base := range []string{os.Getenv("ProgramFiles"), `C:\Program Files`} {
		if base == "" {
			continue
		}
		p := filepath.Join(base, "Docker", "Docker", "Docker Desktop.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func quiet(timeout time.Duration, dir, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	return buf.String(), err
}

func compose(a App, args ...string) []string {
	return append([]string{"compose", "-f", filepath.Join(a.dir, "docker-compose.yml"), "-p", a.Project}, args...)
}

func dockerReady(docker string) bool {
	_, err := quiet(20*time.Second, "", docker, "info", "--format", "{{.ServerVersion}}")
	return err == nil
}

// dockerPaused: a paused Docker Desktop still answers "docker info", but
// refuses to run anything ("Docker Desktop is manually paused").
func dockerPaused(docker string) bool {
	out, err := quiet(20*time.Second, "", docker, "ps", "-q")
	return err != nil && strings.Contains(strings.ToLower(out), "paused")
}

func ensureUnpaused(docker string) error {
	if !dockerPaused(docker) {
		return nil
	}
	step("Docker Desktop is paused. Resuming it...")
	_, _ = quiet(60*time.Second, "", docker, "desktop", "resume")
	for i := 0; i < 10; i++ {
		if !dockerPaused(docker) {
			ok("Docker Desktop resumed")
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	for {
		note("Waiting for Docker Desktop to be resumed")
		if msgBox("Docker Desktop is paused, so Elucetic can't start its apps.\n\n"+
			"1. Click the whale icon in the taskbar, next to the clock (it may be under the ^ arrow).\n"+
			"2. Choose Resume.\n"+
			"3. Click OK here.", "Elucetic", mbOKCancel|mbIconWarn) != idOK {
			return startErr{"Docker Desktop is paused", errors.New("Docker Desktop is paused. Resume it from the whale icon in the taskbar, then choose Start again")}
		}
		for i := 0; i < 5; i++ {
			if !dockerPaused(docker) {
				ok("Docker Desktop resumed")
				return nil
			}
			time.Sleep(2 * time.Second)
		}
		bad("Docker Desktop is still paused")
	}
}

func ensureDocker(docker string) error {
	if dockerReady(docker) {
		ok("Docker is running")
		return ensureUnpaused(docker)
	}
	desk := dockerDesktopExe()
	if desk == "" {
		return startErr{"Docker isn't running", errors.New("Docker is installed but not running, and Docker Desktop could not be found to start it. Start Docker Desktop yourself, then choose Start again")}
	}
	// Without the Windows hypervisor Docker Desktop can never start, and only
	// a restart can change that: say so now instead of waiting for minutes.
	if err := virtualizationProblem(windowsVirtualization()); err != nil {
		return err
	}
	step("Starting Docker Desktop (this can take a minute)...")
	cmd := exec.Command(desk)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("could not start Docker Desktop: %v", err)
	}
	_ = cmd.Process.Release()
	deadline := time.Now().Add(4 * time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(3 * time.Second)
		if dockerReady(docker) {
			ok("Docker is running")
			return ensureUnpaused(docker)
		}
	}
	return startErr{"Docker Desktop did not finish starting", errors.New("Docker Desktop did not finish starting within 4 minutes. Open Docker Desktop, wait until it says it is running, then choose Start again")}
}

// windowsVirtualization asks Windows whether its hypervisor is running, and
// whether the processor's virtualization is on in the BIOS/UEFI settings.
func windowsVirtualization() string {
	out, err := quiet(20*time.Second, "", "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"'hypervisor=' + (Get-CimInstance Win32_ComputerSystem).HypervisorPresent; "+
			"'firmware=' + @(Get-CimInstance Win32_Processor)[0].VirtualizationFirmwareEnabled")
	if err != nil {
		return ""
	}
	return out
}

// freePort makes sure no other container holds the app's port. An older
// Elucetic copy (for example from before the folders were renamed) is offered
// for stopping; its data volumes are kept. Anything else is reported.
func freePort(docker string, a App) error {
	port := a.port()
	if port == "" {
		return nil
	}
	out, err := quiet(20*time.Second, "", docker, "ps", "--filter", "publish="+port,
		"--format", `{{.Label "com.docker.compose.project"}}`)
	if err != nil {
		return nil // let compose report it
	}
	other := otherHolder(out, a.Project)
	if other == "" {
		return nil
	}
	if !strings.HasPrefix(strings.ToLower(other), "elucetic") {
		return fmt.Errorf("port %s is used by another Docker project ('%s'); stop it in Docker Desktop", port, other)
	}
	if msgBox(fmt.Sprintf("An older copy of Elucetic (Docker project '%s') is still running on port %s, so %s can't start.\n\n"+
		"Stop the older copy now? Its data is kept.", other, port, a.Name), "Elucetic", mbYesNo|mbIconQ) != idYes {
		return fmt.Errorf("port %s is used by an older Elucetic copy ('%s')", port, other)
	}
	step("Stopping the older copy '%s'...", other)
	if out, err := quiet(3*time.Minute, "", docker, "compose", "-p", other, "down"); err != nil {
		return fmt.Errorf("could not stop '%s': %v %s", other, err, lastLines(out, 3))
	}
	ok("Stopped '%s'", other)
	return nil
}

// ---- native apps (Windows programs such as Elucetic Console) -------------------

// startNative starts the app's program in the background, with no window. An
// older version still running (its health check reports another version) is
// stopped first so the new one gets the app's port.
func startNative(a App) error {
	if _, up := alive(a); up {
		note("An older %s is running; replacing it", a.Name)
		if err := stopNative(a); err != nil {
			return err
		}
		for i := 0; i < 20; i++ {
			if _, up := alive(a); !up {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	if p := a.port(); p != "" {
		l, err := net.Listen("tcp", "127.0.0.1:"+p)
		if err != nil {
			return startErr{"port " + p + " is used by another program", fmt.Errorf("port %s is used by another program, so %s can't start. Close that program, then choose Start again (%v)", p, a.Name, err)}
		}
		_ = l.Close()
	}
	cmd := exec.Command(filepath.Join(a.dir, a.Exe), a.Args...)
	cmd.Dir = a.dir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | createNewProcessGroup}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// stopNative ends every running copy of the app's program that was started
// from the app's own folder (a copy started elsewhere is left alone).
func stopNative(a App) error {
	exe := filepath.Join(a.dir, a.Exe)
	// PowerShell matches on the full path; taskkill alone could only match the name.
	script := "$p = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -ieq $env:ELUCETIC_STOP_EXE }; " +
		"if ($p) { $p | Stop-Process -Force -ErrorAction Stop; $p | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue }"
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = append(os.Environ(), "ELUCETIC_STOP_EXE="+exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(buf.String()))
	}
	return nil
}

// ---- main --------------------------------------------------------------------

func main() {
	agentMode := flag.Bool("agent", false, "run the Elucetic control centre (started by Elucetic.exe itself)")
	flag.Parse()

	root, err := exeDir()
	if err != nil {
		msgBox("Could not work out where Elucetic.exe is: "+err.Error(), "Elucetic", mbIconError)
		os.Exit(1)
	}
	if !*agentMode {
		recoverUpdate(root)
	}
	home, modules, problems, err := discover(root)
	if err == nil && home == nil {
		err = fmt.Errorf("Elucetic Home wasn't found next to Elucetic.exe.\n\nElucetic.exe must stay in the platform folder, beside the Home, Forensics and other app folders.\n\nIt is currently in:\n%s", root)
	}
	if *agentMode {
		if err != nil {
			msgBox(err.Error(), "Elucetic", mbIconError)
			os.Exit(1)
		}
		runAgent(root, *home, modules, problems)
		return
	}
	front(root, home, modules, problems, err)
}

// recoverUpdate puts the previous version back if an update was cut off half-way
// (a power cut, say). Not while a control centre is running: it may be updating.
func recoverUpdate(root string) {
	if _, up := alive(App{Health: fmt.Sprintf("http://127.0.0.1:%d/healthz.json", homePort)}); up {
		return
	}
	from, err := RecoverInterrupted(root, filepath.Join(root, "Elucetic Home", "updates"))
	if err != nil {
		msgBox("An update was cut off before it finished, and Elucetic could not put the previous version back:\n\n"+err.Error(), "Elucetic", mbIconError)
		return
	}
	if from == "" {
		return
	}
	// This program itself may be one of the files put back: carry on with that one.
	cmd := exec.Command(filepath.Join(root, "Elucetic.exe"))
	cmd.Dir = root
	if cmd.Start() == nil {
		os.Exit(0)
	}
}

// front is what a double-click does: make sure the control centre is
// running, open Elucetic Home, and get out of the way.
func front(root string, home *App, modules []App, problems []string, err error) {
	setupConsole()
	fmt.Println()
	fmt.Println(color("1;38;5;141", "  ELUCETIC") + color("90", "  ·  platform"))
	fmt.Println()
	if err != nil {
		bad("%v", err)
		msgBox(err.Error(), "Elucetic", mbIconError)
		os.Exit(1)
	}
	homeURL := fmt.Sprintf("http://127.0.0.1:%d/", homePort)
	if v, up := alive(*home); up && v == home.Version {
		ok("Elucetic is already running: opening Elucetic Home")
		openURL(homeURL)
		time.Sleep(2 * time.Second)
		return
	}
	for _, p := range problems {
		bad("%s", p)
	}
	if findDocker() == "" {
		if msgBox("Elucetic Forensics and Elucetic Offense run inside Docker Desktop, which isn't installed on this PC.\n\nOpen the Docker Desktop download page now?\n\nInstall it, restart if asked, then open Elucetic.exe again. Elucetic Console and Elucetic Vault work without it and start now.", "Elucetic", mbYesNo|mbIconWarn) == idYes {
			openURL(download)
		}
	}
	if _, up := alive(*home); up {
		// An older control centre: ask it to step aside for this version.
		note("Replacing the running Elucetic control centre with version %s", home.Version)
		stopAgentProcess(root)
	}
	step("Starting Elucetic")
	self, _ := os.Executable()
	cmd := exec.Command(self, "-agent")
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | createNewProcessGroup}
	if err := cmd.Start(); err != nil {
		msgBox("Could not start Elucetic: "+err.Error(), "Elucetic", mbIconError)
		os.Exit(1)
	}
	ended := make(chan bool, 1)
	go func() { ended <- cmd.Wait() == nil }()
	// Home normally answers within a second.
	deadline := time.Now().Add(2 * time.Minute)
	for {
		if v, up := alive(*home); up && v == home.Version {
			break
		}
		select {
		case fine := <-ended:
			if !fine {
				os.Exit(1) // it has already said what is wrong
			}
			ended = nil // another control centre, started at the same moment, is taking over
		default:
		}
		if time.Now().After(deadline) {
			msg := "Elucetic did not start.\n\nDetails are in:\n" + agentLogPath(root)
			bad("%s", msg)
			msgBox(msg, "Elucetic", mbIconError)
			os.Exit(1)
		}
		time.Sleep(300 * time.Millisecond)
	}
	ok("Opening Elucetic Home")
	openURL(homeURL)
	note("Elucetic keeps running in the background. Stop it with the Stop button in Elucetic Home.")
	time.Sleep(2500 * time.Millisecond)
}

func agentLogPath(root string) string {
	return filepath.Join(filepath.Join(root, "Elucetic Home"), "logs", "elucetic.log")
}

// stopAgentProcess ends an older control centre (Elucetic.exe -agent) started
// from this folder, so the new version can serve Home.
func stopAgentProcess(root string) {
	script := "Get-CimInstance Win32_Process -Filter \"Name='Elucetic.exe'\" | Where-Object { $_.ExecutablePath -ieq (Join-Path $env:ELUCETIC_ROOT 'Elucetic.exe') -and $_.CommandLine -match '-agent' -and $_.ProcessId -ne $PID } | " +
		"ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = append(os.Environ(), "ELUCETIC_ROOT="+root)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Run()
	time.Sleep(time.Second)
}

// listenHome takes Home's port.
func listenHome() (net.Listener, error) {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", homePort))
	if err != nil {
		return nil, fmt.Errorf("port %d is in use by another program: %v", homePort, err)
	}
	return l, nil
}

func runAgent(root string, home App, modules []App, problems []string) {
	logPath := agentLogPath(root)
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > 5<<20 {
		_ = os.Rename(logPath, logPath+".old")
	}
	var logw io.Writer = io.Discard
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		defer f.Close()
		logw = f
	}
	fmt.Fprintf(logw, "\n%s  Elucetic control centre %s starting\n", time.Now().Format(time.RFC3339), home.Version)

	l, err := listenHome()
	if err != nil {
		// Elucetic.exe opened twice in a row: the other control centre has the
		// port already, so there is nothing left to do here.
		for i := 0; i < 5; i++ {
			if v, up := alive(home); up && v == home.Version {
				fmt.Fprintf(logw, "%s  already running; this second start ends\n", time.Now().Format(time.RFC3339))
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		fmt.Fprintf(logw, "%s  %v\n", time.Now().Format(time.RFC3339), err)
		msgBox("Elucetic could not start: "+err.Error(), "Elucetic", mbIconError)
		os.Exit(1)
	}
	updater := NewUpdater(home.Version)
	agentRoot, agentHome = root, home
	ag := NewAgent(home, modules, Ops{
		Probe:       alive,
		StopAll:     func(ag *Agent) error { return stopEverything(ag) },
		StartApp:    restartApp,
		Busy:        func() []string { return busyWork(modules) },
		CheckUpdate: func(ctx context.Context) (*Available, error) { return updater.Latest(ctx) },
		InstallUpdate: func(ag *Agent, a *Available) error {
			return installUpdate(updater, ag, a)
		},
		RestoreUpdate: restoreUpdate,
		CollectLocal:  func(job CollectJob) error { return collectHere(modules, job) },
		Drives:        listDrives,
		PrepareUSB:    func(d Drive, job CollectJob) (string, error) { return prepareUSB(modules, d, job) },
		CollectOut:    func() (string, string) { return collectOutput(modules) },
	})
	var logMu sync.Mutex
	sinkMu.Lock()
	sink = func(level, text string) {
		ag.Log(level, "%s", text)
		logMu.Lock()
		fmt.Fprintf(logw, "%s  %-4s %s\n", time.Now().Format(time.RFC3339), level, text)
		logMu.Unlock()
	}
	sinkMu.Unlock()
	srv := &http.Server{Handler: ag.Server(), ReadHeaderTimeout: 10 * time.Second}
	agentSrv = srv
	go func() { _ = srv.Serve(l) }()
	go ag.Watch(2 * time.Second)
	for _, p := range problems {
		bad("%s", p)
	}
	afterUpdate(ag)
	go startApps(ag)
	go ag.UpdateLoop(20*time.Second, 6*time.Hour)
	<-ag.Done()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// appsMu keeps starting and stopping from overlapping: Stop waits for the
// app being started (a docker build, say) to finish, then stops everything.
var appsMu sync.Mutex

// startApps brings every app up, the way the old launcher window did.
func startApps(ag *Agent) {
	defer func() {
		if ag.Phase() == "starting" {
			ag.SetPhase("running")
		}
	}()
	// Windows programs (Console, Vault) don't need Docker: they start first and
	// are usable while Docker is still starting, or if it can't.
	startEach(ag, "", App.native)
	docker := ""
	if hasDockerApps(ag.Mods) {
		var err error
		if docker, err = dockerUp(); err != nil {
			bad("%v", err)
			for _, a := range ag.Mods {
				if a.dockerd() {
					ag.Fail(a.ID, shortReason(err))
				}
			}
		}
	}
	startEach(ag, docker, App.dockerd)
	deadline := time.Now().Add(4 * time.Minute)
	for _, a := range ag.Mods {
		if a.tool() || ag.failed(a.ID) {
			continue
		}
		if err := waitAnswering(ag, docker, a, deadline); err != nil {
			bad("%v", err)
			ag.Fail(a.ID, "started but isn't answering")
		} else if ag.Phase() == "starting" {
			ok("%s is running", a.Name)
		}
	}
	if ag.Phase() == "starting" {
		ok("Elucetic is ready")
	}
}

// startEach starts the apps that pick chooses, one after another.
func startEach(ag *Agent, docker string, pick func(App) bool) {
	for _, a := range ag.Mods {
		if !pick(a) || ag.failed(a.ID) || ag.Phase() != "starting" {
			continue
		}
		appsMu.Lock()
		if ag.Phase() == "starting" {
			if err := startOne(docker, a); err != nil {
				bad("%s could not start: %v", a.Name, err)
				ag.Fail(a.ID, shortReason(err))
			}
		}
		appsMu.Unlock()
	}
}

func hasDockerApps(apps []App) bool {
	for _, a := range apps {
		if a.dockerd() {
			return true
		}
	}
	return false
}

// dockerUp finds Docker and makes sure Docker Desktop is running and not paused.
func dockerUp() (string, error) {
	docker := findDocker()
	if docker == "" {
		return "", startErr{"Docker Desktop isn't installed", errors.New("Docker Desktop isn't installed. Forensics and Offense need it: install it from docker.com, then open Elucetic.exe again")}
	}
	return docker, ensureDocker(docker)
}

// startOne starts one app if it isn't already running its current version.
func startOne(docker string, a App) error {
	if current(a) {
		ok("%s %s is already running", a.Name, a.Version)
		return nil
	}
	if a.native() {
		step("Starting %s %s", a.Name, a.Version)
		if err := startNative(a); err != nil {
			var se startErr
			if errors.As(err, &se) {
				return err
			}
			return startErr{"Windows could not start it", err}
		}
		return nil
	}
	if err := freePort(docker, a); err != nil {
		return startErr{"its port is used by another program", err}
	}
	// Docker Desktop's storage is a virtual disk that reports its maximum
	// size, not the free space on the drive it lives on. Tell the apps the
	// real free space, so they never copy more than that drive can hold.
	if free := dockerDriveFree(); free > 0 {
		os.Setenv("ELUCETIC_HOST_FREE_BYTES", strconv.FormatUint(free, 10))
		os.Setenv("ELUCETIC_HOST_FREE_AT", strconv.FormatInt(time.Now().Unix(), 10))
	}
	// A folder on an external drive that isn't connected would stop Docker
	// from starting the app at all: start it without that folder instead.
	fallbacks, notes := a.pathFallbacks()
	a.applyFallbacks(fallbacks)
	// Containers run in UTC. An engagement's first and last day are days on
	// this PC's calendar, so the apps are told the difference.
	_, offset := time.Now().Zone()
	os.Setenv("ELUCETIC_UTC_OFFSET_MINUTES", strconv.Itoa(offset/60))
	for _, n := range notes {
		bad("%s", n)
	}
	step("Starting %s %s (the first start after an update builds it, which takes a few minutes)", a.Name, a.Version)
	if out, err := quiet(60*time.Minute, a.dir, docker, compose(a, "up", "-d", "--build", "--remove-orphans")...); err != nil {
		// Checking the build can need the internet even when nothing changed.
		// Without it, start what is already built on this PC (waitAnswering
		// still checks that it is this version).
		if _, err2 := quiet(5*time.Minute, a.dir, docker, compose(a, "up", "-d", "--no-build", "--pull", "never", "--remove-orphans")...); err2 != nil {
			return startErr{"Docker could not start it", fmt.Errorf("%v\n%s", err, lastLines(out, 12))}
		}
		note("%s could not be rebuilt (no internet?), so the copy already on this PC was started", a.Name)
		return nil
	}
	// Every update leaves the previous build behind, several GB each. Only
	// untagged images of this app are removed; its data is never in an image.
	_, _ = quiet(2*time.Minute, "", docker, "image", "prune", "-f", "--filter", "label=com.docker.compose.project="+a.Project)
	return nil
}

// waitAnswering waits until the app's health check reports its version.
func waitAnswering(ag *Agent, docker string, a App, deadline time.Time) error {
	for !current(a) {
		if p := ag.Phase(); p == "stopping" || p == "stopped" || p == "updating" {
			return nil
		}
		if time.Now().After(deadline) {
			msg := ""
			if a.dockerd() && docker != "" {
				out, _ := quiet(30*time.Second, a.dir, docker, compose(a, "logs", "--tail", "15")...)
				msg = "\n" + lastLines(out, 15)
			}
			return fmt.Errorf("%s started but isn't answering%s", a.Name, msg)
		}
		time.Sleep(time.Second)
	}
	return nil
}

// restartApp starts one app again from Elucetic Home (after it failed, or
// stopped on its own). An app still running is stopped first.
func restartApp(ag *Agent, a App) error {
	appsMu.Lock()
	defer appsMu.Unlock()
	if ag.Phase() != "running" {
		return errors.New("Elucetic is stopping")
	}
	step("Starting %s again", a.Name)
	docker := ""
	if a.dockerd() {
		var err error
		if docker, err = dockerUp(); err != nil {
			bad("%v", err)
			return errors.New(shortReason(err))
		}
	}
	if err := startOne(docker, a); err != nil {
		bad("%s could not start: %v", a.Name, err)
		return errors.New(shortReason(err))
	}
	if err := waitAnswering(ag, docker, a, time.Now().Add(4*time.Minute)); err != nil {
		bad("%v", err)
		return errors.New("started but isn't answering")
	}
	ok("%s is running", a.Name)
	return nil
}

// busyWork lists work that stopping Elucetic now would interrupt: Forensics
// jobs (hashing, copying or analysing evidence) and Offense scans.
func busyWork(apps []App) []string {
	var out []string
	for _, a := range apps {
		if a.ID != "forensics" && a.ID != "offense" {
			continue
		}
		u, err := url.Parse(a.URL)
		if err != nil {
			continue
		}
		u.Path = "/api/system/health"
		c := http.Client{Timeout: 5 * time.Second}
		r, err := c.Get(u.String())
		if err != nil {
			continue
		}
		var h struct {
			Jobs int `json:"jobs_active"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&h)
		r.Body.Close()
		if w := workDescription(a.ID, h.Jobs); w != "" {
			out = append(out, w)
		}
	}
	return out
}

// stopEverything stops the apps in reverse order, after any app that is
// still being started.
func stopEverything(ag *Agent) error {
	if !appsMu.TryLock() {
		note("Waiting for the app that is starting to finish, then stopping")
		appsMu.Lock()
	}
	defer appsMu.Unlock()
	docker := findDocker()
	// With Docker off (or gone) its apps can't be running, so there is nothing
	// to stop: that must not hold up stopping Elucetic or installing an update.
	dockerOn := docker != "" && dockerReady(docker)
	failed := []string{}
	for i := len(ag.Mods) - 1; i >= 0; i-- {
		a := ag.Mods[i]
		if a.tool() {
			continue
		}
		step("Stopping %s...", a.Name)
		var err error
		if a.native() {
			err = stopNative(a)
		} else if dockerOn {
			var out string
			if out, err = quiet(5*time.Minute, a.dir, docker, compose(a, "down")...); err != nil {
				err = fmt.Errorf("%v %s", err, lastLines(out, 3))
			}
		}
		if err != nil {
			bad("%s could not be stopped: %v", a.Name, err)
			failed = append(failed, a.Name)
		} else {
			ok("%s stopped", a.Name)
		}
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, ", "))
	}
	return nil
}

// dockerDriveFree is the free space on the drive holding Docker Desktop's
// virtual disk (by default under %LOCALAPPDATA%\\Docker), or 0 if unknown.
func dockerDriveFree() uint64 {
	dir := os.Getenv("LOCALAPPDATA")
	if dir == "" {
		return 0
	}
	if d := filepath.Join(dir, "Docker"); dirExists(d) {
		dir = d
	}
	return diskFree(dir)
}

func diskFree(dir string) uint64 {
	var free, total, totalFree uint64
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return 0
	}
	r, _, _ := diskFreeW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&free)),
		uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&totalFree)))
	if r == 0 {
		return 0
	}
	return free
}
