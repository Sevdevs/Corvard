package main

// The Elucetic control centre. Elucetic.exe -agent runs in the background for as
// long as Elucetic is running. It serves Elucetic Home (so Home opens at once,
// before Docker has started anything), starts and watches the apps, and
// carries out what Home asks: stop everything, run Elucetic Collect on this PC,
// or prepare a USB drive with it. Free of Windows calls (those are passed in
// as Ops), so it is unit-tested on any OS.

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

const homePort = 8760

// Ops are the actions that touch Windows, Docker or the disk.
type Ops struct {
	Probe        func(App) (version string, up bool)
	StopAll      func(ag *Agent) error
	CollectLocal func(job CollectJob) error
	Drives       func() ([]Drive, error)
	PrepareUSB   func(d Drive, job CollectJob) (string, error)
	CollectOut   func() (dir, label string)   // where collections from this PC go
	StartApp     func(ag *Agent, a App) error // start (or restart) one app
	Busy         func() []string              // work that stopping would interrupt
	// Updates (see update.go). CheckUpdate finds a newer signed release;
	// InstallUpdate downloads, installs and restarts into it; RestoreUpdate
	// puts back the version that ran before the last update.
	CheckUpdate   func(ctx context.Context) (*Available, error)
	InstallUpdate func(ag *Agent, a *Available) error
	RestoreUpdate func(ag *Agent, rec *UpdateRecord) error
}

// updateState is what Elucetic Home shows about updates.
type updateState struct {
	Stage   string `json:"stage,omitempty"` // downloading, checking, stopping, installing, restarting, restoring, failed
	Done    int64  `json:"done,omitempty"`
	Total   int64  `json:"total,omitempty"`
	Error   string `json:"error,omitempty"`
	Notice  string `json:"notice,omitempty"`  // after an update or an undo
	Problem string `json:"problem,omitempty"` // the new version runs but an app didn't start
}

// Drive is a drive a collection kit can be written to.
type Drive struct {
	Letter    string `json:"letter"` // "E:"
	Label     string `json:"label"`
	FS        string `json:"fs"`
	Free      uint64 `json:"free"`
	Size      uint64 `json:"size"`
	Removable bool   `json:"removable"`
}

// CollectJob is what Elucetic Collect should do without asking (the same
// collect-job.json Elucetic Collect reads).
type CollectJob struct {
	Examiner string `json:"examiner"`
	CaseRef  string `json:"case_reference,omitempty"`
	Notes    string `json:"notes,omitempty"`
	Memory   bool   `json:"memory"`
	Triage   bool   `json:"triage"`
	Disk     string `json:"disk,omitempty"`   // "", "boot" (the Windows disk) or "ask"
	Output   string `json:"output,omitempty"` // folder for the collection (this PC only)
	Created  string `json:"created_utc,omitempty"`
	By       string `json:"created_by,omitempty"`
}

var caseRefRE = regexp.MustCompile(`^[A-Za-z0-9 ._/#-]{0,60}$`)

func plainText(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' {
			return false
		}
	}
	return true
}

// Check tidies the job and explains what is wrong with it, if anything.
func (j *CollectJob) Check() error {
	j.Examiner, j.CaseRef, j.Notes = strings.TrimSpace(j.Examiner), strings.TrimSpace(j.CaseRef), strings.TrimSpace(j.Notes)
	switch {
	case j.Examiner == "":
		return errors.New("enter the examiner's name")
	case !plainText(j.Examiner, 100) || strings.Contains(j.Examiner, "\n"):
		return errors.New("the examiner's name is too long or has odd characters")
	case !caseRefRE.MatchString(j.CaseRef):
		return errors.New("the case reference may use letters, numbers, spaces and . _ / # - (60 at most)")
	case !plainText(j.Notes, 500):
		return errors.New("the notes are too long (500 characters at most)")
	case j.Disk != "" && j.Disk != "boot" && j.Disk != "ask":
		return errors.New("unknown disk choice")
	case !j.Memory && !j.Triage && j.Disk == "":
		return errors.New("choose at least one thing to collect")
	}
	return nil
}

type appState struct {
	State   string `json:"state"` // starting, up, down, failed, tool
	Why     string `json:"why,omitempty"`
	Version string `json:"version,omitempty"`
}

type logLine struct {
	T     string `json:"t"`
	Level string `json:"level"` // info, ok, bad
	Text  string `json:"text"`
}

// Agent is the running control centre.
type Agent struct {
	Home    App
	Mods    []App
	SiteDir string
	Token   string
	ops     Ops

	mu      sync.Mutex
	phase   string // starting, running, stopping, stopped
	status  map[string]appState
	logs    []logLine
	busy    string // a collect / USB action in progress
	stopErr string // apps that could not be stopped
	done    chan struct{}
	once    sync.Once

	settingsPath string
	settings     Settings
	avail        *Available // newest signed release newer than this Elucetic
	upd          updateState
	lastRec      *UpdateRecord // the last install, while it can still be undone
}

func NewAgent(home App, mods []App, ops Ops) *Agent {
	ag := &Agent{Home: home, Mods: mods, SiteDir: filepath.Join(home.dir, "site"), Token: newToken(), ops: ops,
		phase: "starting", status: map[string]appState{}, done: make(chan struct{}),
		settingsPath: filepath.Join(home.dir, "settings.json")}
	ag.settings = LoadSettings(ag.settingsPath)
	for _, m := range mods {
		st := "starting"
		if m.tool() {
			st = "tool"
		}
		ag.status[m.ID] = appState{State: st}
	}
	return ag
}

func newToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Done is closed once Elucetic has stopped.
func (ag *Agent) Done() <-chan struct{} { return ag.done }

func (ag *Agent) Log(level, format string, a ...any) {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	ag.logs = append(ag.logs, logLine{time.Now().Format("15:04:05"), level, fmt.Sprintf(format, a...)})
	if len(ag.logs) > 300 {
		ag.logs = ag.logs[len(ag.logs)-300:]
	}
}

func (ag *Agent) SetPhase(p string) { ag.mu.Lock(); ag.phase = p; ag.mu.Unlock() }

func (ag *Agent) Phase() string { ag.mu.Lock(); defer ag.mu.Unlock(); return ag.phase }

// Fail marks an app as not started, with the reason shown in Home.
func (ag *Agent) Fail(id, why string) {
	ag.mu.Lock()
	ag.status[id] = appState{State: "failed", Why: why}
	ag.mu.Unlock()
}

func (ag *Agent) failed(id string) bool {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	return ag.status[id].State == "failed"
}

// ProbeAll asks every app's health check once and records the answers.
func (ag *Agent) ProbeAll() {
	type res struct {
		id, v string
		up    bool
	}
	ch := make(chan res, len(ag.Mods))
	n := 0
	for _, m := range ag.Mods {
		if m.tool() {
			continue
		}
		n++
		go func(m App) { v, up := ag.ops.Probe(m); ch <- res{m.ID, v, up} }(m)
	}
	for i := 0; i < n; i++ {
		r := <-ch
		ag.mu.Lock()
		cur := ag.status[r.id]
		switch {
		case r.up:
			ag.status[r.id] = appState{State: "up", Version: r.v}
		case cur.State == "failed":
		case cur.State == "starting" && cur.Why == "restart" && ag.phase == "running":
		case ag.phase == "running" || ag.phase == "stopping" || ag.phase == "stopped":
			ag.status[r.id] = appState{State: "down"}
		default:
			ag.status[r.id] = appState{State: "starting"}
		}
		ag.mu.Unlock()
	}
}

// Watch probes the apps every couple of seconds until Elucetic stops.
func (ag *Agent) Watch(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		ag.ProbeAll()
		select {
		case <-ag.done:
			return
		case <-t.C:
		}
	}
}

// Exit ends the control centre without stopping the apps (after an update
// has handed over to the new version).
func (ag *Agent) Exit() { ag.once.Do(func() { close(ag.done) }) }

// updating reports whether an update or an undo is under way. Ending the
// control centre then could leave a mix of two versions in the folder.
func (ag *Agent) updating() bool {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	return ag.upd.Stage != "" && ag.upd.Stage != "failed"
}

// Stop stops every app, then ends the control centre. Runs once.
func (ag *Agent) Stop() {
	ag.once.Do(func() {
		go func() {
			ag.SetPhase("stopping")
			ag.Log("info", "Stopping Elucetic...")
			if err := ag.ops.StopAll(ag); err != nil {
				ag.mu.Lock()
				ag.stopErr = err.Error()
				ag.mu.Unlock()
				ag.Log("bad", "Some apps could not be stopped: %v", err)
			} else {
				ag.Log("ok", "Elucetic stopped. Your cases, evidence and custody records are kept.")
			}
			ag.ProbeAll()
			ag.SetPhase("stopped")
			// Give Home a moment to read the final state before closing.
			time.Sleep(1500 * time.Millisecond)
			close(ag.done)
		}()
	})
}

func (ag *Agent) state() map[string]any {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	apps := make([]map[string]any, 0, len(ag.Mods))
	for _, m := range ag.Mods {
		apps = append(apps, map[string]any{"id": m.ID, "name": m.Name, "description": m.Description, "icon": m.Icon,
			"kind": kindOf(m), "url": m.URL, "version": m.Version, "folder": m.Folder, "exe": m.Exe,
			"status": ag.status[m.ID]})
	}
	logs := append([]logLine(nil), ag.logs...)
	out := map[string]any{"phase": ag.phase, "platform": ag.Home.Version, "apps": apps, "log": logs, "busy": ag.busy,
		"stop_error": ag.stopErr}
	upd := map[string]any{"current": ag.Home.Version, "progress": ag.upd, "check_updates": ag.settings.CheckUpdates,
		"last_check": ag.settings.LastCheck, "can_restore": ag.lastRec != nil && ag.lastRec.State == "installed"}
	if ag.lastRec != nil {
		upd["previous"] = ag.lastRec.From
	}
	if ag.avail != nil {
		upd["latest"] = ag.avail
		upd["offer"] = ag.settings.ShouldOffer(ag.avail.Version, time.Now())
	}
	out["update"] = upd
	if ag.ops.CollectOut != nil {
		_, label := ag.ops.CollectOut()
		out["collect_to"] = label
	}
	return out
}

func kindOf(a App) string {
	if a.Kind == "" {
		return "docker"
	}
	return a.Kind
}

// publicApps is what the app switcher shown inside every app needs.
func (ag *Agent) publicApps() []map[string]string {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	out := []map[string]string{{"id": "home", "name": "Home", "url": fmt.Sprintf("http://127.0.0.1:%d/", homePort), "icon": "home", "state": "up"}}
	for _, m := range ag.Mods {
		if m.tool() {
			continue
		}
		out = append(out, map[string]string{"id": m.ID, "name": m.Name, "url": m.URL, "icon": m.Icon, "state": ag.status[m.ID].State})
	}
	return out
}

// appOrigins are the pages allowed to read the app list (the apps themselves).
func (ag *Agent) appOrigins() map[string]bool {
	o := map[string]bool{}
	for _, m := range ag.Mods {
		if u, err := url.Parse(m.URL); err == nil && u.Host != "" {
			o[u.Scheme+"://"+u.Host] = true
			o[u.Scheme+"://"+strings.Replace(u.Host, "127.0.0.1", "localhost", 1)] = true
		}
	}
	return o
}

var siteFile = regexp.MustCompile(`^/[a-z0-9][a-z0-9_-]*\.(svg|js|css|png|ico|woff2)$`)

// Server is Elucetic Home plus the control centre's API.
func (ag *Agent) Server() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			b, err := os.ReadFile(filepath.Join(ag.SiteDir, "index.html"))
			if err != nil {
				http.Error(w, "Elucetic Home's page is missing: "+err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Frame-Options", "DENY")
			_, _ = io.WriteString(w, strings.ReplaceAll(string(b), "{{TOKEN}}", ag.Token))
			return
		}
		if !siteFile.MatchString(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		p := filepath.Join(ag.SiteDir, filepath.FromSlash(r.URL.Path[1:]))
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if strings.HasSuffix(p, ".woff2") { // Windows doesn't know this file type
			w.Header().Set("Content-Type", "font/woff2")
		}
		http.ServeFile(w, r, p)
	})
	mux.HandleFunc("/healthz.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "version": ag.Home.Version, "app": "home"})
	})
	// The app switcher inside Forensics, Offense and Console reads this.
	mux.HandleFunc("/api/apps", func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" && ag.appOrigins()[o] {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
		}
		writeJSON(w, 200, map[string]any{"apps": ag.publicApps(), "phase": ag.Phase()})
	})
	api := func(path, method string, fn func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != method {
				http.Error(w, method+" only", http.StatusMethodNotAllowed)
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Elucetic-Token")), []byte(ag.Token)) != 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if o := r.Header.Get("Origin"); o != "" && o != homeOrigin("127.0.0.1") && o != homeOrigin("localhost") {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			fn(w, r)
		})
	}
	api("/api/state", http.MethodGet, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, ag.state()) })
	api("/api/stop", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		if ag.updating() {
			writeJSON(w, 409, map[string]any{"ok": false, "error": "an update is being installed; wait for it to finish, then stop Elucetic"})
			return
		}
		ag.Stop()
		writeJSON(w, 202, map[string]any{"ok": true})
	})
	// What stopping now would interrupt (asked when the Stop dialog opens).
	api("/api/busy", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		var work []string
		if ag.ops.Busy != nil {
			work = ag.ops.Busy()
		}
		if work == nil {
			work = []string{}
		}
		writeJSON(w, 200, map[string]any{"work": work})
	})
	// Start one app again (one that failed, or stopped on its own).
	api("/api/apps/start", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		var app *App
		for i := range ag.Mods {
			if ag.Mods[i].ID == req.ID && !ag.Mods[i].tool() {
				app = &ag.Mods[i]
			}
		}
		switch {
		case app == nil:
			writeJSON(w, 404, map[string]any{"ok": false, "error": "no such app"})
			return
		case ag.Phase() != "running":
			writeJSON(w, 409, map[string]any{"ok": false, "error": "Elucetic is still " + ag.Phase() + "; try again in a moment"})
			return
		}
		ag.mu.Lock()
		if st := ag.status[app.ID].State; st == "starting" {
			ag.mu.Unlock()
			writeJSON(w, 409, map[string]any{"ok": false, "error": app.Name + " is already starting"})
			return
		}
		ag.status[app.ID] = appState{State: "starting", Why: "restart"}
		ag.mu.Unlock()
		a := *app
		go func() {
			if err := ag.ops.StartApp(ag, a); err != nil {
				ag.Fail(a.ID, err.Error())
			}
		}()
		writeJSON(w, 202, map[string]any{"ok": true})
	})
	// ---- updates ----
	api("/api/update/check", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		err := ag.CheckForUpdate(r.Context())
		res := map[string]any{"ok": err == nil, "latest": ag.latest()}
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})
	api("/api/update/later", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		ag.changeSettings(func(s *Settings) { s.RemindAfter = time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339) })
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/update/skip", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Version string `json:"version"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		if !semverRE.MatchString(req.Version) {
			writeJSON(w, 422, map[string]any{"ok": false, "error": "bad version"})
			return
		}
		ag.changeSettings(func(s *Settings) { s.Skipped = req.Version })
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/update/settings", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CheckUpdates bool `json:"check_updates"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		ag.changeSettings(func(s *Settings) { s.CheckUpdates = req.CheckUpdates })
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/update/install", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Version string `json:"version"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		a := ag.latest()
		switch {
		case a == nil || a.Version != req.Version:
			writeJSON(w, 409, map[string]any{"ok": false, "error": "that version isn't available any more; check again"})
			return
		case ag.Phase() != "running":
			writeJSON(w, 409, map[string]any{"ok": false, "error": "Elucetic is still " + ag.Phase() + "; try again in a moment"})
			return
		}
		if !ag.beginUpdate("downloading") {
			writeJSON(w, 409, map[string]any{"ok": false, "error": "an update is already under way"})
			return
		}
		go func() {
			if err := ag.ops.InstallUpdate(ag, a); err != nil {
				ag.failUpdate(err)
			}
		}()
		writeJSON(w, 202, map[string]any{"ok": true})
	})
	api("/api/update/restore", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		ag.mu.Lock()
		rec := ag.lastRec
		ag.mu.Unlock()
		if rec == nil || rec.State != "installed" {
			writeJSON(w, 409, map[string]any{"ok": false, "error": "there is no earlier version to go back to"})
			return
		}
		if ag.Phase() != "running" {
			writeJSON(w, 409, map[string]any{"ok": false, "error": "Elucetic is still " + ag.Phase() + "; try again in a moment"})
			return
		}
		if !ag.beginUpdate("restoring") {
			writeJSON(w, 409, map[string]any{"ok": false, "error": "an update is already under way"})
			return
		}
		go func() {
			if err := ag.ops.RestoreUpdate(ag, rec); err != nil {
				ag.failUpdate(err)
			}
		}()
		writeJSON(w, 202, map[string]any{"ok": true})
	})
	api("/api/update/dismiss", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		ag.mu.Lock()
		ag.upd.Notice, ag.upd.Problem = "", ""
		if ag.upd.Stage == "failed" {
			ag.upd = updateState{}
		}
		ag.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/drives", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		ds, err := ag.ops.Drives()
		if err != nil {
			writeJSON(w, 200, map[string]any{"drives": []Drive{}, "error": err.Error()})
			return
		}
		if ds == nil {
			ds = []Drive{}
		}
		writeJSON(w, 200, map[string]any{"drives": ds})
	})
	api("/api/collect/local", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var job CollectJob
		if !readJSON(w, r, &job) {
			return
		}
		if err := job.Check(); err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		dir, label := ag.ops.CollectOut()
		if dir == "" {
			writeJSON(w, 409, map[string]any{"ok": false, "error": "Elucetic Forensics' evidence folder wasn't found, so there is nowhere to save the collection."})
			return
		}
		job.Output = dir
		if err := ag.ops.CollectLocal(job); err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		ag.Log("ok", "Elucetic Collect started on this PC (saving to %s)", label)
		writeJSON(w, 200, map[string]any{"ok": true, "to": label})
	})
	api("/api/collect/usb", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Drive string     `json:"drive"`
			Job   CollectJob `json:"job"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		if err := req.Job.Check(); err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		req.Job.Output = "" // decided on the other PC: next to Elucetic Collect on the drive
		ds, err := ag.ops.Drives()
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		var d *Drive
		for i := range ds {
			if strings.EqualFold(ds[i].Letter, req.Drive) {
				d = &ds[i]
			}
		}
		if d == nil {
			writeJSON(w, 422, map[string]any{"ok": false, "error": "that drive isn't available any more; plug it in and refresh"})
			return
		}
		ag.mu.Lock()
		if ag.busy != "" {
			ag.mu.Unlock()
			writeJSON(w, 409, map[string]any{"ok": false, "error": "busy: " + ag.busy})
			return
		}
		ag.busy = "preparing " + d.Letter
		ag.mu.Unlock()
		defer func() { ag.mu.Lock(); ag.busy = ""; ag.mu.Unlock() }()
		where, err := ag.ops.PrepareUSB(*d, req.Job)
		if err != nil {
			ag.Log("bad", "Could not prepare %s: %v", d.Letter, err)
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		ag.Log("ok", "Elucetic Collect is ready on %s (%s)", d.Letter, where)
		writeJSON(w, 200, map[string]any{"ok": true, "where": where})
	})
	return hostGuard(mux)
}

func homeOrigin(host string) string { return fmt.Sprintf("http://%s:%d", host, homePort) }

// hostGuard answers only requests addressed to this computer (DNS-rebinding guard).
func hostGuard(next http.Handler) http.Handler {
	ok := map[string]bool{fmt.Sprintf("127.0.0.1:%d", homePort): true, fmt.Sprintf("localhost:%d", homePort): true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok[r.Host] {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "send JSON", http.StatusUnsupportedMediaType)
		return false
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "bad request: " + err.Error()})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// collectOutput is where a collection made on this PC should go: Elucetic
// Forensics' external evidence folder if its .env names one that exists,
// otherwise Forensics' evidence inbox. Both are where Forensics looks.
func collectOutput(mods []App) (dir, label string) {
	for _, m := range mods {
		if m.ID != "forensics" {
			continue
		}
		if ext := readDotEnv(filepath.Join(m.dir, ".env"))["ELUCETIC_EXTERNAL_EVIDENCE"]; ext != "" {
			p := ext
			if !filepath.IsAbs(p) && !(len(p) >= 3 && p[1] == ':') {
				p = filepath.Join(m.dir, p)
			}
			if dirExists(p) {
				return filepath.Clean(p), "the external evidence folder (" + ext + ")"
			}
		}
		inbox := filepath.Join(m.dir, "evidence-inbox")
		if dirExists(inbox) {
			return inbox, "Forensics' evidence inbox"
		}
	}
	return "", ""
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// ---- updates ----------------------------------------------------------------------

func (ag *Agent) latest() *Available { ag.mu.Lock(); defer ag.mu.Unlock(); return ag.avail }

func (ag *Agent) changeSettings(fn func(*Settings)) {
	ag.mu.Lock()
	fn(&ag.settings)
	s, path := ag.settings, ag.settingsPath
	ag.mu.Unlock()
	if err := SaveSettings(path, s); err != nil {
		ag.Log("bad", "Could not save the update settings: %v", err)
	}
}

// CheckForUpdate asks for the newest release once.
func (ag *Agent) CheckForUpdate(ctx context.Context) error {
	if ag.ops.CheckUpdate == nil {
		return errors.New("updates aren't available in this build")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	a, err := ag.ops.CheckUpdate(ctx)
	ag.changeSettings(func(s *Settings) { s.LastCheck = time.Now().UTC().Format(time.RFC3339) })
	if err != nil {
		return err
	}
	ag.mu.Lock()
	changed := (ag.avail == nil) != (a == nil) || (a != nil && ag.avail.Version != a.Version)
	ag.avail = a
	ag.mu.Unlock()
	if a != nil && changed {
		ag.Log("info", "Elucetic %s is available (this is %s)", a.Version, ag.Home.Version)
	}
	return nil
}

// UpdateLoop checks shortly after start, then every few hours, unless the
// examiner turned update checks off.
func (ag *Agent) UpdateLoop(first, every time.Duration) {
	wait := first
	for {
		select {
		case <-ag.done:
			return
		case <-time.After(wait):
		}
		wait = every
		ag.mu.Lock()
		on := ag.settings.CheckUpdates
		ag.mu.Unlock()
		if on {
			_ = ag.CheckForUpdate(context.Background()) // a failed check is quietly retried next time
		}
	}
}

func (ag *Agent) beginUpdate(stage string) bool {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	if ag.upd.Stage != "" && ag.upd.Stage != "failed" {
		return false
	}
	ag.upd = updateState{Stage: stage}
	return true
}

// UpdateProgress reports a step of an install or restore.
func (ag *Agent) UpdateProgress(stage string, done, total int64) {
	ag.mu.Lock()
	ag.upd.Stage, ag.upd.Done, ag.upd.Total = stage, done, total
	ag.mu.Unlock()
}

func (ag *Agent) failUpdate(err error) {
	ag.mu.Lock()
	ag.upd = updateState{Stage: "failed", Error: err.Error()}
	ag.mu.Unlock()
	ag.Log("bad", "Update: %v", err)
}

// SetUpdateRecord tells the agent about the last install (after a restart).
func (ag *Agent) SetUpdateRecord(rec *UpdateRecord, notice, problem string) {
	ag.mu.Lock()
	ag.lastRec = rec
	ag.upd.Notice, ag.upd.Problem = notice, problem
	ag.mu.Unlock()
}
