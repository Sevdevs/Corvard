package main

// Cross-platform part of the launcher: finding Elucetic apps and preparing
// Elucetic Home. Free of Windows calls so it is unit-tested on any OS.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const manifestName = "elucetic-app.json"

// App is one Elucetic app folder, as described by its elucetic-app.json.
type App struct {
	ID          string `json:"id"`
	Role        string `json:"role,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Order       int    `json:"order,omitempty"`
	Icon        string `json:"icon,omitempty"`
	URL         string `json:"url"`
	Health      string `json:"health"`
	Project     string `json:"project"`
	Version     string `json:"version,omitempty"`
	// Settings in the app's .env that name a folder which may be missing (an
	// external drive): variable -> folder to use instead, relative to the app.
	OptionalPaths map[string]string `json:"optional_paths,omitempty"`
	// Kind: "docker" (the default: a docker-compose.yml app), "native" (a
	// Windows program Elucetic.exe starts in the background, such as Elucetic
	// Console, which needs the PC's COM ports) or "tool" (a program the
	// examiner runs themselves, such as Elucetic Collect; shown in Elucetic Home,
	// never started by Elucetic.exe).
	Kind   string   `json:"kind,omitempty"`
	Exe    string   `json:"exe,omitempty"`
	Args   []string `json:"args,omitempty"`
	Folder string   `json:"folder,omitempty"` // the app's folder name, for Elucetic Home
	dir    string
}

func (a App) isHome() bool  { return a.Role == "home" }
func (a App) native() bool  { return a.Kind == "native" }
func (a App) tool() bool    { return a.Kind == "tool" }
func (a App) dockerd() bool { return !a.native() && !a.tool() }

// valid explains what is wrong with a manifest, or returns "".
func (a App) valid() string {
	if a.isHome() {
		// Elucetic Home is served by Elucetic.exe itself from its site folder.
		if a.ID == "" || a.Kind != "" {
			return "is incomplete"
		}
		return ""
	}
	switch a.Kind {
	case "", "docker":
		if a.ID == "" || a.Project == "" || a.URL == "" || a.Health == "" {
			return "is incomplete"
		}
	case "native":
		if a.ID == "" || a.Exe == "" || a.URL == "" || a.Health == "" || a.Role != "" {
			return "is incomplete"
		}
	case "tool":
		if a.ID == "" || a.Exe == "" || a.Role != "" {
			return "is incomplete"
		}
	default:
		return fmt.Sprintf("has an unknown kind %q", a.Kind)
	}
	if a.Exe != "" && (a.Exe != filepath.Base(a.Exe) || !strings.EqualFold(filepath.Ext(a.Exe), ".exe")) {
		return "names a program outside its own folder"
	}
	return ""
}

func discover(root string) (home *App, modules []App, problems []string, err error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		raw, err := os.ReadFile(filepath.Join(dir, manifestName))
		if err != nil {
			continue // not an Elucetic app folder
		}
		var a App
		if err := json.Unmarshal(raw, &a); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s is unreadable", e.Name(), manifestName))
			continue
		}
		if why := a.valid(); why != "" {
			problems = append(problems, fmt.Sprintf("%s: %s %s", e.Name(), manifestName, why))
			continue
		}
		need := "docker-compose.yml"
		switch {
		case a.isHome():
			need = filepath.Join("site", "index.html")
		case !a.dockerd():
			need = a.Exe
		}
		if _, err := os.Stat(filepath.Join(dir, need)); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s is missing", e.Name(), need))
			continue
		}
		a.dir, a.Folder = dir, e.Name()
		if v, err := os.ReadFile(filepath.Join(dir, "VERSION")); err == nil {
			a.Version = strings.TrimSpace(string(v))
		}
		if a.isHome() {
			h := a
			home = &h
		} else {
			modules = append(modules, a)
		}
	}
	sort.Slice(modules, func(i, j int) bool {
		if modules[i].Order != modules[j].Order {
			return modules[i].Order < modules[j].Order
		}
		return modules[i].Name < modules[j].Name
	})
	return
}

// alive asks an app's health URL; returns the version it reports.
func alive(a App) (string, bool) {
	c := http.Client{Timeout: 2 * time.Second}
	r, err := c.Get(a.Health)
	if err != nil {
		return "", false
	}
	defer r.Body.Close()
	var h struct {
		Version string `json:"version"`
	}
	if r.StatusCode != 200 {
		return "", false
	}
	_ = json.NewDecoder(r.Body).Decode(&h)
	return h.Version, true
}

func current(a App) bool {
	if a.tool() {
		return true // nothing to run
	}
	v, up := alive(a)
	return up && (a.Version == "" || v == a.Version)
}

// port is the TCP port an app is published on, from its URL.
func (a App) port() string {
	u, err := url.Parse(a.URL)
	if err != nil {
		return ""
	}
	return u.Port()
}

// otherHolder picks, from `docker ps --filter publish=PORT` output (one
// compose project label per line), a project other than the app's own.
func otherHolder(out, own string) string {
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" && l != own {
			return l
		}
	}
	return ""
}

// readDotEnv reads KEY=VALUE lines from a .env file (comments, blank lines
// and surrounding quotes handled as docker compose does for simple values).
func readDotEnv(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	text := strings.TrimPrefix(string(b), "\ufeff") // Notepad may add a byte-order mark
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if v != "" && (v[0] == '"' || v[0] == '\'') {
			if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
				v = v[1 : 1+end]
			}
		} else if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i]) // a comment after the value
		}
		out[strings.TrimSpace(strings.TrimPrefix(k, "export "))] = v
	}
	return out
}

// pathFallbacks returns, for each optional folder the app's .env names but
// which does not exist right now, the folder to use instead, and a note.
func (a App) pathFallbacks() (env map[string]string, notes []string) {
	env = map[string]string{}
	if len(a.OptionalPaths) == 0 {
		return env, nil
	}
	dot := readDotEnv(filepath.Join(a.dir, ".env"))
	keys := make([]string, 0, len(a.OptionalPaths))
	for k := range a.OptionalPaths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := dot[k]
		if v == "" {
			continue
		}
		p := v
		if !filepath.IsAbs(p) && !(len(p) >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\')) {
			p = filepath.Join(a.dir, p)
		}
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			continue
		}
		env[k] = a.OptionalPaths[k]
		notes = append(notes, fmt.Sprintf("%s: %s is not available (is the drive connected?); starting without it", a.Name, v))
	}
	return env, notes
}

// applyFallbacks sets the fallback folders for this start and takes away the
// ones a previous start set: once the drive is connected again, the folder in
// .env must count again.
func (a App) applyFallbacks(fallbacks map[string]string) {
	fallbackMu.Lock()
	defer fallbackMu.Unlock()
	for k := range a.OptionalPaths {
		if v, missing := fallbacks[k]; missing {
			os.Setenv(k, v)
			fallbackSet[k] = true
		} else if fallbackSet[k] {
			os.Unsetenv(k)
			delete(fallbackSet, k)
		}
	}
}

var (
	fallbackMu  sync.Mutex
	fallbackSet = map[string]bool{}
)

// workDescription turns what an app reports about itself into a line for the
// Stop and Update dialogs, or "" if it is idle.
func workDescription(id string, active int) string {
	if active <= 0 {
		return ""
	}
	plural := func(one, many string) string {
		if active == 1 {
			return one
		}
		return fmt.Sprintf(many, active)
	}
	switch id {
	case "forensics":
		return plural("Forensics is working on 1 job (such as hashing or analysing evidence)",
			"Forensics is working on %d jobs (such as hashing or analysing evidence)")
	case "offense":
		return plural("Offense is running or waiting to run 1 scan or action", "Offense is running or waiting to run %d scans and actions")
	}
	return ""
}

// startErr is a start failure with a short reason for Elucetic Home's tile.
type startErr struct {
	short string
	err   error
}

func (e startErr) Error() string { return e.err.Error() }

func shortReason(err error) string {
	var se startErr
	if errors.As(err, &se) {
		return se.short
	}
	return "it could not start"
}

// virtualizationProblem explains why Docker can't run when the Windows
// hypervisor isn't running, from what Windows reported ("hypervisor=False",
// "firmware=True"). Anything unclear is no problem: Docker is tried as usual.
func virtualizationProblem(report string) error {
	r := strings.ToLower(report)
	if !strings.Contains(r, "hypervisor=false") {
		return nil
	}
	if strings.Contains(r, "firmware=true") {
		return startErr{"Windows' virtualization feature is off", errors.New("Docker can't run because the Windows hypervisor isn't running. " +
			"Open 'Turn Windows features on or off', tick 'Virtual Machine Platform' and 'Windows Subsystem for Linux', restart the PC, then open Elucetic.exe again")}
	}
	return startErr{"virtualization is off in this PC's BIOS", errors.New("Docker can't run because virtualization is turned off in this PC's BIOS/UEFI settings. " +
		"Restart into the BIOS (usually Del or F2 while the PC starts), turn on SVM Mode (AMD) or Intel Virtualization Technology (Intel), save, and open Elucetic.exe again. " +
		"This is often switched off by a BIOS update or reset")}
}

// lastLines keeps the end of a command's output for the activity list.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// busyWork lists work that stopping Elucetic now would interrupt: Forensics
// jobs (hashing, copying or analysing evidence) and Offense scans.
func busyWork(apps []App) []string {
	work := make([]string, len(apps))
	var wg sync.WaitGroup
	for i, a := range apps {
		if a.ID == "forensics" || a.ID == "offense" { // asked at the same time: each needs a moment
			wg.Add(1)
			go func() {
				defer wg.Done()
				work[i] = workDescription(a.ID, activeJobs(a))
			}()
		}
	}
	wg.Wait()
	var out []string
	for _, w := range work {
		if w != "" {
			out = append(out, w)
		}
	}
	return out
}

// activeJobs asks an app how many jobs it is running or has waiting (0 if it
// doesn't answer).
func activeJobs(a App) int {
	u, err := url.Parse(a.URL)
	if err != nil {
		return 0
	}
	u.Path = "/api/system/health"
	c := http.Client{Timeout: 5 * time.Second}
	r, err := c.Get(u.String())
	if err != nil {
		return 0
	}
	defer r.Body.Close()
	var h struct {
		Jobs int `json:"jobs_active"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&h)
	return h.Jobs
}
