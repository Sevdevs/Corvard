package main

// Cross-platform part of the launcher: finding Corvard apps and preparing
// Corvard Home. Free of Windows calls so it is unit-tested on any OS.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const manifestName = "corvard-app.json"

// App is one Corvard app folder, as described by its corvard-app.json.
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
	// Windows program Corvard.exe starts in the background, such as Corvard
	// Console, which needs the PC's COM ports) or "tool" (a program the
	// examiner runs themselves, such as Corvard Collect; shown in Corvard Home,
	// never started by Corvard.exe).
	Kind   string   `json:"kind,omitempty"`
	Exe    string   `json:"exe,omitempty"`
	Args   []string `json:"args,omitempty"`
	Folder string   `json:"folder,omitempty"` // the app's folder name, for Corvard Home
	dir    string
}

func (a App) isHome() bool  { return a.Role == "home" }
func (a App) native() bool  { return a.Kind == "native" }
func (a App) tool() bool    { return a.Kind == "tool" }
func (a App) dockerd() bool { return !a.native() && !a.tool() }

// valid explains what is wrong with a manifest, or returns "".
func (a App) valid() string {
	if a.isHome() {
		// Corvard Home is served by Corvard.exe itself from its site folder.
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
			continue // not a Corvard app folder
		}
		if n := newFolderName(e.Name()); n != "" && fileExists(filepath.Join(root, n, manifestName)) {
			problems = append(problems, fmt.Sprintf("%s: not used, because %s is here too", e.Name(), n))
			continue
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
	if home != nil && filepath.Base(home.dir) == brand+" Home" {
		for _, old := range leftBehind(root) {
			problems = append(problems, fmt.Sprintf("%s still holds your data from before the new name. Stop Corvard and move what is in it to %s", old, newFolderName(old)))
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
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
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
		if q := followRename(p); q != "" {
			env[k] = filepath.ToSlash(q)
			notes = append(notes, fmt.Sprintf("%s: %s is now %s", a.Name, v, q))
			continue
		}
		env[k] = a.OptionalPaths[k]
		notes = append(notes, fmt.Sprintf("%s: %s is not available (is the drive connected?); starting without it", a.Name, v))
	}
	return env, notes
}

// startErr is a start failure with a short reason for Corvard Home's tile.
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
			"Open 'Turn Windows features on or off', tick 'Virtual Machine Platform' and 'Windows Subsystem for Linux', restart the PC, then open Corvard.exe again")}
	}
	return startErr{"virtualization is off in this PC's BIOS", errors.New("Docker can't run because virtualization is turned off in this PC's BIOS/UEFI settings. " +
		"Restart into the BIOS (usually Del or F2 while the PC starts), turn on SVM Mode (AMD) or Intel Virtualization Technology (Intel), save, and open Corvard.exe again. " +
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
