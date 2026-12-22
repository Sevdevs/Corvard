package main

// Cases, engagements and evidence copies live in Docker volumes. Installs
// from before 2.0 have them under the platform's old name, with a database
// called after it too. Renaming a volume means copying all of it, so it is
// left as it is, and the app is told which one to use: adoptOldData writes
// that into the app's .env once, where every way of starting the app
// (Corvard.exe, corvardctl.py, docker compose) finds it.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// oldProject is the Docker project an app had before 2.0.
func oldProject(a App) string {
	old := strings.ToLower(oldBrand)
	return map[string]string{"forensics": old + "-forensics", "offense": old}[a.ID]
}

func isOurs(project string) bool {
	p := strings.ToLower(project)
	return strings.HasPrefix(p, strings.ToLower(brand)) || strings.HasPrefix(p, strings.ToLower(oldBrand))
}

// adoptOldData makes a use the settings and the Docker data of an install
// from before 2.0, if there are any. An unclear answer from Docker is an
// error: starting on empty storage would look as if every case were gone.
func adoptOldData(a App, docker func(args ...string) (string, error)) error {
	old := oldProject(a)
	if old == "" {
		return nil
	}
	name := strings.ToLower(oldBrand)
	out, err := docker("volume", "ls", "--format", "{{.Name}}")
	if err != nil {
		return fmt.Errorf("listing Docker's volumes: %v %s", err, lastLines(out, 3))
	}
	store := old + "_" + name // compose's <project>_<volume>
	found := false
	for _, l := range strings.Split(out, "\n") {
		found = found || strings.TrimSpace(l) == store+"-pg"
	}
	if found {
		// The old containers must be gone first: two databases on one volume
		// would damage it.
		out, err = docker("ps", "-a", "-q", "--filter", "label=com.docker.compose.project="+old)
		if err != nil {
			return fmt.Errorf("looking for the earlier version's containers: %v %s", err, lastLines(out, 3))
		}
		if strings.TrimSpace(out) != "" {
			if out, err = docker("compose", "-p", old, "down"); err != nil {
				return fmt.Errorf("stopping the earlier version: %v %s", err, lastLines(out, 3))
			}
		}
	}
	env := filepath.Join(a.dir, ".env")
	b, err := os.ReadFile(env)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	have := readDotEnv(env)
	add := ""
	// Settings keep their values, exactly as written, under today's names.
	// (The old lines stay, for going back to the earlier version.)
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "export "), "=")
		if rest, old := strings.CutPrefix(strings.TrimSpace(k), strings.ToUpper(oldBrand)+"_"); ok && old {
			if n := "CORVARD_" + rest; have[n] == "" {
				have[n] = "set"
				add += n + "=" + v + "\n"
			}
		}
	}
	if found && have["CORVARD_STORE"] == "" {
		if have["CORVARD_DB_PASSWORD"] == "" {
			add += "CORVARD_DB_PASSWORD=" + name + "\n" // the default then
		}
		add += "# Your data from before version 2.0 is stored in Docker under these names.\n" +
			"# Without them Corvard starts with empty storage.\n" +
			"CORVARD_STORE=" + store + "\nCORVARD_DB_NAME=" + name + "\n"
	}
	if add == "" {
		return nil
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	tmp := env + ".new"
	if err := os.WriteFile(tmp, []byte(text+"\n# Added by Corvard 2.0 from the earlier version:\n"+add), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, env)
}
