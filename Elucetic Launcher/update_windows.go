//go:build windows

package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Set by runAgent: the Home server (closed to hand the port to the new
// version), the platform folder and Elucetic Home.
var (
	agentSrv  *http.Server
	agentRoot string
	agentHome App
)

func updatesDir() string     { return filepath.Join(agentHome.dir, "updates") }
func lastRecordPath() string { return filepath.Join(updatesDir(), "last.json") }

// installUpdate downloads, checks and installs a release, then restarts
// into it. Any failure before the restart leaves the running version as it
// was (and starts its apps again if they were stopped).
func installUpdate(u *Updater, ag *Agent, a *Available) error {
	ctx := context.Background()
	step("Downloading Elucetic %s", a.Version)
	zipPath, err := u.Download(ctx, a, filepath.Join(updatesDir(), a.Version), func(done, total int64) {
		ag.UpdateProgress("downloading", done, total)
	})
	if err != nil {
		return fmt.Errorf("download: %v", err)
	}
	ag.UpdateProgress("checking", 0, 0)
	if err := CheckZip(zipPath, a.Manifest); err != nil {
		os.Remove(zipPath)
		return err
	}
	ok("Elucetic %s downloaded and checked against its signed manifest", a.Version)
	ag.UpdateProgress("stopping", 0, 0)
	ag.SetPhase("updating")
	if err := stopEverything(ag); err != nil {
		restartApps(ag)
		return fmt.Errorf("these apps could not be stopped, so nothing was changed: %v", err)
	}
	ag.UpdateProgress("installing", 0, 0)
	step("Installing Elucetic %s (the files being replaced are backed up first)", a.Version)
	rec, err := ApplyUpdate(agentRoot, zipPath, a.Manifest, agentHome.Version, filepath.Join(updatesDir(), "backup-"+agentHome.Version),
		func(r *UpdateRecord) error { return SaveRecord(lastRecordPath(), r) })
	if err != nil {
		// Everything is put back already; this also settles the update record.
		if _, rerr := RecoverInterrupted(agentRoot, updatesDir()); rerr != nil {
			bad("Could not settle the update record: %v", rerr)
		}
		restartApps(ag)
		return fmt.Errorf("installing failed and nothing was changed: %v", err)
	}
	if err := SaveRecord(lastRecordPath(), rec); err != nil {
		bad("Could not write the update record: %v", err)
	}
	ok("Installed Elucetic %s; restarting into it", a.Version)
	ag.UpdateProgress("restarting", 0, 0)
	relaunch(ag, rec.To, rec)
	return nil
}

// restoreUpdate puts back the version that ran before the last update.
func restoreUpdate(ag *Agent, rec *UpdateRecord) error {
	ag.UpdateProgress("stopping", 0, 0)
	ag.SetPhase("updating")
	if err := stopEverything(ag); err != nil {
		restartApps(ag)
		return fmt.Errorf("these apps could not be stopped, so nothing was changed: %v", err)
	}
	ag.UpdateProgress("restoring", 0, 0)
	step("Going back to Elucetic %s", rec.From)
	if err := RestoreBackup(agentRoot, rec); err != nil {
		restartApps(ag)
		return err
	}
	rec.State = "undone"
	_ = SaveRecord(lastRecordPath(), rec)
	ag.changeSettings(func(s *Settings) { s.Skipped = rec.To })
	relaunch(ag, rec.From, nil)
	return nil
}

// restartApps brings the apps back after an update that didn't go ahead.
func restartApps(ag *Agent) {
	ag.SetPhase("starting")
	go startApps(ag)
}

// relaunch hands over to the program now in the folder: it frees Home's
// port, starts the new control centre and waits for it to answer with the
// expected version. If it doesn't, the update (rec) is undone and the
// previous version started again.
func relaunch(ag *Agent, expect string, rec *UpdateRecord) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = agentSrv.Shutdown(ctx)
	cancel()
	child, err := spawnAgent()
	if err == nil && waitForHome(expect, 3*time.Minute) {
		ag.Exit()
		return
	}
	if child != nil {
		_ = child.Kill()
	}
	if rec == nil {
		msgBox("Elucetic "+expect+" did not start.\n\nDetails are in:\n"+agentLogPath(agentRoot), "Elucetic", mbIconError)
		ag.Exit()
		return
	}
	bad("Elucetic %s did not start; going back to %s", expect, rec.From)
	if err := RestoreBackup(agentRoot, rec); err != nil {
		bad("Could not go back: %v", err)
	}
	rec.State = "undone"
	_ = SaveRecord(lastRecordPath(), rec)
	s := LoadSettings(filepath.Join(agentHome.dir, "settings.json"))
	s.Skipped = rec.To
	_ = SaveSettings(filepath.Join(agentHome.dir, "settings.json"), s)
	if _, err := spawnAgent(); err != nil || !waitForHome(rec.From, 2*time.Minute) {
		msgBox("Elucetic could not be updated, and the previous version did not start again either.\n\nDetails are in:\n"+agentLogPath(agentRoot), "Elucetic", mbIconError)
	}
	ag.Exit()
}

func spawnAgent() (*os.Process, error) {
	cmd := exec.Command(filepath.Join(agentRoot, "Elucetic.exe"), "-agent")
	cmd.Dir = agentRoot
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | createNewProcessGroup}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd.Process, nil // kept, so a version that doesn't start can be ended
}

func waitForHome(version string, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if v, up := alive(agentHome); up && v == version {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// afterUpdate runs in a freshly started control centre: it reports how the
// last update went once the apps have started, and tidies up.
func afterUpdate(ag *Agent) {
	rec := LoadRecord(lastRecordPath())
	if rec == nil {
		return
	}
	switch {
	case rec.State == "installed" && rec.To == agentHome.Version:
		go func() {
			for ag.Phase() == "starting" {
				time.Sleep(time.Second)
			}
			var failed []string
			for _, m := range ag.Mods {
				if ag.failed(m.ID) {
					failed = append(failed, m.Name)
				}
			}
			CleanLeftovers(rec, updatesDir())
			_ = os.RemoveAll(filepath.Join(updatesDir(), rec.To)) // the downloaded zip is no longer needed
			CleanAside(agentRoot)
			_ = SaveRecord(lastRecordPath(), rec)
			if len(failed) > 0 {
				ag.SetUpdateRecord(rec, "", fmt.Sprintf("Elucetic %s is installed, but %s didn't start.", rec.To, strings.Join(failed, " and ")))
				return
			}
			notice := ""
			if t, err := time.Parse(time.RFC3339, rec.Installed); err == nil && time.Since(t) < 30*time.Minute {
				notice = fmt.Sprintf("Elucetic was updated from %s to %s.", rec.From, rec.To)
				ok("%s", notice)
			}
			ag.SetUpdateRecord(rec, notice, "")
		}()
	case rec.State == "interrupted":
		CleanAside(agentRoot)
		rec.State = "interrupted-reported"
		_ = SaveRecord(lastRecordPath(), rec)
		ag.SetUpdateRecord(nil, fmt.Sprintf("The update to Elucetic %s didn't finish, so nothing was changed: you still have %s. You can try it again.", rec.To, rec.From), "")
	case rec.State == "undone" && rec.From == agentHome.Version:
		CleanAside(agentRoot)
		rec.State = "undone-reported"
		_ = SaveRecord(lastRecordPath(), rec)
		ag.SetUpdateRecord(nil, fmt.Sprintf("Elucetic went back to %s, and won't offer %s again (you can still install it from the update settings).", rec.From, rec.To), "")
	default:
		CleanAside(agentRoot)
	}
}
