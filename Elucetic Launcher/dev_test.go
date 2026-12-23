package main

// go test -run TestDevServer with ELUCETIC_DEV=<seconds> serves Elucetic Home with
// pretend apps on 127.0.0.1:8760, for looking at the page in a browser.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestDevServer(t *testing.T) {
	secs, _ := strconv.Atoi(os.Getenv("ELUCETIC_DEV"))
	if secs <= 0 {
		t.Skip("set ELUCETIC_DEV=<seconds> to run")
	}
	home := App{ID: "home", Role: "home", Version: "1.1.0", dir: filepath.Join("..", "Elucetic Home")}
	mods := []App{
		{ID: "forensics", Name: "Forensics", Description: "Cases, evidence and memory analysis", Icon: "forensics", URL: "http://127.0.0.1:8770/", Version: "3.0.0.dev13"},
		{ID: "offense", Name: "Offense", Description: "Authorised pentesting and reporting", Icon: "offense", URL: "http://127.0.0.1:8765/", Version: "2.13.2"},
		{ID: "console", Name: "Console", Description: "Serial console for switches and routers", Icon: "console", URL: "http://127.0.0.1:8790/", Kind: "native", Exe: "EluceticConsole.exe", Version: "1.1.0"},
		{ID: "vault", Name: "Vault", Description: "Encrypted secrets for engagements and cases", Icon: "vault", URL: "http://127.0.0.1:8780/", Kind: "native", Exe: "EluceticVault.exe", Version: "1.0.0"},
		{ID: "collect", Name: "Collect", Description: "Evidence collector for Windows PCs", Icon: "collect", Kind: "tool", Exe: "EluceticCollect.exe", Folder: "Elucetic Collect", Version: "1.1.0"},
	}
	start := time.Now()
	var ag *Agent
	ag = NewAgent(home, mods, Ops{
		Probe: func(a App) (string, bool) {
			el := time.Since(start)
			if ag.Phase() == "stopped" || ag.Phase() == "stopping" {
				return "", false
			}
			switch a.ID {
			case "forensics":
				return a.Version, el > 2*time.Second
			case "console", "vault":
				return a.Version, el > 3*time.Second
			}
			return "", false
		},
		StopAll: func(ag *Agent) error {
			for _, n := range []string{"Console", "Offense", "Forensics"} {
				ag.Log("info", "Stopping %s...", n)
				time.Sleep(400 * time.Millisecond)
				ag.Log("ok", "%s stopped", n)
			}
			return nil
		},
		CollectLocal: func(j CollectJob) error {
			if j.Notes == "decline" {
				return errors.New("Windows' administrator prompt was declined, so Elucetic Collect didn't start")
			}
			return nil
		},
		Drives: func() ([]Drive, error) {
			return []Drive{{Letter: "E:", Label: "Personal HDD", FS: "NTFS", Free: 1100 << 30, Size: 1800 << 30},
				{Letter: "G:", Label: "SANDISK", FS: "exFAT", Free: 58 << 30, Size: 64 << 30, Removable: true}}, nil
		},
		PrepareUSB: func(d Drive, j CollectJob) (string, error) { return d.Letter + `\Elucetic Collect`, nil },
		CollectOut: func() (string, string) {
			return `E:\Elucetic-Collections`, "the external evidence folder (E:/Elucetic-Collections)"
		},
		StartApp: func(ag *Agent, a App) error {
			time.Sleep(2 * time.Second)
			if a.ID == "offense" {
				return errors.New("Docker could not start it")
			}
			return nil
		},
		Busy: func() []string {
			return []string{"Forensics is working on 1 job (such as hashing or analysing evidence)"}
		},
		CheckUpdate: func(ctx context.Context) (*Available, error) {
			return &Available{Version: "1.3.0", Released: "2026-12-14", Size: 96 << 20,
				Notes: "- Elucetic tells you when there's a new version, and you choose whether to update\n- Updates are signed and checked before anything is installed\n- One click to go back to the previous version"}, nil
		},
		InstallUpdate: func(ag *Agent, a *Available) error {
			for i := int64(0); i <= 96; i += 8 {
				ag.UpdateProgress("downloading", i<<20, 96<<20)
				time.Sleep(250 * time.Millisecond)
			}
			for _, st := range []string{"checking", "stopping", "installing"} {
				ag.UpdateProgress(st, 0, 0)
				time.Sleep(1500 * time.Millisecond)
			}
			ag.SetPhase("running")
			return errors.New("Elucetic Console could not be stopped, so nothing was changed")
		},
	})
	ag.settingsPath = filepath.Join(t.TempDir(), "settings.json")
	ag.settings = LoadSettings(ag.settingsPath)
	go ag.UpdateLoop(3*time.Second, time.Hour)
	go func() {
		ag.Log("info", "Docker is running")
		ag.Log("info", "Starting Forensics 3.0.0.dev13")
		time.Sleep(1500 * time.Millisecond)
		ag.Log("info", "Starting Offense 2.13.2")
		time.Sleep(1500 * time.Millisecond)
		ag.Log("bad", "Offense could not start: exit status 1\nError response from daemon: pull access denied")
		ag.Fail("offense", "Docker could not start it")
		ag.Log("ok", "Forensics is running")
		ag.Log("ok", "Console is running")
		ag.SetPhase("running")
	}()
	l, err := net.Listen("tcp", "127.0.0.1:8760")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, ag.Server())
	go ag.Watch(time.Second)
	select {
	case <-ag.Done():
	case <-time.After(time.Duration(secs) * time.Second):
	}
}
