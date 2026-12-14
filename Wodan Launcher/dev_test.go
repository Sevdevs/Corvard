package main

// go test -run TestDevServer with WODAN_DEV=<seconds> serves Wodan Home with
// pretend apps on 127.0.0.1:8760, for looking at the page in a browser.

import (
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
	secs, _ := strconv.Atoi(os.Getenv("WODAN_DEV"))
	if secs <= 0 {
		t.Skip("set WODAN_DEV=<seconds> to run")
	}
	home := App{ID: "home", Role: "home", Version: "1.1.0", dir: filepath.Join("..", "home")}
	mods := []App{
		{ID: "forensics", Name: "Forensics", Description: "Cases, evidence and memory analysis", Icon: "forensics", URL: "http://127.0.0.1:8770/", Version: "3.0.0.dev13"},
		{ID: "offense", Name: "Offense", Description: "Authorised pentesting and reporting", Icon: "offense", URL: "http://127.0.0.1:8765/", Version: "2.13.2"},
		{ID: "console", Name: "Console", Description: "Serial console for switches and routers", Icon: "console", URL: "http://127.0.0.1:8790/", Kind: "native", Exe: "WodanConsole.exe", Version: "1.1.0"},
		{ID: "collect", Name: "Collect", Description: "Evidence collector for Windows PCs", Icon: "collect", Kind: "tool", Exe: "WodanCollect.exe", Folder: "Wodan Collect", Version: "1.1.0"},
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
			case "console":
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
				return errors.New("Windows' administrator prompt was declined, so Wodan Collect didn't start")
			}
			return nil
		},
		Drives: func() ([]Drive, error) {
			return []Drive{{Letter: "E:", Label: "Personal HDD", FS: "NTFS", Free: 1100 << 30, Size: 1800 << 30},
				{Letter: "G:", Label: "SANDISK", FS: "exFAT", Free: 58 << 30, Size: 64 << 30, Removable: true}}, nil
		},
		PrepareUSB: func(d Drive, j CollectJob) (string, error) { return d.Letter + `\Wodan Collect`, nil },
		CollectOut: func() (string, string) {
			return `E:\Wodan-Collections`, "the external evidence folder (E:/Wodan-Collections)"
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
	})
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
