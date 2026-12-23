//go:build windows

package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

func main() {
	// -background: started by Elucetic.exe, with no window and no browser tab;
	// Elucetic Home opens it. Stopped by Elucetic.exe.
	background := flag.Bool("background", false, "run without opening the browser (started by Elucetic.exe)")
	flag.Parse()
	k32 := syscall.NewLazyDLL("kernel32.dll")
	if t, err := syscall.UTF16PtrFromString("Elucetic Console"); err == nil {
		k32.NewProc("SetConsoleTitleW").Call(uintptr(unsafe.Pointer(t)))
	}
	exe, _ := os.Executable()
	logDir := filepath.Join(filepath.Dir(exe), "console-logs")
	hub := NewHub(Platform{Ports: listPorts, Diag: usbDiag, Open: openSerial}, logDir)
	l, port, err := listen(*background)
	if err != nil {
		fmt.Println("  ×", err)
		if !*background {
			fmt.Scanln()
		}
		os.Exit(1)
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/", port)
	fmt.Printf("\n  ELUCETIC CONSOLE  ·  version %s\n\n", version)
	fmt.Printf("  Open %s in your browser (it opens by itself).\n", url)
	fmt.Printf("  Session logs: %s\n\n", logDir)
	fmt.Println("  Close this window to stop Elucetic Console.")
	if !*background {
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
	srv := &http.Server{Handler: Server(hub, newToken(), port)}
	if err := srv.Serve(l); err != nil {
		fmt.Println("  ×", err)
		if !*background {
			fmt.Scanln()
		}
	}
}
