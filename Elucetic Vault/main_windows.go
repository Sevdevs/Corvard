//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

func main() {
	// -background: started by Elucetic.exe, with no window and no browser tab;
	// Elucetic Home opens it. Stopped by Elucetic.exe (which also locks the vault:
	// the key only ever lives in this process's memory).
	background := flag.Bool("background", false, "run without opening the browser (started by Elucetic.exe)")
	flag.Parse()
	k32 := syscall.NewLazyDLL("kernel32.dll")
	if t, err := syscall.UTF16PtrFromString("Elucetic Vault"); err == nil {
		k32.NewProc("SetConsoleTitleW").Call(uintptr(unsafe.Pointer(t)))
	}
	exe, _ := os.Executable()
	path := filepath.Join(filepath.Dir(exe), "vault", "elucetic.vault")
	app := &App{v: NewVault(path), clip: newClipboard(), pwned: NewPwned(), token: newToken()}
	l, err := listen()
	if err != nil {
		fmt.Println("  ×", err)
		if !*background {
			fmt.Scanln()
		}
		os.Exit(1)
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/", port)
	fmt.Printf("\n  ELUCETIC VAULT  ·  version %s\n\n", version)
	fmt.Printf("  Open %s in your browser (it opens by itself).\n", url)
	fmt.Printf("  Vault file: %s\n\n", path)
	fmt.Println("  Close this window to stop Elucetic Vault (and lock the vault).")
	if !*background {
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
	go app.AutoLockLoop(context.Background(), 15*time.Second)
	srv := &http.Server{Handler: app.Server(), ReadHeaderTimeout: 10 * time.Second}
	if err := srv.Serve(l); err != nil {
		fmt.Println("  ×", err)
	}
}
