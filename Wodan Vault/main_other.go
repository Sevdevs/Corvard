//go:build !windows

package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"
)

// Outside Windows (for development): no native clipboard, the page copies
// with the browser. WODAN_VAULT_FILE and WODAN_VAULT_TOKEN may be set.
func main() {
	path := os.Getenv("WODAN_VAULT_FILE")
	if path == "" {
		path = "vault/wodan.vault"
	}
	tok := os.Getenv("WODAN_VAULT_TOKEN")
	if tok == "" {
		tok = newToken()
	}
	app := &App{v: NewVault(path), pwned: NewPwned(), token: tok}
	l, err := listen()
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	go app.AutoLockLoop(context.Background(), 15*time.Second)
	fmt.Printf("http://127.0.0.1:%d/\n", port)
	_ = (&http.Server{Handler: app.Server(), ReadHeaderTimeout: 10 * time.Second}).Serve(l)
}
