//go:build !windows

package main

import (
	"fmt"
	"net/http"
	"os"
)

// Outside Windows: a simulated switch on port "SIM", to try the page.
func main() {
	sim := newSim()
	hub := NewHub(Platform{
		Ports: func() ([]PortInfo, error) { return []PortInfo{{Name: "SIM", Device: `\Device\Simulated`}}, nil },
		Diag: func() (any, error) {
			return []map[string]string{{"FriendlyName": "Simulated switch (SIM)", "Class": "Ports", "Status": "OK", "InstanceId": "SIM\\0"}}, nil
		},
		Open: func(string, int) (Port, error) { sim = newSim(); return sim, nil },
	}, "console-logs")
	l, port, err := listen(false)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	tok := os.Getenv("ELUCETIC_CONSOLE_TOKEN")
	if tok == "" {
		tok = newToken()
	}
	fmt.Printf("http://127.0.0.1:%d/\n", port)
	_ = http.Serve(l, Server(hub, tok, port))
}
