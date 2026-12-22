package main

import (
	"os"
	"testing"
)

// Vault serves its own copy of Corvard Home's app switcher; it must match.
func TestNavMatchesHome(t *testing.T) {
	for _, p := range []string{"../Wodan Home/site/nav.js", "../home/site/nav.js"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if string(b) != navJS {
			t.Fatalf("Wodan Vault/nav.js differs from %s: copy it over", p)
		}
		return
	}
	t.Skip("Corvard Home not found next to Corvard Vault")
}
