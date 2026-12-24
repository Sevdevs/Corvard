package main

import (
	"os"
	"testing"
)

// Vault serves its own copy of Elucetic Home's app switcher; it must match.
func TestNavMatchesHome(t *testing.T) {
	for _, p := range []string{"../Elucetic Home/site/nav.js", "../home/site/nav.js"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if string(b) != navJS {
			t.Fatalf("Elucetic Vault/nav.js differs from %s: copy it over", p)
		}
		return
	}
	t.Skip("Elucetic Home not found next to Elucetic Vault")
}

func TestGlowCopyMatchesHome(t *testing.T) {
	want, err := os.ReadFile("../Elucetic Home/site/glow.js")
	if err != nil {
		t.Skip("Elucetic Home isn't beside this folder")
	}
	if string(want) != glowJS {
		t.Fatal("Elucetic Vault/glow.js differs from Elucetic Home's: copy it over")
	}
}
