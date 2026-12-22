package main

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	brand = "Corvard"

	// The platform's name until 1.6. Installs from then have programs and
	// folders called after it, and their Docker data (cases, evidence copies,
	// engagements) is stored under it. This is the only place it is needed: to
	// go back to such a version, and to find that data (olddata.go).
	oldBrand = "Wodan"
)

// mainExe is the platform program in root: Corvard.exe, or the old one after
// going back to a version from before 2.0.
func mainExe(root string) string {
	if fileExists(filepath.Join(root, brand+".exe")) {
		return brand + ".exe"
	}
	return oldBrand + ".exe"
}

// homeDir is the Home folder in root, under whichever name it has.
func homeDir(root string) string {
	if fileExists(filepath.Join(root, brand+" Home", "VERSION")) {
		return filepath.Join(root, brand+" Home")
	}
	return filepath.Join(root, oldBrand+" Home")
}

// newFolderName turns an app folder's old name into "Corvard Forensics"; "" for any
// other name.
func newFolderName(name string) string {
	if rest, ok := strings.CutPrefix(name, oldBrand+" "); ok && rest != "" {
		return brand + " " + rest
	}
	return ""
}

// followRename returns where a folder named in someone's settings is now: p
// itself while it exists, or the same place with the app folders' new names
// if that exists; "" if neither does.
func followRename(p string) string {
	if dirExists(p) {
		return p
	}
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
	q := p
	for _, part := range parts {
		if n := newFolderName(part); n != "" {
			q = strings.Replace(q, part, n, 1)
			if dirExists(q) {
				return q
			}
		}
	}
	return ""
}

// leftBehind names old-named folders in root that still hold someone's
// evidence, vault or settings: unzipping version 2 over an earlier one, or a
// git pull, leaves them there.
func leftBehind(root string) (out []string) {
	for _, pre := range protectedPrefixes {
		top, rest, _ := strings.Cut(pre, "/")
		old := oldBrand + strings.TrimPrefix(top, brand)
		if top == brand+" Home" || contains(out, old) {
			continue
		}
		p := filepath.Join(root, old, filepath.FromSlash(rest))
		if fileExists(p) {
			out = append(out, old)
			continue
		}
		entries, _ := os.ReadDir(p)
		for _, e := range entries {
			if e.Name() != "README.txt" {
				out = append(out, old)
				break
			}
		}
	}
	return out
}
