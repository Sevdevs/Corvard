package main

// Corvard was called Wodan until version 1.6. The programs, folders and
// release files of older installs carry the old name, so everything that
// looks for a file by name accepts both, and an update to a version with the
// new names moves the old folders over (moveFolders in update.go).
//
// Some names inside keep "wodan" for good, because data made by earlier
// versions depends on them: the Docker projects, volumes and database, the
// WODAN_ settings, the evidence key label and the vault file format.

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	brand    = "Corvard"
	oldBrand = "Wodan"
)

// mainExe is the platform program in root: Corvard.exe, or Wodan.exe in a
// folder that hasn't been moved to the new names.
func mainExe(root string) string {
	if fileExists(filepath.Join(root, brand+".exe")) {
		return brand + ".exe"
	}
	return oldBrand + ".exe"
}

// homeDir is the Home folder in root, under whichever name it has.
func homeDir(root string) string {
	if fileExists(filepath.Join(root, brand+" Home", manifestName)) {
		return filepath.Join(root, brand+" Home")
	}
	return filepath.Join(root, oldBrand+" Home")
}

// newFolderName turns "Wodan Forensics" into "Corvard Forensics"; "" for any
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
// evidence, vault or settings. An update moves these; unzipping a new version
// over an old folder, or a git pull, doesn't.
func leftBehind(root string) (out []string) {
	for _, pre := range protectedPrefixes {
		top, _, _ := strings.Cut(pre, "/")
		if !strings.HasPrefix(top, oldBrand+" ") || top == oldBrand+" Home" || contains(out, top) {
			continue
		}
		p := filepath.Join(root, filepath.FromSlash(pre))
		if fileExists(p) {
			out = append(out, top)
			continue
		}
		entries, _ := os.ReadDir(p)
		for _, e := range entries {
			if e.Name() != "README.txt" {
				out = append(out, top)
				break
			}
		}
	}
	return out
}
