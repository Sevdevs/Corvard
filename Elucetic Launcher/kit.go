package main

// A collection kit: Elucetic Collect on a USB drive with its answers saved, so
// on the computer being investigated it runs after one double-click and the
// administrator prompt.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const jobFile = "collect-job.json"

// DriveSuits says whether a kit for this job can go on the drive.
func DriveSuits(d Drive, job CollectJob) error {
	fat := strings.HasPrefix(strings.ToUpper(d.FS), "FAT")
	switch {
	case fat && (job.Memory || job.Disk != ""):
		return fmt.Errorf("%s is formatted %s, which can't hold files over 4 GB, so a memory image or disk image won't fit. "+
			"Format the drive as exFAT or NTFS, or choose another drive", d.Letter, d.FS)
	case d.Free < 64<<20:
		return fmt.Errorf("%s is full", d.Letter)
	}
	return nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// WriteKit copies Elucetic Collect into dest, checks the copy against the
// original, and saves the job and a short read-me beside it.
func WriteKit(srcExe, dest string, job CollectJob, version string) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return fmt.Errorf("could not create %s: %v", dest, err)
	}
	want, err := fileSHA256(srcExe)
	if err != nil {
		return fmt.Errorf("could not read Elucetic Collect: %v", err)
	}
	name := filepath.Base(srcExe)
	tmp := filepath.Join(dest, name+".part")
	if err := copyFile(srcExe, tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("could not copy Elucetic Collect to the drive: %v", err)
	}
	if got, err := fileSHA256(tmp); err != nil || got != want {
		os.Remove(tmp)
		return errors.New("the copy of Elucetic Collect on the drive doesn't match the original (the drive may be faulty)")
	}
	final := filepath.Join(dest, name)
	_ = os.Remove(final)
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("could not finish copying Elucetic Collect: %v", err)
	}
	b, _ := json.MarshalIndent(job, "", "  ")
	if err := os.WriteFile(filepath.Join(dest, jobFile), b, 0o644); err != nil {
		return fmt.Errorf("could not save the collection settings: %v", err)
	}
	return os.WriteFile(filepath.Join(dest, "READ ME.txt"), []byte(kitReadme(job, name, version)), 0o644)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func kitReadme(job CollectJob, exe, version string) string {
	var what []string
	if job.Memory {
		what = append(what, "memory (RAM)")
	}
	if job.Triage {
		what = append(what, "triage artefacts (registry, event logs, browser history and more)")
	}
	switch job.Disk {
	case "boot":
		what = append(what, "a full image of the disk Windows is on")
	case "ask":
		what = append(what, "a full disk image (it asks which disk)")
	}
	ref := job.CaseRef
	if ref == "" {
		ref = "(none)"
	}
	return strings.ReplaceAll(fmt.Sprintf(`ELUCETIC COLLECT %s: collection kit

On the computer you are investigating:
  1. Plug in this drive.
  2. Double-click %s in this folder.
  3. Windows asks for administrator rights: choose Yes.
It then collects, without asking anything else:
  - %s
Examiner: %s
Case reference: %s

Everything is saved in the Elucetic-Collections folder on this drive, with
a SHA-256 hash of every file (collection.json). Leave the drive plugged in
until Elucetic Collect says "Collection complete".

Back at Elucetic: copy the collection folder into Elucetic Forensics' evidence
folder, then open Forensics: it offers to add the whole collection to a case.

To change what is collected, prepare the drive again from Elucetic Home
(Collect), or delete %s to be asked each time.
`, version, exe, strings.Join(what, "\n  - "), job.Examiner, ref, jobFile), "\n", "\r\n")
}
