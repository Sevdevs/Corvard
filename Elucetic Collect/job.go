package main

// A job: the answers Elucetic Collect would otherwise ask for, saved by Elucetic
// Home, either beside the program on a USB drive (collect-job.json) or passed
// with -job when Home starts Elucetic Collect on this PC.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
)

const JobFile = "collect-job.json"

type Job struct {
	Examiner string `json:"examiner"`
	CaseRef  string `json:"case_reference,omitempty"`
	Notes    string `json:"notes,omitempty"`
	Memory   bool   `json:"memory"`
	Triage   bool   `json:"triage"`
	Disk     string `json:"disk,omitempty"`   // "", "boot" (the disk Windows is on) or "ask"
	Output   string `json:"output,omitempty"` // folder to put the collection in; empty: beside the program
	Created  string `json:"created_utc,omitempty"`
	By       string `json:"created_by,omitempty"`
}

var caseRefRE = regexp.MustCompile(`^[A-Za-z0-9 ._/#-]{0,60}$`)

func plain(s string, max int, newlines bool) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && !(newlines && r == '\n') {
			return false
		}
	}
	return true
}

// ParseJob reads and checks a job. Anything odd is refused rather than guessed.
func ParseJob(b []byte) (Job, error) {
	var j Job
	if len(b) > 16<<10 {
		return j, errors.New("the job file is too large")
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return j, fmt.Errorf("the job file is not valid: %v", err)
	}
	j.Examiner, j.CaseRef, j.Notes = strings.TrimSpace(j.Examiner), strings.TrimSpace(j.CaseRef), strings.TrimSpace(j.Notes)
	switch {
	case j.Examiner == "" || !plain(j.Examiner, 100, false):
		return j, errors.New("the job file has no usable examiner name")
	case !caseRefRE.MatchString(j.CaseRef):
		return j, errors.New("the job file's case reference has odd characters")
	case !plain(j.Notes, 500, true):
		return j, errors.New("the job file's notes are too long")
	case j.Disk != "" && j.Disk != "boot" && j.Disk != "ask":
		return j, errors.New("the job file's disk choice is unknown")
	case !j.Memory && !j.Triage && j.Disk == "":
		return j, errors.New("the job file asks for nothing to be collected")
	case j.Output != "" && !absWindowsPath(j.Output):
		return j, errors.New("the job file's output folder is not a full path")
	}
	return j, nil
}

func absWindowsPath(p string) bool {
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		(p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z') && !strings.Contains(p, "..")
}

// LoadJob reads a job file.
func LoadJob(path string) (Job, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Job{}, err
	}
	return ParseJob(b)
}

// What lists what the job collects, for the screen and the log.
func (j Job) What() string {
	var w []string
	if j.Memory {
		w = append(w, "memory")
	}
	if j.Triage {
		w = append(w, "triage artefacts")
	}
	switch j.Disk {
	case "boot":
		w = append(w, "an image of the Windows disk")
	case "ask":
		w = append(w, "a disk image")
	}
	return strings.Join(w, ", ")
}
