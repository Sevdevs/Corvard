package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type breaks struct{ n int }

func (b *breaks) Read(p []byte) (int, error) {
	if b.n == 0 {
		return 0, errors.New("the process cannot access the file because another process has locked a portion of it")
	}
	b.n--
	return copy(p, "partial"), nil
}

type full struct{}

func (full) Write(p []byte) (int, error) { return 0, errors.New("disk full") }

// One unreadable file must not cost the whole triage collection.
func TestUnreadableFileDoesNotStopTheTriage(t *testing.T) {
	var buf bytes.Buffer
	info := &TriageInfo{Counts: map[string]int{}}
	tw := &triageWriter{zw: zip.NewWriter(&buf), info: info, log: func(string, ...any) {}}
	if err := tw.add("a.txt", strings.NewReader("first"), time.Now(), ""); err != nil {
		t.Fatal(err)
	}
	if err := tw.add("locked.evtx", &breaks{1}, time.Now(), ""); err != nil {
		t.Fatalf("a read error must be recorded, not returned: %v", err)
	}
	if err := tw.add("b.txt", strings.NewReader("last"), time.Now(), ""); err != nil {
		t.Fatal(err)
	}
	if err := tw.zw.Close(); err != nil {
		t.Fatal(err)
	}
	if len(info.Files) != 2 || len(info.Skipped) != 1 || !strings.Contains(info.Skipped[0].Reason, "first 7 bytes") {
		t.Fatalf("%+v", info)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	f, err := zr.Open("C/b.txt")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(f); err != nil || string(b) != "last" {
		t.Fatalf("the zip is damaged: %q %v", b, err)
	}
	// A write error does stop it: the output drive is full.
	tw = &triageWriter{zw: zip.NewWriter(full{}), info: info, log: func(string, ...any) {}}
	err = tw.add("c.txt", strings.NewReader(strings.Repeat("x", 1<<20)), time.Now(), "")
	if err == nil {
		err = tw.zw.Close()
	}
	if err == nil {
		t.Fatal("a full output drive must be an error")
	}
}

func TestHalfWrittenOutputIsRemoved(t *testing.T) {
	make := func(failed error) bool {
		p := filepath.Join(t.TempDir(), "disk0.raw")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		discardOnError(f, &failed)
		_, err = os.Stat(p)
		return err == nil
	}
	if make(errors.New("disk full")) || !make(nil) {
		t.Fatal("only a failed output is removed")
	}
}
