package main

// The triage zip: one entry per collected file, hashed as it is written. Free
// of Windows calls, so it is tested on any OS.

import (
	"archive/zip"
	"fmt"
	"io"
	"time"
)

type triageWriter struct {
	zw   *zip.Writer
	info *TriageInfo
	log  func(string, ...any)
}

func (t *triageWriter) add(rel string, src io.Reader, mod time.Time, method string) error {
	hdr := &zip.FileHeader{Name: "C/" + rel, Method: zip.Deflate, Modified: mod.UTC()}
	w, err := t.zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	hw := NewHashWriter(w)
	rd := &sourceReader{r: src}
	if _, err := io.Copy(hw, rd); err != nil {
		if rd.err == nil {
			return err // writing failed: the output drive is full or gone
		}
		// Reading failed (a damaged file, a lock on part of it). One such file
		// must not cost the whole collection; what was read is kept and says so.
		t.skip(rel, fmt.Sprintf("could only be read in part (the first %d bytes are in the zip): %v", hw.Copied, rd.err))
		return nil
	}
	t.info.Files = append(t.info.Files, TriageFile{Path: "C:/" + rel, Size: hw.Copied, SHA256: hw.SHA256(), Method: method})
	return nil
}

func (t *triageWriter) skip(rel, reason string) {
	t.info.Skipped = append(t.info.Skipped, TriageSkip{Path: "C:/" + rel, Reason: reason})
}

// sourceReader remembers whether reading failed, to tell it from a write error.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}
