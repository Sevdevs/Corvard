// Elucetic Console: a serial console (Cisco and other network gear) shown as a
// local web page. The port is opened by the Windows-specific code; everything
// here is portable and tested on any OS.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Port is an open serial line.
type Port interface {
	io.ReadWriteCloser
	Break(d time.Duration) error
}

// Platform is what the OS layer provides.
type Platform struct {
	Ports func() ([]PortInfo, error)
	Diag  func() (any, error)
	Open  func(name string, baud int) (Port, error)
}

type PortInfo struct {
	Name   string `json:"name"`
	Device string `json:"device"`
}

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

const keep = 1 << 20 // bytes of output kept for (re)connecting pages

// Hub owns the open port, the output history and the session log.
type Hub struct {
	plat   Platform
	logDir string
	opMu   sync.Mutex // one open/close at a time

	mu      sync.Mutex
	port    Port
	name    string
	baud    int
	buf     []byte        // last `keep` bytes of output
	total   int64         // bytes ever received (stream offset)
	more    chan struct{} // closed when more output arrives
	logf    *os.File
	logPath string
	err     string
}

func NewHub(p Platform, logDir string) *Hub { return &Hub{plat: p, logDir: logDir} }

func (h *Hub) Open(name string, baud int) error {
	if baud <= 0 {
		baud = 9600
	}
	h.opMu.Lock()
	defer h.opMu.Unlock()
	h.closeLocked()
	// Right after a device reappears (a switch rebooting powers its USB console
	// off and on), Windows can refuse the port for a moment: retry briefly.
	var p Port
	var err error
	for try := 0; try < 6; try++ {
		if p, err = h.openWithin(name, baud); err == nil || !isBusy(err) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	var lf *os.File
	var lp string
	if h.logDir != "" {
		_ = os.MkdirAll(h.logDir, 0o755)
		lp = filepath.Join(h.logDir, fmt.Sprintf("%s_%s.log", time.Now().UTC().Format("20060102T150405Z"), safe(name)))
		lf, _ = os.Create(lp)
	}
	h.mu.Lock()
	h.port, h.name, h.baud, h.logf, h.logPath, h.err = p, name, baud, lf, lp, ""
	h.mu.Unlock()
	h.note(fmt.Sprintf("\r\n[Elucetic Console: connected to %s at %d baud. Press Enter if the switch shows nothing.]\r\n", name, baud))
	go h.pump(p)
	return nil
}

// OpenTimeout bounds one attempt to open a port. A USB console that has
// stopped answering control requests can block the Windows open call
// indefinitely; without a limit that would freeze every later open/close.
var OpenTimeout = 6 * time.Second

var ErrNotAnswering = errors.New("the port did not answer: the device's USB console is not responding. Unplug and replug the cable, or use the RJ45 console port")

func (h *Hub) openWithin(name string, baud int) (Port, error) {
	type res struct {
		p   Port
		err error
	}
	ch := make(chan res, 1)
	go func() {
		p, err := h.plat.Open(name, baud)
		ch <- res{p, err}
	}()
	select {
	case r := <-ch:
		return r.p, r.err
	case <-time.After(OpenTimeout):
		// If the call ever completes, close what it opened.
		go func() {
			if r := <-ch; r.err == nil && r.p != nil {
				_ = r.p.Close()
			}
		}()
		return nil, ErrNotAnswering
	}
}

func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, s)
}

func (h *Hub) pump(p Port) {
	b := make([]byte, 4096)
	for {
		n, err := p.Read(b)
		if n > 0 {
			h.add(b[:n])
		}
		if err != nil {
			h.mu.Lock()
			still := h.port == p
			h.mu.Unlock()
			if still && !errors.Is(err, io.EOF) {
				h.mu.Lock()
				h.err = err.Error()
				h.mu.Unlock()
				h.note(fmt.Sprintf("\r\n[Elucetic Console: the connection stopped (the device was disconnected or restarted): %v]\r\n", err))
				h.closeIf(p)
			} else if !still {
				_ = p.Close() // never leave a replaced port open
			}
			return
		}
	}
}

func (h *Hub) note(s string) { h.add([]byte(s)) }

func (h *Hub) add(b []byte) {
	h.mu.Lock()
	h.buf = append(h.buf, b...)
	if len(h.buf) > keep {
		h.buf = append([]byte(nil), h.buf[len(h.buf)-keep:]...)
	}
	h.total += int64(len(b))
	if h.logf != nil {
		_, _ = h.logf.Write(b)
	}
	if h.more != nil {
		close(h.more)
		h.more = nil
	}
	h.mu.Unlock()
}

// Since returns output after offset `from` (or what is still kept), the new
// offset, and a channel closed when more arrives.
func (h *Hub) Since(from int64) ([]byte, int64, chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	start := h.total - int64(len(h.buf))
	if from < start {
		from = start
	}
	if from > h.total {
		from = h.total
	}
	out := append([]byte(nil), h.buf[from-start:]...)
	if h.more == nil {
		h.more = make(chan struct{})
	}
	return out, h.total, h.more
}

func (h *Hub) Send(b []byte) error {
	h.mu.Lock()
	p := h.port
	h.mu.Unlock()
	if p == nil {
		return errors.New("not connected")
	}
	_, err := p.Write(b)
	return err
}

func (h *Hub) Break() error {
	h.mu.Lock()
	p := h.port
	h.mu.Unlock()
	if p == nil {
		return errors.New("not connected")
	}
	return p.Break(500 * time.Millisecond)
}

func (h *Hub) Close() {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	h.closeLocked()
}

// closeIf closes the hub's port only if it is still p (not one opened since).
func (h *Hub) closeIf(p Port) {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	h.mu.Lock()
	cur := h.port
	h.mu.Unlock()
	if cur == p {
		h.closeLocked()
	} else {
		_ = p.Close()
	}
}

func (h *Hub) closeLocked() {
	h.mu.Lock()
	p, lf, name := h.port, h.logf, h.name
	h.port, h.logf = nil, nil
	h.mu.Unlock()
	if p != nil {
		_ = p.Close()
		h.note(fmt.Sprintf("\r\n[Elucetic Console: disconnected from %s]\r\n", name))
	}
	if lf != nil {
		_ = lf.Close()
	}
}

func (h *Hub) State() map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return map[string]any{"connected": h.port != nil, "port": h.name, "baud": h.baud, "log": h.logPath, "error": h.err}
}

// ---- HTTP ----------------------------------------------------------------

func newToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Server serves the page and API on 127.0.0.1 only. Every API call needs the
// page's token, and the Host header must be local, so no website can drive
// the switch through this page.
func Server(h *Hub, token string, port int) http.Handler {
	mux := http.NewServeMux()
	page := strings.ReplaceAll(pageHTML, "{{TOKEN}}", token)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, page)
	})
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	// Health check for Elucetic.exe and Elucetic Home: says only that it is running.
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "http://127.0.0.1:8760")
		writeJSON(w, map[string]any{"ok": true, "app": "console", "version": version})
	})
	api := func(path string, fn func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(token)) != 1 &&
				subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(token)) != 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			fn(w, r)
		})
	}
	api("/api/state", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, h.State()) })
	api("/api/ports", func(w http.ResponseWriter, r *http.Request) {
		ps, err := h.plat.Ports()
		sortPorts(ps)
		writeJSON(w, map[string]any{"ports": ps, "error": errStr(err)})
	})
	api("/api/diag", func(w http.ResponseWriter, r *http.Request) {
		d, err := h.plat.Diag()
		writeJSON(w, map[string]any{"devices": d, "error": errStr(err)})
	})
	api("/api/open", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Port string `json:"port"`
			Baud int    `json:"baud"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || req.Port == "" {
			http.Error(w, "POST {port, baud}", http.StatusBadRequest)
			return
		}
		if err := h.Open(req.Port, req.Baud); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "state": h.State()})
	})
	api("/api/close", func(w http.ResponseWriter, r *http.Request) {
		h.Close()
		writeJSON(w, map[string]any{"ok": true})
	})
	api("/api/send", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err := h.Send(b); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	api("/api/break", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": h.Break() == nil})
	})
	// Output: long poll. ?from=offset returns as soon as there is newer output (or after 25 s).
	api("/api/output", func(w http.ResponseWriter, r *http.Request) {
		var from int64
		fmt.Sscan(r.URL.Query().Get("from"), &from)
		data, total, wait := h.Since(from)
		if len(data) == 0 && from >= 0 {
			select {
			case <-wait:
				data, total, wait = h.Since(from)
			case <-time.After(25 * time.Second):
			case <-r.Context().Done():
				return
			}
		}
		// A character of several bytes can arrive in two halves. Hold the first
		// half back until the rest is there (a moment at most: line noise can
		// look like half a character that never completes).
		if cut := splitRune(data); cut > 0 && cut == len(data) {
			select {
			case <-wait:
				data, total, _ = h.Since(from)
			case <-time.After(150 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		if cut := splitRune(data); cut > 0 && cut < len(data) {
			data, total = data[:len(data)-cut], total-int64(cut)
		}
		writeJSON(w, map[string]any{"data": string(data), "next": total})
	})
	return hostGuard(mux, port)
}

func hostGuard(next http.Handler, port int) http.Handler {
	allowed := map[string]bool{fmt.Sprintf("127.0.0.1:%d", port): true, fmt.Sprintf("localhost:%d", port): true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[r.Host] {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// splitRune is how many bytes at the end of b are the start of a character
// whose other bytes are still to come (0 if b ends cleanly).
func splitRune(b []byte) int {
	for n := 1; n <= 3 && n <= len(b); n++ {
		if c := b[len(b)-n]; utf8.RuneStart(c) {
			if c >= utf8.RuneSelf && !utf8.FullRune(b[len(b)-n:]) {
				return n
			}
			return 0
		}
	}
	return 0
}

// listen picks the first free port from 8790, or only 8790 (fixed): Elucetic
// Home looks for the console there, so any other port would seem to be down.
func listen(fixed bool) (net.Listener, int, error) {
	for p := 8790; p < 8800; p++ {
		if fixed && p > 8790 {
			return nil, 0, errors.New("port 8790 is used by another program")
		}
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			return l, p, nil
		}
	}
	return nil, 0, errors.New("no free port between 8790 and 8799")
}

// isBusy reports a port held by something else (Windows: access denied).
func isBusy(err error) bool {
	return err != nil && strings.Contains(err.Error(), "in use")
}
