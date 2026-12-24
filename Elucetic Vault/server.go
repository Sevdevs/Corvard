package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const port = 8780

// Clipboard puts text on the system clipboard and clears it after a while
// (only if it still holds that text). Nil where there is no native
// clipboard; the page then copies with the browser instead.
type Clipboard interface {
	Copy(text string, clearAfter time.Duration) error
	ClearIfOurs() // empties the clipboard now if it still holds the last copy
}

const clipClear = 30 * time.Second

type App struct {
	v     *Vault
	clip  Clipboard
	pwned *Pwned
	token string

	breachMu sync.Mutex // one breach check at a time

	sessMu   sync.Mutex
	sessions map[string]bool // keys handed to pages that unlocked; forgotten when the vault locks
}

// A page gets a session key when it creates or unlocks the vault, and keeps
// it only in memory (not a cookie: cookies go to every port on 127.0.0.1).
// Everything that reads or changes entries needs it, so another program that
// fetches the page (and so its token) still needs the master password.
func (a *App) newSession() string {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	if a.sessions == nil {
		a.sessions = map[string]bool{}
	}
	k := newToken() + newToken()
	a.sessions[k] = true
	return k
}

func (a *App) validSession(r *http.Request) bool {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	if !a.v.Unlocked() {
		a.sessions = nil
		return false
	}
	k := r.Header.Get("X-Session")
	if k == "" {
		return false
	}
	for s := range a.sessions {
		if subtle.ConstantTimeCompare([]byte(s), []byte(k)) == 1 {
			return true
		}
	}
	return false
}

func (a *App) lock() {
	a.v.Lock()
	a.sessMu.Lock()
	a.sessions = nil
	a.sessMu.Unlock()
	if a.clip != nil {
		a.clip.ClearIfOurs()
	}
}

func newToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func listen() (net.Listener, error) {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, fmt.Errorf("port %d is in use (is Elucetic Vault already running?): %v", port, err)
	}
	return l, nil
}

// AutoLockLoop locks the vault after its idle time.
func (a *App) AutoLockLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if a.v.AutoLock() {
				a.lock()
			}
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	code := http.StatusUnprocessableEntity
	switch {
	case errors.Is(err, ErrLocked):
		code = http.StatusLocked
	case errors.Is(err, ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, ErrTooManyTries):
		code = http.StatusTooManyRequests
	}
	writeJSON(w, code, map[string]any{"ok": false, "error": err.Error(), "locked": errors.Is(err, ErrLocked)})
}

// Server serves the page and the API on 127.0.0.1 only. Every API call needs
// the page's token in X-Token, must be addressed to 127.0.0.1 or localhost,
// and must not come from another website (Sec-Fetch-Site); changes must be
// JSON POSTs. The page itself carries no secrets.
func (a *App) Server() http.Handler {
	mux := http.NewServeMux()
	page := strings.ReplaceAll(pageHTML, "{{TOKEN}}", a.token)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		// Only scripts from this page (with this load's nonce) and Vault's own
		// copies of the app switcher and the background light run; nothing is loaded from anywhere else.
		// The switcher only reads the app list from Elucetic Home.
		nonce := newToken()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'unsafe-inline'; connect-src 'self' http://127.0.0.1:8760; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_, _ = io.WriteString(w, strings.ReplaceAll(page, "{{NONCE}}", nonce))
	})
	mux.HandleFunc("/nav.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, navJS)
	})
	mux.HandleFunc("/glow.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, glowJS)
	})
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	// For Elucetic.exe and Elucetic Home: says only that it is running.
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "http://127.0.0.1:8760")
		writeJSON(w, 200, map[string]any{"ok": true, "app": "vault", "version": version})
	})

	type need int
	const (
		anyone  need = iota // with the token
		session             // with the token and an unlocked page's session key
	)
	api := func(path string, method string, who need, fn func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(a.token)) != 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if r.Method != method {
				http.Error(w, method+" only", http.StatusMethodNotAllowed)
				return
			}
			if method == http.MethodPost && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "JSON only", http.StatusUnsupportedMediaType)
				return
			}
			if who == session && !a.validSession(r) {
				fail(w, ErrLocked)
				return
			}
			fn(w, r)
		})
	}
	read := func(w http.ResponseWriter, r *http.Request, v any) bool {
		if err := json.NewDecoder(io.LimitReader(r.Body, 512<<10)).Decode(v); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "bad request"})
			return false
		}
		return true
	}

	api("/api/state", http.MethodGet, anyone, func(w http.ResponseWriter, r *http.Request) {
		unlocked := a.validSession(r)
		lockMin := 0
		if unlocked {
			lockMin = a.v.LockMinutes()
		}
		writeJSON(w, 200, map[string]any{"exists": a.v.Exists(), "unlocked": unlocked, "lock_minutes": lockMin,
			"native_clipboard": a.clip != nil, "clear_seconds": int(clipClear.Seconds()), "version": version, "notice": a.v.TakeNotice()})
	})
	api("/api/create", http.MethodPost, anyone, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Password string }
		if !read(w, r, &req) {
			return
		}
		if err := a.v.Create(req.Password); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "session": a.newSession()})
	})
	api("/api/unlock", http.MethodPost, anyone, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Password string }
		if !read(w, r, &req) {
			return
		}
		if err := a.v.Unlock(req.Password); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "session": a.newSession()})
	})
	api("/api/lock", http.MethodPost, anyone, func(w http.ResponseWriter, r *http.Request) {
		a.lock()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/entries", http.MethodGet, session, func(w http.ResponseWriter, r *http.Request) {
		list, folders, err := a.v.List()
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "entries": list, "folders": folders})
	})
	api("/api/entry", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Entry      Entry `json:"entry"`
			KeepSecret bool  `json:"keep_secret"`
		}
		if !read(w, r, &req) {
			return
		}
		e, err := a.v.Save(req.Entry, req.KeepSecret)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "entry": e})
	})
	api("/api/entry/delete", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID string }
		if !read(w, r, &req) {
			return
		}
		if err := a.v.Delete(req.ID); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/entry/secret", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID string }
		if !read(w, r, &req) {
			return
		}
		s, err := a.v.Secret(req.ID)
		if err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, map[string]any{"ok": true, "secret": s})
	})
	// Copy: the native clipboard clears itself after 30 seconds and keeps the
	// secret out of Windows' clipboard history and cloud clipboard.
	api("/api/entry/copy", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID, Field string }
		if !read(w, r, &req) {
			return
		}
		if a.clip == nil {
			writeJSON(w, 200, map[string]any{"ok": false, "native": false})
			return
		}
		var text string
		var err error
		if req.Field == "username" {
			text, err = a.v.Username(req.ID)
		} else {
			text, err = a.v.Secret(req.ID)
		}
		if err != nil {
			fail(w, err)
			return
		}
		if text == "" {
			fail(w, errors.New("nothing to copy"))
			return
		}
		if err := a.clip.Copy(text, clipClear); err != nil {
			fail(w, fmt.Errorf("couldn't use the clipboard: %v", err))
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "native": true, "clears_in": int(clipClear.Seconds())})
	})
	api("/api/entry/breach", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID string }
		if !read(w, r, &req) {
			return
		}
		n, err := a.checkBreach(r.Context(), req.ID)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "count": n})
	})
	// Check every entry with a secret that hasn't been checked since it last changed.
	api("/api/breach/all", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		list, _, err := a.v.List()
		if err != nil {
			fail(w, err)
			return
		}
		checked, found := 0, 0
		var firstErr error
		for _, e := range list {
			if !e.HasSecret || e.BreachState != "unchecked" {
				continue
			}
			n, err := a.checkBreach(r.Context(), e.ID)
			if err != nil {
				firstErr = err
				break
			}
			checked++
			if n > 0 {
				found++
			}
		}
		res := map[string]any{"ok": firstErr == nil, "checked": checked, "found": found}
		if firstErr != nil {
			res["error"] = firstErr.Error()
		}
		writeJSON(w, 200, res)
	})
	api("/api/generate", http.MethodPost, anyone, func(w http.ResponseWriter, r *http.Request) {
		var o GenOptions
		if !read(w, r, &o) {
			return
		}
		p, err := Generate(o)
		if err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, map[string]any{"ok": true, "password": p, "strength": Strength(p)})
	})
	api("/api/strength", http.MethodPost, anyone, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Text string }
		if !read(w, r, &req) {
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "strength": Strength(req.Text)})
	})
	api("/api/folder/add", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Name string }
		if !read(w, r, &req) {
			return
		}
		if err := a.v.AddFolder(req.Name); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/folder/remove", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Name string }
		if !read(w, r, &req) {
			return
		}
		if err := a.v.RemoveFolder(req.Name); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/settings", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LockMinutes int `json:"lock_minutes"`
		}
		if !read(w, r, &req) {
			return
		}
		if err := a.v.SetLockMinutes(req.LockMinutes); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/master", http.MethodPost, session, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Old, New string }
		if !read(w, r, &req) {
			return
		}
		if err := a.v.ChangeMaster(req.Old, req.New); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	api("/api/backup", http.MethodGet, session, func(w http.ResponseWriter, r *http.Request) {
		b, err := a.v.Backup()
		if err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="elucetic-vault-backup-%s.vault"`, time.Now().Format("2006-01-02")))
		_, _ = w.Write(b)
	})
	return guard(mux)
}

func (a *App) checkBreach(ctx context.Context, id string) (int, error) {
	a.breachMu.Lock()
	defer a.breachMu.Unlock()
	s, err := a.v.Secret(id)
	if err != nil {
		return 0, err
	}
	n, err := a.pwned.Count(ctx, s)
	if err != nil {
		return 0, err
	}
	return n, a.v.SetBreach(id, s, n)
}

// guard refuses requests addressed to any other host name (DNS rebinding)
// and sets headers every response gets.
func guard(next http.Handler) http.Handler {
	allowed := map[string]bool{fmt.Sprintf("127.0.0.1:%d", port): true, fmt.Sprintf("localhost:%d", port): true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[r.Host] {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
