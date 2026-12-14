package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Entry is one secret. Kind is login, secret (an API key, token or key
// file) or note.
type Entry struct {
	ID       string  `json:"id"`
	Kind     string  `json:"kind"`
	Title    string  `json:"title"`
	Folder   string  `json:"folder"`
	Username string  `json:"username"`
	Secret   string  `json:"secret"`
	URL      string  `json:"url"`
	Notes    string  `json:"notes"`
	Created  string  `json:"created"`
	Updated  string  `json:"updated"`
	Breach   *Breach `json:"breach,omitempty"`
}

// Breach is the last Have I Been Pwned check of an entry's secret, stored
// (encrypted) in the vault. Tag ties it to the secret that was checked (an
// HMAC keyed with the vault key), so a changed secret shows as unchecked.
type Breach struct {
	Checked string `json:"checked"`
	Count   int    `json:"count"` // times seen in breaches; 0 = not found
	Tag     string `json:"tag"`
}

// BreachView is what the page sees of a check.
type BreachView struct {
	Checked string `json:"checked"`
	Count   int    `json:"count"`
}

// EntryView is an entry as listed: no secret, and nothing derived from it
// beyond a strength estimate.
type EntryView struct {
	Entry
	Secret      *string     `json:"secret,omitempty"` // always nil: hides the entry's secret from JSON
	Breach      *BreachView `json:"breach,omitempty"`
	HasSecret   bool        `json:"has_secret"`
	Strength    int         `json:"strength"`     // estimated bits
	BreachState string      `json:"breach_state"` // unchecked, safe, found
}

var kinds = map[string]bool{"login": true, "secret": true, "note": true}

func newID() string {
	b := make([]byte, 9)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func clean(s string, max int) (string, error) {
	if len(s) > max {
		return "", ErrTooBig
	}
	if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return "", ErrBadField
	}
	return s, nil
}

func (e *Entry) validate() error {
	if !kinds[e.Kind] {
		e.Kind = "login"
	}
	var err error
	for _, f := range []struct {
		p   *string
		max int
	}{{&e.Title, 200}, {&e.Folder, 100}, {&e.Username, 500}, {&e.URL, 2000}, {&e.Secret, maxFieldLen}, {&e.Notes, maxFieldLen}} {
		if *f.p, err = clean(*f.p, f.max); err != nil {
			return err
		}
	}
	e.Title, e.Folder = strings.TrimSpace(e.Title), strings.TrimSpace(e.Folder)
	if e.Title == "" {
		return errors.New("give the entry a title")
	}
	return nil
}

// tag is a keyed fingerprint of a secret (needs v.mu held and the vault
// unlocked); without the vault key it says nothing about the secret.
func (v *Vault) tag(secret string) string {
	k := v.data.TagKey
	if len(k) == 0 {
		k = v.key
	}
	m := hmac.New(sha256.New, k)
	m.Write([]byte("breach-check\x00" + secret))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

func (v *Vault) view(e Entry) EntryView {
	vw := EntryView{Entry: e, HasSecret: e.Secret != "", Strength: Strength(e.Secret), BreachState: "unchecked"}
	vw.Entry.Secret, vw.Entry.Breach = "", nil
	if e.Breach != nil && hmac.Equal([]byte(e.Breach.Tag), []byte(v.tag(e.Secret))) {
		vw.Breach = &BreachView{Checked: e.Breach.Checked, Count: e.Breach.Count}
		if e.Breach.Count > 0 {
			vw.BreachState = "found"
		} else {
			vw.BreachState = "safe"
		}
	}
	return vw
}

// List returns every entry without its secret, sorted by folder then title.
func (v *Vault) List() ([]EntryView, []string, error) {
	out := []EntryView{}
	folders := []string{}
	err := v.use(func(p *Payload) error {
		seen := map[string]bool{}
		for _, f := range p.Folders {
			seen[f] = true
		}
		for _, e := range p.Entries {
			out = append(out, v.view(e))
			if e.Folder != "" {
				seen[e.Folder] = true
			}
		}
		for f := range seen {
			folders = append(folders, f)
		}
		return nil
	})
	if err != nil {
		return []EntryView{}, []string{}, err
	}
	sort.Slice(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].Folder, out[j].Folder) {
			return strings.ToLower(out[i].Folder) < strings.ToLower(out[j].Folder)
		}
		return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
	})
	sort.Slice(folders, func(i, j int) bool { return strings.ToLower(folders[i]) < strings.ToLower(folders[j]) })
	return out, folders, nil
}

// get returns a copy of one entry.
func (v *Vault) get(id string) (Entry, error) {
	var e Entry
	err := v.use(func(p *Payload) error {
		for _, x := range p.Entries {
			if x.ID == id {
				e = x
				return nil
			}
		}
		return ErrNotFound
	})
	return e, err
}

// Secret returns one entry's secret.
func (v *Vault) Secret(id string) (string, error) {
	e, err := v.get(id)
	return e.Secret, err
}

// Username returns one entry's username.
func (v *Vault) Username(id string) (string, error) {
	e, err := v.get(id)
	return e.Username, err
}

// Save adds an entry (empty ID) or changes one. On an existing entry, an
// empty secret keeps the current one when keepSecret is true.
func (v *Vault) Save(e Entry, keepSecret bool) (EntryView, error) {
	if err := e.validate(); err != nil {
		return EntryView{}, err
	}
	var saved Entry
	err := v.change(func(p *Payload) error {
		now := v.now().UTC().Format(time.RFC3339)
		if e.ID == "" {
			if len(p.Entries) >= maxEntries {
				return ErrVaultFull
			}
			e.ID, e.Created, e.Updated, e.Breach = newID(), now, now, nil
			p.Entries = append(p.Entries, e)
			saved = e
			return nil
		}
		for i := range p.Entries {
			if p.Entries[i].ID != e.ID {
				continue
			}
			old := p.Entries[i]
			if keepSecret && e.Secret == "" {
				e.Secret = old.Secret
			}
			e.Created, e.Updated, e.Breach = old.Created, now, old.Breach
			p.Entries[i] = e
			saved = e
			return nil
		}
		return ErrNotFound
	})
	if err != nil {
		return EntryView{}, err
	}
	var vw EntryView
	v.use(func(*Payload) error { vw = v.view(saved); return nil })
	return vw, nil
}

func (v *Vault) Delete(id string) error {
	return v.change(func(p *Payload) error {
		for i := range p.Entries {
			if p.Entries[i].ID == id {
				p.Entries = append(p.Entries[:i], p.Entries[i+1:]...)
				return nil
			}
		}
		return ErrNotFound
	})
}

func (v *Vault) AddFolder(name string) error {
	name, err := clean(strings.TrimSpace(name), 100)
	if err != nil {
		return err
	}
	if name == "" {
		return errors.New("give the folder a name")
	}
	return v.change(func(p *Payload) error {
		for _, f := range p.Folders {
			if strings.EqualFold(f, name) {
				return nil
			}
		}
		p.Folders = append(p.Folders, name)
		return nil
	})
}

// RemoveFolder removes an empty folder.
func (v *Vault) RemoveFolder(name string) error {
	return v.change(func(p *Payload) error {
		for _, e := range p.Entries {
			if strings.EqualFold(e.Folder, name) {
				return errors.New("the folder still has entries; move or delete them first")
			}
		}
		keep := []string{}
		for _, f := range p.Folders {
			if !strings.EqualFold(f, name) {
				keep = append(keep, f)
			}
		}
		p.Folders = keep
		return nil
	})
}

func (v *Vault) LockMinutes() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.data == nil {
		return 0
	}
	return v.data.LockMins
}

func (v *Vault) SetLockMinutes(m int) error {
	if m < 1 || m > 240 {
		return errors.New("choose between 1 and 240 minutes")
	}
	return v.change(func(p *Payload) error {
		p.LockMins = m
		return nil
	})
}

// SetBreach records a breach check of an entry's current secret.
func (v *Vault) SetBreach(id, secret string, count int) error {
	return v.change(func(p *Payload) error {
		for i := range p.Entries {
			if p.Entries[i].ID == id {
				if p.Entries[i].Secret != secret { // changed meanwhile: don't record a stale result
					return nil
				}
				p.Entries[i].Breach = &Breach{Checked: v.now().UTC().Format(time.RFC3339), Count: count, Tag: v.tag(secret)}
				return nil
			}
		}
		return ErrNotFound
	})
}
