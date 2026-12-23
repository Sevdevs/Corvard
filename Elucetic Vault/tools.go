package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ---- generator --------------------------------------------------------------

type GenOptions struct {
	Length    int  `json:"length"`
	Upper     bool `json:"upper"`
	Lower     bool `json:"lower"`
	Digits    bool `json:"digits"`
	Symbols   bool `json:"symbols"`
	Ambiguous bool `json:"avoid_ambiguous"` // leave out 0 O o 1 l I | ` ' "
}

const (
	setUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	setLower   = "abcdefghijklmnopqrstuvwxyz"
	setDigits  = "0123456789"
	setSymbols = "!#$%&()*+,-./:;<=>?@[]^_{}~|`'\""
	ambiguous  = "0Oo1lI|`'\""
)

func pick(n int) int {
	x, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err) // the OS random source failing is not something to carry on from
	}
	return int(x.Int64())
}

// Generate makes a random password with at least one character from every
// chosen set, using the OS's cryptographic random source.
func Generate(o GenOptions) (string, error) {
	if o.Length < 8 || o.Length > 128 {
		return "", errors.New("choose a length between 8 and 128")
	}
	var sets []string
	for _, s := range []struct {
		on  bool
		set string
	}{{o.Upper, setUpper}, {o.Lower, setLower}, {o.Digits, setDigits}, {o.Symbols, setSymbols}} {
		if !s.on {
			continue
		}
		set := s.set
		if o.Ambiguous {
			set = strings.Map(func(r rune) rune {
				if strings.ContainsRune(ambiguous, r) {
					return -1
				}
				return r
			}, set)
		}
		sets = append(sets, set)
	}
	if len(sets) == 0 {
		return "", errors.New("choose at least one kind of character")
	}
	all := strings.Join(sets, "")
	out := make([]byte, o.Length)
	for i := range out {
		out[i] = all[pick(len(all))]
	}
	// One of each chosen set, at distinct random positions.
	pos := make([]int, o.Length)
	for i := range pos {
		pos[i] = i
	}
	for i := len(pos) - 1; i > 0; i-- {
		j := pick(i + 1)
		pos[i], pos[j] = pos[j], pos[i]
	}
	for k, set := range sets {
		out[pos[k]] = set[pick(len(set))]
	}
	return string(out), nil
}

// Strength is a rough estimate in bits: length times the bits of the
// character classes used, less for repeated characters and common words.
// It is a guide, not a guarantee: a password that is long but predictable
// (a phrase from a song, say) scores higher than it should.
func Strength(s string) int {
	if s == "" {
		return 0
	}
	pool := 0
	var up, lo, di, sy, other bool
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= 'a' && r <= 'z':
			lo = true
		case r >= '0' && r <= '9':
			di = true
		case r < 128 && unicode.IsPrint(r):
			sy = true
		default:
			other = true
		}
	}
	for _, c := range []struct {
		on bool
		n  int
	}{{up, 26}, {lo, 26}, {di, 10}, {sy, 33}, {other, 100}} {
		if c.on {
			pool += c.n
		}
	}
	// Count characters, but each repeat of the previous character, or a
	// character already used 3 or more times, counts for less.
	seen := map[rune]int{}
	eff := 0.0
	var prev rune
	for i, r := range s {
		seen[r]++
		switch {
		case i > 0 && r == prev:
			eff += 0.25
		case seen[r] > 2:
			eff += 0.5
		default:
			eff++
		}
		prev = r
	}
	bits := eff * math.Log2(float64(pool))
	low := strings.ToLower(s)
	for _, w := range commonParts {
		if strings.Contains(low, w) {
			bits -= float64(len(w)) * 3
		}
	}
	if bits < 0 {
		bits = 0
	}
	return int(bits)
}

var commonParts = []string{"password", "passw0rd", "qwerty", "123456", "letmein", "welcome", "admin", "iloveyou", "monkey",
	"dragon", "abc123", "111111", "summer", "winter", "spring", "autumn", "2024", "2025", "2026", "1234", "qwer", "asdf", "zxcv"}

// ---- breach check (Have I Been Pwned, k-anonymity) ---------------------------

// Pwned asks Have I Been Pwned how often a password appears in known
// breaches. Only the first 5 characters of the password's SHA-1 leave this
// computer; the reply lists every hash suffix starting with them (padded with
// decoys), and the match is done here. https://haveibeenpwned.com/API/v3#PwnedPasswords
type Pwned struct {
	Base   string // https://api.pwnedpasswords.com
	Client *http.Client
}

func NewPwned() *Pwned {
	return &Pwned{Base: "https://api.pwnedpasswords.com", Client: &http.Client{Timeout: 20 * time.Second}}
}

func (p *Pwned) Count(ctx context.Context, password string) (int, error) {
	if password == "" {
		return 0, errors.New("no secret to check")
	}
	sum := sha1.Sum([]byte(password))
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := h[:5], h[5:]
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Base+"/range/"+prefix, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "Elucetic-Vault/"+version)
	r, err := p.Client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("couldn't reach Have I Been Pwned: %v", err)
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("Have I Been Pwned answered %s", r.Status)
	}
	sc := bufio.NewScanner(io.LimitReader(r.Body, 4<<20))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(k, suffix) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, errors.New("unexpected reply from Have I Been Pwned")
		}
		return n, nil // padding lines have a count of 0
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, nil
}
