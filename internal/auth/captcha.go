package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

const (
	captchaAlphabet   = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	captchaLength     = 4
	captchaTTL        = 5 * time.Minute
	maxActiveCaptchas = 2048
)

type captchaEntry struct {
	code      string
	ip        string
	expiresAt time.Time
}

// CaptchaStore manages short-lived, single-use, IP-bound SVG login CAPTCHAs
// using only the Go standard library.
type CaptchaStore struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]captchaEntry
}

func NewCaptchaStore() *CaptchaStore {
	return &CaptchaStore{
		now:     time.Now,
		entries: make(map[string]captchaEntry),
	}
}

// Generate creates a new 4-character SVG CAPTCHA bound to ip and returns
// (captchaID, dataURI, codeForTests, error).
func (c *CaptchaStore) Generate(ip string) (id string, dataURI string, code string, err error) {
	id, err = GenerateSecret(16)
	if err != nil {
		return "", "", "", err
	}
	code, err = randomCaptchaCode(captchaLength)
	if err != nil {
		return "", "", "", err
	}
	svg := renderCaptchaSVG(code)
	dataURI = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg))

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.cleanupLocked(now)
	c.entries[id] = captchaEntry{
		code:      code,
		ip:        ip,
		expiresAt: now.Add(captchaTTL),
	}
	return id, dataURI, code, nil
}

// Verify checks the answer for id and ip, always consuming the challenge on lookup
// to prevent replay or brute-force attempts against a single CAPTCHA.
func (c *CaptchaStore) Verify(ip, id, answer string) bool {
	id = strings.TrimSpace(id)
	ans := strings.ToUpper(strings.TrimSpace(answer))
	if id == "" || len(ans) != captchaLength {
		return false
	}

	c.mu.Lock()
	entry, ok := c.entries[id]
	if ok {
		delete(c.entries, id)
	}
	now := c.now()
	c.mu.Unlock()

	if !ok || now.After(entry.expiresAt) {
		return false
	}
	if entry.ip != "" && ip != "" && entry.ip != ip {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(entry.code), []byte(ans)) == 1
}

func (c *CaptchaStore) cleanupLocked(now time.Time) {
	for id, e := range c.entries {
		if now.After(e.expiresAt) {
			delete(c.entries, id)
		}
	}
	for len(c.entries) >= maxActiveCaptchas {
		var oldestID string
		var oldestExp time.Time
		first := true
		for id, e := range c.entries {
			if first || e.expiresAt.Before(oldestExp) {
				oldestID = id
				oldestExp = e.expiresAt
				first = false
			}
		}
		if oldestID == "" {
			break
		}
		delete(c.entries, oldestID)
	}
}

func randomCaptchaCode(n int) (string, error) {
	out := make([]byte, n)
	max := big.NewInt(int64(len(captchaAlphabet)))
	for i := 0; i < n; i++ {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = captchaAlphabet[v.Int64()]
	}
	return string(out), nil
}

func randRange(min, max int) int {
	if max <= min {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return min
	}
	return min + int(n.Int64())
}

func renderCaptchaSVG(code string) string {
	colors := []string{"#93c5fd", "#6ee7b7", "#fcd34d", "#c4b5fd", "#fda4af"}
	var b strings.Builder
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" width="136" height="44" viewBox="0 0 136 44">`)
	b.WriteString(`<rect width="136" height="44" rx="8" fill="#0b1220"/>`)

	// Subtle interference curves
	for i := 0; i < 4; i++ {
		x1 := randRange(2, 24)
		y1 := randRange(6, 38)
		cx := randRange(40, 96)
		cy := randRange(4, 40)
		x2 := randRange(112, 134)
		y2 := randRange(6, 38)
		col := colors[randRange(0, len(colors)-1)]
		b.WriteString(fmt.Sprintf(
			`<path d="M%d %d Q%d %d %d %d" stroke="%s" stroke-opacity="0.35" stroke-width="1.3" fill="none"/>`,
			x1, y1, cx, cy, x2, y2, col,
		))
	}

	// Noise dots
	for i := 0; i < 18; i++ {
		cx := randRange(4, 132)
		cy := randRange(4, 40)
		col := colors[randRange(0, len(colors)-1)]
		b.WriteString(fmt.Sprintf(`<circle cx="%d" cy="%d" r="1.1" fill="%s" fill-opacity="0.4"/>`, cx, cy, col))
	}

	// Characters with slight rotation & position jitter
	for i, ch := range code {
		x := 20 + i*29 + randRange(-3, 3)
		y := 30 + randRange(-3, 3)
		rot := randRange(-18, 18)
		col := colors[randRange(0, len(colors)-1)]
		b.WriteString(fmt.Sprintf(
			`<text x="%d" y="%d" fill="%s" font-family="monospace,sans-serif" font-size="24" font-weight="700" transform="rotate(%d %d %d)">%c</text>`,
			x, y, col, rot, x, y, ch,
		))
	}
	b.WriteString(`</svg>`)
	return b.String()
}
