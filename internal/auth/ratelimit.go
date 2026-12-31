package auth

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxLoginFailures = 5
	DefaultFailureWindow    = 15 * time.Minute
	DefaultLockoutDuration  = 15 * time.Minute
	maxTrackedClients       = 10000
)

type attemptRecord struct {
	failures    []time.Time
	lockedUntil time.Time
	lastSeen    time.Time
}

// LoginLimiter enforces per-IP brute-force protection with sliding-window
// failure counting and temporary lockouts.
type LoginLimiter struct {
	mu           sync.Mutex
	maxFailures  int
	window       time.Duration
	lockDuration time.Duration
	now          func() time.Time
	records      map[string]*attemptRecord
}

// NewLoginLimiter creates a LoginLimiter with sensible defaults.
func NewLoginLimiter(maxFailures int, window, lockDuration time.Duration) *LoginLimiter {
	if maxFailures <= 0 {
		maxFailures = DefaultMaxLoginFailures
	}
	if window <= 0 {
		window = DefaultFailureWindow
	}
	if lockDuration <= 0 {
		lockDuration = DefaultLockoutDuration
	}
	return &LoginLimiter{
		maxFailures:  maxFailures,
		window:       window,
		lockDuration: lockDuration,
		now:          time.Now,
		records:      make(map[string]*attemptRecord),
	}
}

// Check returns whether the given IP is currently allowed to attempt login.
// If not allowed, retryAfter indicates how long until the lockout expires.
func (l *LoginLimiter) Check(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	rec, ok := l.records[ip]
	if !ok {
		return true, 0
	}
	if now.Before(rec.lockedUntil) {
		return false, rec.lockedUntil.Sub(now)
	}
	return true, 0
}

// RecordFailure records a failed login attempt for ip and returns whether the
// IP is now locked out along with the remaining lockout duration.
func (l *LoginLimiter) RecordFailure(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.cleanupLocked(now)

	rec, ok := l.records[ip]
	if !ok {
		rec = &attemptRecord{}
		l.records[ip] = rec
	}
	rec.lastSeen = now

	cutoff := now.Add(-l.window)
	kept := rec.failures[:0]
	for _, ts := range rec.failures {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	rec.failures = kept

	if len(rec.failures) >= l.maxFailures {
		rec.lockedUntil = now.Add(l.lockDuration)
		rec.failures = rec.failures[:0]
		return true, l.lockDuration
	}
	return false, 0
}

// Reset clears failure history for ip after a successful login.
func (l *LoginLimiter) Reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.records, ip)
}

// FailureCount returns the number of recent failed attempts within the active
// sliding window for ip (or maxFailures if ip is currently locked out).
func (l *LoginLimiter) FailureCount(ip string) int {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	rec, ok := l.records[ip]
	if !ok {
		return 0
	}
	if now.Before(rec.lockedUntil) {
		return l.maxFailures
	}
	cutoff := now.Add(-l.window)
	count := 0
	for _, ts := range rec.failures {
		if ts.After(cutoff) {
			count++
		}
	}
	return count
}

func (l *LoginLimiter) cleanupLocked(now time.Time) {
	if len(l.records) < 1024 {
		return
	}
	staleCutoff := now.Add(-l.window - l.lockDuration)
	for ip, rec := range l.records {
		if now.After(rec.lockedUntil) && rec.lastSeen.Before(staleCutoff) {
			delete(l.records, ip)
		}
	}
	if len(l.records) < maxTrackedClients {
		return
	}
	// Hard memory bound: evict oldest entries if map is still saturated.
	for len(l.records) >= maxTrackedClients {
		var oldestIP string
		var oldestTime time.Time
		first := true
		for ip, rec := range l.records {
			if first || rec.lastSeen.Before(oldestTime) {
				oldestIP = ip
				oldestTime = rec.lastSeen
				first = false
			}
		}
		if oldestIP == "" {
			break
		}
		delete(l.records, oldestIP)
	}
}

// ClientIP extracts the client IP address from r.
// Proxy headers (CF-Connecting-IP / X-Real-IP / X-Forwarded-For) are only trusted
// when the direct peer is a loopback address (e.g. local Nginx/Caddy/cloudflared).
// When falling back to X-Forwarded-For, it reads from right to left (skipping loopback)
// so client-prepended spoofed IPs on the left cannot bypass rate limiting.
func ClientIP(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	addr, err := netip.ParseAddr(host)
	if err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() {
			if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
				if parsed, err := netip.ParseAddr(cfIP); err == nil {
					return parsed.Unmap().String()
				}
			}
			if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
				if parsed, err := netip.ParseAddr(xri); err == nil {
					return parsed.Unmap().String()
				}
			}
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				parts := strings.Split(xff, ",")
				for i := len(parts) - 1; i >= 0; i-- {
					cand := strings.TrimSpace(parts[i])
					if parsed, err := netip.ParseAddr(cand); err == nil {
						parsed = parsed.Unmap()
						if parsed.IsLoopback() {
							continue
						}
						return parsed.String()
					}
				}
			}
		}
		return addr.String()
	}
	if host == "" {
		return "unknown"
	}
	return host
}
