package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	SessionCookieName = "v6forge_session"
	SessionTTL        = 7 * 24 * time.Hour

	// PBKDF2Iterations follows modern PBKDF2-HMAC-SHA256 hardening recommendations
	// while keeping zero external dependencies and responsive login latency.
	PBKDF2Iterations = 210000
	pbkdf2KeyLen     = 32
	saltLen          = 16
)

// Claims represents the verified payload inside a signed session token.
type Claims struct {
	Username string `json:"u"`
	Exp      int64  `json:"e"`
	JTI      string `json:"j"`
}

// HashPassword creates a salted PBKDF2-HMAC-SHA256 hash string:
// "pbkdf2-sha256$<iterations>$<saltHex>$<digestHex>".
func HashPassword(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, PBKDF2Iterations, pbkdf2KeyLen)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s",
		PBKDF2Iterations,
		hex.EncodeToString(salt),
		hex.EncodeToString(dk),
	), nil
}

// VerifyPassword checks a plaintext password against a stored hash.
// It supports both current "pbkdf2-sha256" hashes and legacy "sha256" hashes.
func VerifyPassword(stored, password string) bool {
	parts := strings.Split(stored, "$")
	switch {
	case len(parts) == 4 && parts[0] == "pbkdf2-sha256":
		iter, err := strconv.Atoi(parts[1])
		if err != nil || iter <= 0 || iter > 5_000_000 {
			return false
		}
		salt, err := hex.DecodeString(parts[2])
		if err != nil || len(salt) == 0 {
			return false
		}
		expected, err := hex.DecodeString(parts[3])
		if err != nil || len(expected) == 0 {
			return false
		}
		actual := pbkdf2SHA256([]byte(password), salt, iter, len(expected))
		return subtle.ConstantTimeCompare(expected, actual) == 1

	case len(parts) == 3 && parts[0] == "sha256":
		expected := computeLegacyDigest(parts[1], password)
		return subtle.ConstantTimeCompare([]byte(parts[2]), []byte(expected)) == 1

	default:
		return false
	}
}

// NeedsRehash reports whether a stored password hash uses a legacy format or
// fewer iterations than PBKDF2Iterations and should be upgraded on login.
func NeedsRehash(stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return true
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < PBKDF2Iterations {
		return true
	}
	return false
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2 with HMAC-SHA256 using only the Go stdlib.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf[:4])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)

		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = u[:0]
			u = prf.Sum(u)
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

func computeLegacyDigest(saltHex, password string) string {
	sum := sha256.Sum256([]byte(saltHex + ":" + password))
	for i := 0; i < 10000; i++ {
		sum = sha256.Sum256(append(sum[:], []byte(saltHex)...))
	}
	return hex.EncodeToString(sum[:])
}

// GenerateSecret returns a cryptographically random hex string of numBytes*2 chars.
func GenerateSecret(numBytes int) (string, error) {
	if numBytes <= 0 {
		numBytes = 32
	}
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// GenerateRandomPassword creates a high-entropy random password using an unambiguous
// alphanumeric alphabet suitable for terminal display and copy/paste.
func GenerateRandomPassword(length int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	if length < 12 {
		length = 16
	}
	maxByte := byte(256 - (256 % len(alphabet)))
	out := make([]byte, 0, length)
	buf := make([]byte, length*2)
	for len(out) < length {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= maxByte {
				continue
			}
			out = append(out, alphabet[int(b)%len(alphabet)])
			if len(out) == length {
				break
			}
		}
	}
	return string(out), nil
}

// CreateToken generates an HMAC-SHA256 signed session token with a JSON payload.
func CreateToken(username, secret string, ttl time.Duration) (string, error) {
	if username == "" || secret == "" {
		return "", errors.New("username and secret are required")
	}
	jti, err := GenerateSecret(16)
	if err != nil {
		return "", err
	}
	claims := Claims{
		Username: username,
		Exp:      time.Now().Add(ttl).Unix(),
		JTI:      jti,
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	mac := signPayload(encoded, secret)
	return encoded + "." + mac, nil
}

// VerifyToken validates token signature and expiration, returning the decoded Claims.
func VerifyToken(token, secret string) (Claims, error) {
	if secret == "" {
		return Claims{}, errors.New("empty session secret")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Claims{}, errors.New("malformed token")
	}
	expectedMAC := signPayload(parts[0], secret)
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedMAC)) != 1 {
		return Claims{}, errors.New("invalid token signature")
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, errors.New("invalid payload encoding")
	}
	var claims Claims
	if err := json.Unmarshal(rawPayload, &claims); err != nil {
		return Claims{}, errors.New("invalid payload json")
	}
	if claims.Username == "" || claims.Exp <= 0 {
		return Claims{}, errors.New("invalid payload fields")
	}
	if time.Now().Unix() > claims.Exp {
		return Claims{}, errors.New("token expired")
	}
	return claims, nil
}

func signPayload(payload, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// IsSecureRequest reports whether the incoming request arrived over HTTPS
// directly or via an HTTPS reverse proxy.
func IsSecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		first := strings.TrimSpace(strings.Split(proto, ",")[0])
		if strings.EqualFold(first, "https") {
			return true
		}
	}
	return false
}

// SetSessionCookie writes an HttpOnly session cookie to the response,
// automatically setting Secure when the request is served over HTTPS.
func SetSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   IsSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(SessionTTL.Seconds()),
	})
}

// ClearSessionCookie clears the session cookie.
func ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   IsSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}
