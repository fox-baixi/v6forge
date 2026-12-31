package auth

import (
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPBKDF2SHA256Vectors(t *testing.T) {
	// Standard PBKDF2-HMAC-SHA256 test vectors
	dk1 := pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32)
	want1 := "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if got := hex.EncodeToString(dk1); got != want1 {
		t.Fatalf("iter=1 mismatch: got %s, want %s", got, want1)
	}

	dk2 := pbkdf2SHA256([]byte("password"), []byte("salt"), 2, 32)
	want2 := "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
	if got := hex.EncodeToString(dk2); got != want2 {
		t.Fatalf("iter=2 mismatch: got %s, want %s", got, want2)
	}
}

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("S3cur3!Passw0rd")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "pbkdf2-sha256$") {
		t.Fatalf("unexpected hash prefix: %s", hash)
	}
	if !VerifyPassword(hash, "S3cur3!Passw0rd") {
		t.Fatal("expected valid password to verify")
	}
	if VerifyPassword(hash, "wrong-password") {
		t.Fatal("expected wrong password to fail")
	}
	if NeedsRehash(hash) {
		t.Fatal("expected fresh PBKDF2 hash not to need rehash")
	}
}

func TestVerifyLegacySHA256Hash(t *testing.T) {
	saltHex := "0123456789abcdef0123456789abcdef"
	legacy := "sha256$" + saltHex + "$" + computeLegacyDigest(saltHex, "legacyPass99")

	if !VerifyPassword(legacy, "legacyPass99") {
		t.Fatal("expected legacy hash to verify")
	}
	if VerifyPassword(legacy, "wrong") {
		t.Fatal("expected wrong password to fail against legacy hash")
	}
	if !NeedsRehash(legacy) {
		t.Fatal("expected legacy sha256 hash to require rehash")
	}
}

func TestTokenSpecialCharactersAndValidation(t *testing.T) {
	secret, err := GenerateSecret(32)
	if err != nil {
		t.Fatalf("GenerateSecret failed: %v", err)
	}

	// Username with pipe and unicode should not break token encoding/decoding.
	token, err := CreateToken("admin|ops|测试", secret, time.Hour)
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	claims, err := VerifyToken(token, secret)
	if err != nil {
		t.Fatalf("VerifyToken failed: %v", err)
	}
	if claims.Username != "admin|ops|测试" {
		t.Fatalf("unexpected username: %q", claims.Username)
	}
	if claims.JTI == "" {
		t.Fatal("expected non-empty JTI")
	}

	// Wrong secret must fail.
	if _, err := VerifyToken(token, "different-secret"); err == nil {
		t.Fatal("expected wrong secret to fail verification")
	}

	// Tampered signature must fail.
	if _, err := VerifyToken(token+"x", secret); err == nil {
		t.Fatal("expected tampered token to fail verification")
	}

	// Expired token must fail.
	expired, err := CreateToken("admin", secret, -time.Second)
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	if _, err := VerifyToken(expired, secret); err == nil {
		t.Fatal("expected expired token to fail verification")
	}
}

func TestCookieSecureAttribute(t *testing.T) {
	// Plain HTTP -> Secure=false
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://10.0.0.1:8090/api/login", nil)
	SetSessionCookie(rec, req, "tok")
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].Secure {
		t.Fatalf("unexpected plain HTTP cookie: %+v", cookies)
	}

	// Direct TLS -> Secure=true
	recTLS := httptest.NewRecorder()
	reqTLS := httptest.NewRequest(http.MethodPost, "https://panel.example/api/login", nil)
	reqTLS.TLS = &tls.ConnectionState{}
	SetSessionCookie(recTLS, reqTLS, "tok")
	if c := recTLS.Result().Cookies()[0]; !c.Secure || !c.HttpOnly {
		t.Fatalf("expected Secure+HttpOnly for TLS request, got %+v", c)
	}

	// Behind HTTPS reverse proxy -> Secure=true
	recProxy := httptest.NewRecorder()
	reqProxy := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/login", nil)
	reqProxy.Header.Set("X-Forwarded-Proto", "https")
	SetSessionCookie(recProxy, reqProxy, "tok")
	if c := recProxy.Result().Cookies()[0]; !c.Secure {
		t.Fatalf("expected Secure=true when X-Forwarded-Proto=https, got %+v", c)
	}
}

func TestLoginLimiterAndClientIP(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limiter := NewLoginLimiter(3, 10*time.Minute, 15*time.Minute)
	limiter.now = func() time.Time { return now }

	ip := "203.0.113.10"
	for i := 0; i < 2; i++ {
		if locked, _ := limiter.RecordFailure(ip); locked {
			t.Fatalf("should not lock on attempt %d", i+1)
		}
		if ok, _ := limiter.Check(ip); !ok {
			t.Fatalf("should still allow after attempt %d", i+1)
		}
	}
	if locked, retry := limiter.RecordFailure(ip); !locked || retry <= 0 {
		t.Fatalf("expected lockout on 3rd failure, got locked=%v retry=%v", locked, retry)
	}
	if ok, retry := limiter.Check(ip); ok || retry <= 0 {
		t.Fatalf("expected IP to be blocked, got ok=%v retry=%v", ok, retry)
	}

	// Advance time past lockout
	now = now.Add(16 * time.Minute)
	if ok, _ := limiter.Check(ip); !ok {
		t.Fatal("expected IP to be unblocked after lockout expires")
	}

	// Direct external peer must NOT be able to spoof X-Forwarded-For
	rExt := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	rExt.RemoteAddr = "198.51.100.25:54321"
	rExt.Header.Set("X-Forwarded-For", "1.2.3.4")
	rExt.Header.Set("X-Real-IP", "5.6.7.8")
	if got := ClientIP(rExt); got != "198.51.100.25" {
		t.Fatalf("external XFF should be ignored, got %q", got)
	}

	// Loopback reverse proxy SHOULD forward client IP (right-to-left skipping loopback)
	rProxy := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	rProxy.RemoteAddr = "127.0.0.1:43210"
	rProxy.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.77, 127.0.0.1")
	if got := ClientIP(rProxy); got != "203.0.113.77" {
		t.Fatalf("loopback XFF should ignore spoofed left IP and return 203.0.113.77, got %q", got)
	}

	// CF-Connecting-IP takes precedence over XFF when coming from local proxy/tunnel
	rCF := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	rCF.RemoteAddr = "127.0.0.1:43210"
	rCF.Header.Set("CF-Connecting-IP", "198.51.100.99")
	rCF.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.77")
	if got := ClientIP(rCF); got != "198.51.100.99" {
		t.Fatalf("CF-Connecting-IP should take precedence, got %q", got)
	}
}

func TestCaptchaStoreOneTimeAndIPBound(t *testing.T) {
	store := NewCaptchaStore()
	id, img, code, err := store.Generate("203.0.113.10")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if !strings.HasPrefix(img, "data:image/svg+xml;base64,") || len(code) != 4 {
		t.Fatalf("unexpected captcha output: id=%q code=%q imgPrefix=%q", id, code, img[:min(30, len(img))])
	}

	// Wrong IP must fail AND consume the challenge
	if store.Verify("198.51.100.1", id, code) {
		t.Fatal("expected wrong IP to fail captcha verification")
	}
	if store.Verify("203.0.113.10", id, code) {
		t.Fatal("expected consumed captcha not to be reusable")
	}

	// Case-insensitive valid check succeeds once, then fails on replay
	id2, _, code2, err := store.Generate("203.0.113.10")
	if err != nil {
		t.Fatalf("Generate 2 failed: %v", err)
	}
	if !store.Verify("203.0.113.10", id2, strings.ToLower(code2)) {
		t.Fatal("expected case-insensitive valid captcha to pass")
	}
	if store.Verify("203.0.113.10", id2, code2) {
		t.Fatal("expected replay of captcha to fail")
	}
}
