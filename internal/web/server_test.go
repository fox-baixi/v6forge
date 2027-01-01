package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fox-baixi/v6forge/internal/auth"
	"github.com/fox-baixi/v6forge/internal/engine"
	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/netmgr"
	"github.com/fox-baixi/v6forge/internal/store"
	"github.com/fox-baixi/v6forge/internal/wg"
)

func newTestServer(t *testing.T, user, pass string) (*Server, *store.Store, http.Handler) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	st, err := store.New(filepath.Join(dir, "state.json"), 8090, user, pass)
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	wm := wg.NewManager(st, netmgr.NewManager(), dir)
	srv := NewServer(st, nil, nil, wm)
	srv.swUpdates.realmFetcher = func() (string, error) { return "v2.9.6", nil }
	srv.swUpdates.pkgChecker = func(refresh bool, pkgs ...string) map[string]wg.PackageStatus {
		return map[string]wg.PackageStatus{}
	}
	return srv, st, srv.Handler()
}

func postJSON(t *testing.T, h http.Handler, method, path string, body any, remoteAddr string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode json: %v", err)
		}
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:8090"+path, &buf)
	req.Host = "127.0.0.1:8090"
	req.RemoteAddr = remoteAddr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestStoreAutoGeneratesRandomPasswordAndTightPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secure-data")
	statePath := filepath.Join(dir, "state.json")
	st, err := store.New(statePath, 8090, "", "")
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	genPass := st.GeneratedPassword()
	if len(genPass) < 16 || genPass == "admin123" {
		t.Fatalf("expected strong random generated password, got %q", genPass)
	}
	if !auth.VerifyPassword(st.Settings().AdminPasswordHash, genPass) {
		t.Fatal("generated password should match stored hash")
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected data dir mode 0700, got %o", perm)
	}
	fileInfo, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected state.json mode 0600, got %o", perm)
	}
}

func TestLoginBruteForceLockout(t *testing.T) {
	srv, _, h := newTestServer(t, "admin", "StrongPass!2026")
	attackerIP := "198.51.100.50:12345"

	// Before any failure, /api/captcha reports required=false (first attempt needs no CAPTCHA)
	capPre := postJSON(t, h, http.MethodGet, "/api/captcha", nil, attackerIP)
	if capPre.Code != http.StatusOK || !strings.Contains(capPre.Body.String(), `"required":false`) {
		t.Fatalf("expected captcha required=false before failures, got %d (%s)", capPre.Code, capPre.Body.String())
	}

	// 1st failure (no CAPTCHA needed) -> 401 + captcha_required=true
	rec1 := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "wrong",
	}, attackerIP)
	if rec1.Code != http.StatusUnauthorized || !strings.Contains(rec1.Body.String(), `"captcha_required":true`) {
		t.Fatalf("attempt 1: expected 401 with captcha_required, got %d (%s)", rec1.Code, rec1.Body.String())
	}

	// Now /api/captcha reports required=true with SVG data URI
	capAfter := postJSON(t, h, http.MethodGet, "/api/captcha", nil, attackerIP)
	if capAfter.Code != http.StatusOK || !strings.Contains(capAfter.Body.String(), `"required":true`) || !strings.Contains(capAfter.Body.String(), `data:image/svg+xml;base64,`) {
		t.Fatalf("expected captcha required=true after failure, got %d (%s)", capAfter.Code, capAfter.Body.String())
	}

	// 2nd attempt without CAPTCHA must be rejected even with the RIGHT password!
	rec2 := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, attackerIP)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("attempt 2 without captcha: expected 400, got %d (%s)", rec2.Code, rec2.Body.String())
	}

	// 3rd & 4th failures
	for i := 3; i <= 4; i++ {
		rec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
			"username": "admin",
			"password": "wrong",
		}, attackerIP)
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 400/401, got %d", i, rec.Code)
		}
	}

	// 5th failure locks the IP
	rec5 := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "wrong",
	}, attackerIP)
	if rec5.Code != http.StatusTooManyRequests {
		t.Fatalf("5th failure: expected 429, got %d", rec5.Code)
	}
	if rec5.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429")
	}

	// Even the right password from locked IP must be rejected
	recLocked := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, attackerIP)
	if recLocked.Code != http.StatusTooManyRequests {
		t.Fatalf("locked IP with valid password: expected 429, got %d", recLocked.Code)
	}

	// A different IP can still log in cleanly on 1st attempt WITHOUT CAPTCHA
	legitIP := "203.0.113.99:55555"
	recLegit := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, legitIP)
	if recLegit.Code != http.StatusOK {
		t.Fatalf("legit IP 1st login without captcha: expected 200, got %d (%s)", recLegit.Code, recLegit.Body.String())
	}

	// Another IP fails once, then logs in WITH valid CAPTCHA
	retryIP := "203.0.113.100:55555"
	_ = postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "wrong",
	}, retryIP)
	cid, _, code, err := srv.captcha.Generate("203.0.113.100")
	if err != nil {
		t.Fatalf("captcha generate: %v", err)
	}
	recRetryOK := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username":     "admin",
		"password":     "StrongPass!2026",
		"captcha_id":   cid,
		"captcha_code": strings.ToLower(code),
	}, retryIP)
	if recRetryOK.Code != http.StatusOK {
		t.Fatalf("login with valid captcha: expected 200, got %d (%s)", recRetryOK.Code, recRetryOK.Body.String())
	}
}

func TestLogoutRevokesSessionServerSide(t *testing.T) {
	_, _, h := newTestServer(t, "admin", "StrongPass!2026")
	clientIP := "203.0.113.20:11111"

	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, clientIP)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}
	cookie := loginRec.Result().Cookies()[0]

	// Unauthenticated logout must NOT revoke the valid admin session
	unauthLogout := postJSON(t, h, http.MethodPost, "/api/logout", nil, "198.51.100.88:22222")
	if unauthLogout.Code != http.StatusOK {
		t.Fatalf("unauth logout status: %d", unauthLogout.Code)
	}
	stillValid := postJSON(t, h, http.MethodGet, "/api/settings", nil, clientIP, cookie)
	if stillValid.Code != http.StatusOK {
		t.Fatalf("unauthenticated logout should not invalidate active session, got %d", stillValid.Code)
	}

	// Authenticated logout MUST rotate SessionSecret and invalidate the stolen cookie
	logoutRec := postJSON(t, h, http.MethodPost, "/api/logout", nil, clientIP, cookie)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", logoutRec.Code)
	}
	replayRec := postJSON(t, h, http.MethodGet, "/api/settings", nil, clientIP, cookie)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected replayed cookie after logout to return 401, got %d", replayRec.Code)
	}
}

func TestCredentialChangeRequiresCurrentPasswordAndRotatesSession(t *testing.T) {
	_, _, h := newTestServer(t, "admin", "OldStrong!123")
	clientIP := "203.0.113.30:22222"

	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "OldStrong!123",
	}, clientIP)
	oldCookie := loginRec.Result().Cookies()[0]

	// Unsafe realm_binary_path must be rejected
	badRealmPath := postJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"realm_binary_path": "/etc/passwd",
	}, clientIP, oldCookie)
	if badRealmPath.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unsafe realm_binary_path, got %d (%s)", badRealmPath.Code, badRealmPath.Body.String())
	}

	// Missing current_password -> rejected
	noCur := postJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"new_password": "NewStrong!456",
	}, clientIP, oldCookie)
	if noCur.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when current_password missing, got %d", noCur.Code)
	}

	// Wrong current_password -> rejected
	wrongCur := postJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"current_password": "NotThePassword",
		"new_password":     "NewStrong!456",
	}, clientIP, oldCookie)
	if wrongCur.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when current_password wrong, got %d", wrongCur.Code)
	}

	// Password too short (< 8) -> rejected
	shortPass := postJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"current_password": "OldStrong!123",
		"new_password":     "1234567",
	}, clientIP, oldCookie)
	if shortPass.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short new password, got %d", shortPass.Code)
	}

	// Valid change (including '|' in username) -> succeeds, rotates secret, CLEARS cookie and requires re-login
	okChange := postJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"current_password": "OldStrong!123",
		"new_username":     "ops|admin",
		"new_password":     "NewStrong!456",
	}, clientIP, oldCookie)
	if okChange.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid credential update, got %d (%s)", okChange.Code, okChange.Body.String())
	}
	if !strings.Contains(okChange.Body.String(), `"relogin_required":true`) {
		t.Fatalf("expected relogin_required=true in response, got %s", okChange.Body.String())
	}
	clearedCookies := okChange.Result().Cookies()
	if len(clearedCookies) != 1 || clearedCookies[0].Value != "" || clearedCookies[0].MaxAge >= 0 {
		t.Fatalf("expected session cookie to be cleared (force logout), got %+v", clearedCookies)
	}

	// Old session cookie MUST now be rejected
	oldCheck := postJSON(t, h, http.MethodGet, "/api/settings", nil, clientIP, oldCookie)
	if oldCheck.Code != http.StatusUnauthorized {
		t.Fatalf("expected old cookie to be invalidated after password change, got %d", oldCheck.Code)
	}

	// Re-login with new username & new password succeeds without CAPTCHA (limiter reset on valid change)
	reloginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "ops|admin",
		"password": "NewStrong!456",
	}, clientIP)
	if reloginRec.Code != http.StatusOK {
		t.Fatalf("expected re-login with new credentials to succeed, got %d (%s)", reloginRec.Code, reloginRec.Body.String())
	}
	newCookie := reloginRec.Result().Cookies()[0]
	meRec := postJSON(t, h, http.MethodGet, "/api/me", nil, clientIP, newCookie)
	var me map[string]any
	_ = json.Unmarshal(meRec.Body.Bytes(), &me)
	if me["authenticated"] != true || me["username"] != "ops|admin" {
		t.Fatalf("unexpected /api/me response after re-login: %+v", me)
	}
}

func TestLegacyHashAutoUpgradesOnLogin(t *testing.T) {
	_, st, h := newTestServer(t, "admin", "TempPass!123")

	// Inject a legacy sha256$ hash directly into store
	saltHex := "abcdef0123456789abcdef0123456789"
	sum := sha256.Sum256([]byte(saltHex + ":LegacySecret!99"))
	for i := 0; i < 10000; i++ {
		sum = sha256.Sum256(append(sum[:], []byte(saltHex)...))
	}
	legacyHash := "sha256$" + saltHex + "$" + hex.EncodeToString(sum[:])
	if err := st.UpdateSettings(func(s *model.Settings) error {
		s.AdminPasswordHash = legacyHash
		return nil
	}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}

	rec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "LegacySecret!99",
	}, "203.0.113.44:12345")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected legacy hash login to succeed, got %d", rec.Code)
	}
	upgraded := st.Settings().AdminPasswordHash
	if !strings.HasPrefix(upgraded, "pbkdf2-sha256$") {
		t.Fatalf("expected stored hash to auto-upgrade to pbkdf2-sha256$, got %q", upgraded)
	}
}

func TestCSRFProtectionAndSecurityHeaders(t *testing.T) {
	_, _, h := newTestServer(t, "admin", "StrongPass!2026")

	// Cross-origin login must be rejected with 403
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/login", strings.NewReader(`{"username":"admin","password":"StrongPass!2026"}`))
	req.Host = "127.0.0.1:8090"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec.Code)
	}

	// Verify security headers
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff")
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("missing Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}

	// Static index.html must also carry no-store and versioned asset links
	prevVer := AppVersion
	AppVersion = "v9.9.9-test"
	defer func() { AppVersion = prevVer }()
	idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/", nil)
	idxRec := httptest.NewRecorder()
	h.ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK || !strings.Contains(idxRec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("unexpected index.html response: code=%d cc=%q", idxRec.Code, idxRec.Header().Get("Cache-Control"))
	}
	if !strings.Contains(idxRec.Body.String(), `/app.js?v=v9.9.9-test`) || !strings.Contains(idxRec.Body.String(), `/style.css?v=v9.9.9-test`) {
		t.Fatalf("expected versioned asset URLs in index.html")
	}

	// Non-JSON Content-Type on JSON endpoint must fail
	reqText := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/login", strings.NewReader(`{"username":"admin","password":"StrongPass!2026"}`))
	reqText.Host = "127.0.0.1:8090"
	reqText.Header.Set("Content-Type", "text/plain")
	recText := httptest.NewRecorder()
	h.ServeHTTP(recText, reqText)
	if recText.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for text/plain Content-Type, got %d", recText.Code)
	}
}

func TestComputePrimaryIPs(t *testing.T) {
	srv, st, _ := newTestServer(t, "admin", "StrongPass!2026")
	// Add a panel-managed addr IPv6 (should NOT be treated as primary)
	_, err := st.AddManagedIPs([]model.ManagedIP{
		{
			Address:   "2401:b60:e0da:3e::10",
			Family:    "ipv6",
			Interface: "ens18",
			BindMode:  model.BindModeAddr,
			Bound:     true,
		},
	})
	if err != nil {
		t.Fatalf("AddManagedIPs failed: %v", err)
	}

	ifaces := []model.SystemInterface{
		{
			Name:      "ens18",
			IPv4Addrs: []string{"82.47.32.98/26"},
			IPv6Addrs: []string{"2401:b60:e0da:3e::10/128", "2401:b60:e0da:3e::2/64"},
		},
	}
	got := srv.computePrimaryIPs(ifaces)
	if len(got) != 2 {
		t.Fatalf("expected 2 primary IPs (v4+v6), got %d: %+v", len(got), got)
	}
	if got[0].Address != "82.47.32.98" || got[0].Family != "ipv4" {
		t.Fatalf("unexpected primary IPv4: %+v", got[0])
	}
	if got[1].Address != "2401:b60:e0da:3e::2" || got[1].Family != "ipv6" {
		t.Fatalf("unexpected primary IPv6: %+v", got[1])
	}
}

func TestWireGuardPermissionGateAndEnroll(t *testing.T) {
	_, st, h := newTestServer(t, "admin", "StrongPass!2026")
	clientIP := "203.0.113.55:12345"

	// Log in as admin
	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, clientIP)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}
	cookie := loginRec.Result().Cookies()[0]

	// 1. Before /64 permission probe passes, enabling WG or creating a peer MUST be rejected
	denyCfg := postJSON(t, h, http.MethodPut, "/api/wg/config", map[string]any{
		"enabled":     true,
		"parent_cidr": "2401:b60:e0da:3e::/64",
	}, clientIP, cookie)
	if denyCfg.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when enabling WG without passed /64 probe, got %d (%s)", denyCfg.Code, denyCfg.Body.String())
	}
	denyPeer := postJSON(t, h, http.MethodPost, "/api/wg/peers", map[string]any{
		"name": "blocked-node",
	}, clientIP, cookie)
	if denyPeer.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when creating peer without passed /64 probe, got %d", denyPeer.Code)
	}

	// 2. Mark /64 probe as passed and enable WG + Enroll endpoint
	_, err := st.UpdateWGConfig(func(c *model.WGConfig) error {
		c.PrefixProbe = model.WGPrefixProbe{
			Prefix:    "2401:b60:e0da:3e::/64",
			Interface: "ens18",
			Passed:    true,
			Message:   "ok",
		}
		c.ParentCIDR = "2401:b60:e0da:3e::/64"
		c.ParentInterface = "ens18"
		c.Endpoint = "82.47.32.98"
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateWGConfig failed: %v", err)
	}

	okCfg := postJSON(t, h, http.MethodPut, "/api/wg/config", map[string]any{
		"enabled":                 true,
		"listen_port":             51820,
		"endpoint":                "82.47.32.98",
		"parent_cidr":             "2401:b60:e0da:3e::/64",
		"parent_interface":        "ens18",
		"stale_days":              3,
		"enroll_enabled":          true,
		"enroll_default_prefix":   128,
		"enroll_default_priority": "deprecated",
		"enroll_max_peers":        10,
	}, clientIP, cookie)
	if okCfg.Code != http.StatusOK {
		t.Fatalf("expected 200 enabling WG after probe passed, got %d (%s)", okCfg.Code, okCfg.Body.String())
	}
	enrollSecret := st.WGConfig().EnrollSecret
	if enrollSecret == "" {
		t.Fatal("expected enroll_secret to be generated when enroll_enabled=true")
	}

	// 3. Reject enroll with wrong secret
	badEnroll := postJSON(t, h, http.MethodPost, "/api/wg/enroll", map[string]any{
		"token":      "wrong-secret",
		"name":       "remote-1",
		"public_key": "invalid",
	}, "198.51.100.70:9999")
	if badEnroll.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong enroll token, got %d", badEnroll.Code)
	}

	// 4. Valid self-provisioning enroll with client-generated public key
	_, remotePub, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	okEnroll := postJSON(t, h, http.MethodPost, "/api/wg/enroll", map[string]any{
		"token":      enrollSecret,
		"name":       "tokyo-v4",
		"public_key": remotePub,
		"priority":   "deprecated",
		"prefix_len": 128,
	}, "198.51.100.71:9999")
	if okEnroll.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid enroll, got %d (%s)", okEnroll.Code, okEnroll.Body.String())
	}
	confOut := okEnroll.Body.String()
	if !strings.Contains(confOut, "AllowedIPs = ::/0") || !strings.Contains(confOut, "preferred_lft 0") || !strings.Contains(confOut, "<CLIENT_PRIVATE_KEY>") {
		t.Fatalf("unexpected enrolled client config:\n%s", confOut)
	}
	if len(st.WGConfig().Peers) != 1 || !st.WGConfig().Peers[0].AutoEnrolled {
		t.Fatalf("expected 1 auto-enrolled peer in store, got %+v", st.WGConfig().Peers)
	}
}

func TestHandleWGProbeNoDeadlockWithNetMgr(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	st, err := store.New(filepath.Join(dir, "state.json"), 8090, "admin", "StrongPass!2026")
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	nm := netmgr.NewManager()
	wm := wg.NewManager(st, nm, dir)
	wm.SetProbeDialFunc(func(ctx context.Context, srcIP string) (string, error) {
		return "[2606:4700:4700::1111]:443", nil
	})
	srv := NewServer(st, nm, nil, wm)
	h := srv.Handler()

	clientIP := "203.0.113.66:12345"
	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, clientIP)
	cookie := loginRec.Result().Cookies()[0]

	// Previously deadlocked on Store.mu when probe.Passed && c.Endpoint == "" && s.netMgr != nil
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- postJSON(t, h, http.MethodPost, "/api/wg/probe", map[string]string{
			"prefix":    "2401:b60:e0da:3e::/64",
			"interface": "ens18",
		}, clientIP, cookie)
	}()

	select {
	case rec := <-done:
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 from /api/wg/probe, got %d (%s)", rec.Code, rec.Body.String())
		}
		if !st.WGConfig().PrefixProbe.Passed {
			t.Fatalf("expected probe.Passed=true, got %+v", st.WGConfig().PrefixProbe)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DEADLOCK detected in handleWGProbe!")
	}
}

func TestWireGuardNegotiateReverseAndUnenroll(t *testing.T) {
	_, st, h := newTestServer(t, "admin", "StrongPass!2026")
	clientIP := "203.0.113.88:12345"

	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, clientIP)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}
	cookie := loginRec.Result().Cookies()[0]

	// Prepare passed /64 probe
	_, err := st.UpdateWGConfig(func(c *model.WGConfig) error {
		c.PrefixProbe = model.WGPrefixProbe{
			Prefix:    "2401:b60:e0da:3e::/64",
			Interface: "ens18",
			Passed:    true,
			Message:   "ok",
		}
		c.ParentCIDR = "2401:b60:e0da:3e::/64"
		c.ParentInterface = "ens18"
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateWGConfig failed: %v", err)
	}

	// 1. Saving a private/NAT IPv4 endpoint MUST return a clear apply_warning
	warnCfg := postJSON(t, h, http.MethodPut, "/api/wg/config", map[string]any{
		"enabled":                 true,
		"listen_port":             51820,
		"endpoint":                "10.0.0.12",
		"parent_cidr":             "2401:b60:e0da:3e::/64",
		"parent_interface":        "ens18",
		"enroll_enabled":          true,
		"enroll_default_prefix":   128,
		"enroll_default_priority": "deprecated",
		"enroll_max_peers":        10,
	}, clientIP, cookie)
	if warnCfg.Code != http.StatusOK {
		t.Fatalf("PUT /api/wg/config failed: %d (%s)", warnCfg.Code, warnCfg.Body.String())
	}
	var cfgResp map[string]any
	if err := json.Unmarshal(warnCfg.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("decode config response: %v", err)
	}
	if warn, _ := cfgResp["apply_warning"].(string); !strings.Contains(warn, "NAT") {
		t.Fatalf("expected NAT/private IPv4 apply_warning, got %q", warn)
	}

	// Switch endpoint to public IPv4 + test custom auto-discovery key validation
	badSec := postJSON(t, h, http.MethodPut, "/api/wg/config", map[string]any{
		"enabled":                 true,
		"listen_port":             51820,
		"endpoint":                "82.47.32.98:23456",
		"parent_cidr":             "2401:b60:e0da:3e::/64",
		"parent_interface":        "ens18",
		"enroll_enabled":          true,
		"enroll_secret":           "short",
		"enroll_default_prefix":   128,
		"enroll_default_priority": "auto",
		"enroll_max_peers":        10,
	}, clientIP, cookie)
	if badSec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short custom enroll_secret, got %d", badSec.Code)
	}

	okCfg := postJSON(t, h, http.MethodPut, "/api/wg/config", map[string]any{
		"enabled":                 true,
		"listen_port":             51820,
		"endpoint":                "82.47.32.98:23456",
		"parent_cidr":             "2401:b60:e0da:3e::/64",
		"parent_interface":        "ens18",
		"enroll_enabled":          true,
		"enroll_secret":           "komari-auto-discovery-key-2026",
		"enroll_default_prefix":   128,
		"enroll_default_priority": "auto",
		"enroll_max_peers":        10,
	}, clientIP, cookie)
	if okCfg.Code != http.StatusOK {
		t.Fatalf("PUT /api/wg/config public failed: %d (%s)", okCfg.Code, okCfg.Body.String())
	}
	secret := st.WGConfig().EnrollSecret
	if secret != "komari-auto-discovery-key-2026" {
		t.Fatalf("expected custom auto-discovery key to be persisted, got %q", secret)
	}

	// 2. POST /api/wg/enroll with format="negotiate" returns KV lines
	_, pub, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	negRec := postJSON(t, h, http.MethodPost, "/api/wg/enroll", map[string]any{
		"token":        secret,
		"name":         "nat-client-1",
		"public_key":   pub,
		"priority":     "deprecated",
		"prefix_len":   128,
		"connect_mode": "auto",
		"peer_port":    51821,
		"format":       "negotiate",
	}, "198.51.100.80:1234")
	if negRec.Code != http.StatusOK {
		t.Fatalf("negotiate enroll failed: %d (%s)", negRec.Code, negRec.Body.String())
	}
	kvBody := negRec.Body.String()
	for _, want := range []string{
		"ASSIGNED_CIDR=2401:b60:e0da:3e:",
		"/128",
		"SERVER_V4_EP=82.47.32.98:23456",
		"CONNECT_MODE=auto",
		"PRIORITY=deprecated",
	} {
		if !strings.Contains(kvBody, want) {
			t.Fatalf("negotiate KV missing %q:\n%s", want, kvBody)
		}
	}

	// 3. POST /api/wg/enroll/confirm records forward_ipv4
	confirmRec := postJSON(t, h, http.MethodPost, "/api/wg/enroll/confirm", map[string]any{
		"token":          secret,
		"public_key":     pub,
		"negotiated_via": "forward_ipv4",
	}, "198.51.100.80:1234")
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("enroll/confirm failed: %d (%s)", confirmRec.Code, confirmRec.Body.String())
	}
	if got := st.WGConfig().Peers[0].NegotiatedVia; got != "forward_ipv4" {
		t.Fatalf("expected negotiated_via=forward_ipv4, got %q", got)
	}

	// 4. POST /api/wg/enroll/reverse rejects private IPv4 and accepts public IPv4 (when outbound IPv4 exists)
	if wg.HasOutboundIPv4() {
		badRev := postJSON(t, h, http.MethodPost, "/api/wg/enroll/reverse", map[string]any{
			"token":         secret,
			"public_key":    pub,
			"peer_endpoint": "192.168.1.50:51821",
			"peer_port":     51821,
		}, "198.51.100.80:1234")
		if badRev.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting private peer_endpoint, got %d (%s)", badRev.Code, badRev.Body.String())
		}

		okRev := postJSON(t, h, http.MethodPost, "/api/wg/enroll/reverse", map[string]any{
			"token":         secret,
			"public_key":    pub,
			"peer_endpoint": "198.51.100.80:51821",
			"peer_port":     51821,
		}, "198.51.100.80:1234")
		if okRev.Code != http.StatusOK {
			t.Fatalf("enroll/reverse failed: %d (%s)", okRev.Code, okRev.Body.String())
		}
		p := st.WGConfig().Peers[0]
		if p.PeerEndpoint != "198.51.100.80:51821" || p.NegotiatedVia != "reverse_ipv4" {
			t.Fatalf("unexpected reverse peer state: %+v", p)
		}
	}

	// 5. GET /api/wg/enroll?token=<secret>&action=uninstall and short GET /u/<secret> serve uninstall bash script
	for _, path := range []string{
		"/api/wg/enroll?token=" + secret + "&action=uninstall",
		"/u/" + secret,
	} {
		unReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com"+path, nil)
		unReq.Host = "panel.example.com"
		unReq.Header.Set("X-Forwarded-Proto", "https")
		unRec := httptest.NewRecorder()
		h.ServeHTTP(unRec, unReq)
		if unRec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d (%s)", path, unRec.Code, unRec.Body.String())
		}
		if !strings.Contains(unRec.Body.String(), "https://panel.example.com") || !strings.Contains(unRec.Body.String(), "/api/wg/unenroll") {
			t.Fatalf("unexpected uninstall script content for %s:\n%s", path, unRec.Body.String())
		}
	}
	badShortReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com/u/invalid-token", nil)
	badShortReq.Host = "panel.example.com"
	badShortRec := httptest.NewRecorder()
	h.ServeHTTP(badShortRec, badShortReq)
	if badShortRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for invalid /u/ token, got %d", badShortRec.Code)
	}

	// 6. POST /api/wg/unenroll removes the peer from the store
	unenrollRec := postJSON(t, h, http.MethodPost, "/api/wg/unenroll", map[string]any{
		"token":      secret,
		"public_key": pub,
	}, "198.51.100.80:1234")
	if unenrollRec.Code != http.StatusOK {
		t.Fatalf("POST /api/wg/unenroll failed: %d (%s)", unenrollRec.Code, unenrollRec.Body.String())
	}
	if len(st.WGConfig().Peers) != 0 {
		t.Fatalf("expected peer to be removed after unenroll, still have %d peers", len(st.WGConfig().Peers))
	}
}

func TestSoftwareManagementAPI(t *testing.T) {
	_, _, h := newTestServer(t, "admin", "StrongPass!2026")
	clientIP := "203.0.113.90:12345"

	// Unauthenticated request must be rejected
	unauthReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/software", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/software, got %d", unauthRec.Code)
	}

	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, clientIP)
	cookie := loginRec.Result().Cookies()[0]

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/software", nil)
	req.Host = "127.0.0.1:8090"
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/software failed: %d (%s)", rec.Code, rec.Body.String())
	}
	var payload struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /api/software: %v", err)
	}
	if len(payload.Items) != 4 {
		t.Fatalf("expected 4 managed software items, got %d: %+v", len(payload.Items), payload.Items)
	}

	// Unknown package ID must return 404
	badInstall := postJSON(t, h, http.MethodPost, "/api/software/unknown-pkg/install", map[string]any{}, clientIP, cookie)
	if badInstall.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown software install, got %d", badInstall.Code)
	}
	badUninstall := postJSON(t, h, http.MethodPost, "/api/software/unknown-pkg/uninstall", map[string]any{}, clientIP, cookie)
	if badUninstall.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown software uninstall, got %d", badUninstall.Code)
	}
}

func TestFilterHostInterfacesAndWGIPConflictGuard(t *testing.T) {
	srv, st, h := newTestServer(t, "admin", "StrongPass!2026")
	clientIP := "203.0.113.91:12345"

	// Register a WireGuard peer owning a /80 subnet under 2404:3881:108:202e::/64
	_, err := st.AddWGPeer(model.WGPeer{
		Name:         "wg-node-80",
		Enabled:      true,
		Status:       "active",
		AssignedCIDR: "2404:3881:108:202e:1::/80",
		ClientIP:     "2404:3881:108:202e:1::1",
		PublicKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	})
	if err != nil {
		t.Fatalf("AddWGPeer failed: %v", err)
	}

	// 1. filterHostInterfaces must drop wg-v6, lo, ULA fd52:...::/64, and WG /80 sub-prefixes
	filtered := srv.filterHostInterfaces([]model.SystemInterface{
		{
			Name:      "ens18",
			IPv4Addrs: []string{"100.64.9.46/24"},
			IPv6Addrs: []string{"2404:3881:108:202e::1/64"},
			Prefixes: []string{
				"2404:3881:108:202e::/64",
				"fd52:5061:6e65:6c00::/64",
				"2404:3881:108:202e:1::/80",
			},
		},
		{
			Name:      "wg-v6",
			IPv6Addrs: []string{"fd52:5061:6e65:6c00::1/64"},
			Prefixes:  []string{"fd52:5061:6e65:6c00::/64", "2404:3881:108:202e:1::/80"},
		},
		{
			Name:     "lo",
			Prefixes: []string{"2404:3881:108:202e::/64"},
		},
	})
	if len(filtered) != 1 || filtered[0].Name != "ens18" {
		t.Fatalf("expected only ens18 after filtering, got %+v", filtered)
	}
	if len(filtered[0].Prefixes) != 1 || filtered[0].Prefixes[0] != "2404:3881:108:202e::/64" {
		t.Fatalf("expected only public /64 prefix, got %+v", filtered[0].Prefixes)
	}

	// 2. POST /api/ips/generate must reject custom IP overlapping WG peer /80 and skip it in sequential mode
	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, clientIP)
	cookie := loginRec.Result().Cookies()[0]

	badCustom := postJSON(t, h, http.MethodPost, "/api/ips/generate", map[string]any{
		"cidr":        "2404:3881:108:202e::/64",
		"mode":        "custom",
		"custom_list": []string{"2404:3881:108:202e:1::42"},
		"bind_mode":   "addr",
		"interface":   "ens18",
		"auto_bind":   false,
	}, clientIP, cookie)
	if badCustom.Code != http.StatusBadRequest || !strings.Contains(badCustom.Body.String(), "wg-node-80") {
		t.Fatalf("expected 400 rejecting WG-conflicting custom IP, got %d (%s)", badCustom.Code, badCustom.Body.String())
	}

	badIface := postJSON(t, h, http.MethodPost, "/api/ips/generate", map[string]any{
		"cidr":      "2404:3881:108:202e::/64",
		"mode":      "sequential",
		"count":     2,
		"bind_mode": "addr",
		"interface": "wg-v6",
		"auto_bind": false,
	}, clientIP, cookie)
	if badIface.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting wg-v6 interface, got %d (%s)", badIface.Code, badIface.Body.String())
	}

	okSeq := postJSON(t, h, http.MethodPost, "/api/ips/generate", map[string]any{
		"cidr":      "2404:3881:108:202e::/64",
		"mode":      "sequential",
		"count":     2,
		"start_hex": "::1:0:0:1",
		"bind_mode": "addr",
		"interface": "ens18",
		"auto_bind": false,
	}, clientIP, cookie)
	if okSeq.Code != http.StatusOK {
		t.Fatalf("expected 200 for sequential IP generation skipping WG /80, got %d (%s)", okSeq.Code, okSeq.Body.String())
	}
	var genResp struct {
		Added []model.ManagedIP `json:"added"`
	}
	if err := json.Unmarshal(okSeq.Body.Bytes(), &genResp); err != nil {
		t.Fatalf("decode generate resp: %v", err)
	}
	if len(genResp.Added) != 2 || genResp.Added[0].Address != "2404:3881:108:202e:2::" {
		t.Fatalf("expected generated IPs to skip WG /80 and start at :2::, got %+v", genResp.Added)
	}
}

func TestWireGuardTrafficLimitPeerAndAutoDiscovery(t *testing.T) {
	_, st, h := newTestServer(t, "admin", "StrongPass!2026")
	clientIP := "203.0.113.95:1234"
	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, clientIP)
	cookie := loginRec.Result().Cookies()[0]

	// Mark /64 probe passed
	_, _ = st.UpdateWGConfig(func(c *model.WGConfig) error {
		c.ParentCIDR = "2401:b60:e0da:3e::/64"
		c.ParentInterface = "eth0"
		c.PrefixProbe = model.WGPrefixProbe{Passed: true, Prefix: "2401:b60:e0da:3e::/64"}
		return nil
	})

	// 1. Configure auto-discovery with default traffic limit = 20 GB
	cfgRec := postJSON(t, h, http.MethodPut, "/api/wg/config", map[string]any{
		"enabled":                         true,
		"enroll_enabled":                  true,
		"enroll_secret":                   "traffic-secret-1234",
		"enroll_default_prefix":           80,
		"enroll_default_priority":         "auto",
		"enroll_max_peers":                20,
		"enroll_default_traffic_limit_gb": 20,
	}, clientIP, cookie)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/wg/config failed: %d (%s)", cfgRec.Code, cfgRec.Body.String())
	}

	// 2. Manual peer add with 10 GB limit and unlimited (0)
	addRec := postJSON(t, h, http.MethodPost, "/api/wg/peers", map[string]any{
		"name":             "manual-10g",
		"prefix_len":       80,
		"traffic_limit_gb": 10,
	}, clientIP, cookie)
	if addRec.Code != http.StatusOK {
		t.Fatalf("POST /api/wg/peers failed: %d (%s)", addRec.Code, addRec.Body.String())
	}
	var addResp struct {
		Peer model.WGPeer `json:"peer"`
	}
	if err := json.Unmarshal(addRec.Body.Bytes(), &addResp); err != nil {
		t.Fatalf("decode add peer: %v", err)
	}
	if addResp.Peer.TrafficLimitBytes != 10*1024*1024*1024 {
		t.Fatalf("expected 10 GiB limit, got %d", addResp.Peer.TrafficLimitBytes)
	}

	// 3. GET /api/wg/enroll script carries default 20 GB and respects tighter query override (5 GB)
	req := httptest.NewRequest(http.MethodGet, "/api/wg/enroll?token=traffic-secret-1234&traffic_limit_gb=5", nil)
	req.RemoteAddr = "198.51.100.81:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "REQ_TRAFFIC_LIMIT_GB=5") {
		t.Fatalf("expected enroll script with REQ_TRAFFIC_LIMIT_GB=5, got %d", rec.Code)
	}

	// 4. Auto-discovery enroll without explicit limit inherits 20 GB; tighter 5 GB applies; 999 GB capped at server default 20 GB
	_, pub1, _ := wg.GenerateKeyPair()
	_, pub2, _ := wg.GenerateKeyPair()
	en1 := postJSON(t, h, http.MethodPost, "/api/wg/enroll", map[string]any{
		"token":            "traffic-secret-1234",
		"name":             "ad-default",
		"public_key":       pub1,
		"traffic_limit_gb": 999,
		"format":           "negotiate",
	}, "198.51.100.82:1234")
	if en1.Code != http.StatusOK {
		t.Fatalf("enroll ad-default failed: %d (%s)", en1.Code, en1.Body.String())
	}
	en2 := postJSON(t, h, http.MethodPost, "/api/wg/enroll", map[string]any{
		"token":            "traffic-secret-1234",
		"name":             "ad-5g",
		"public_key":       pub2,
		"traffic_limit_gb": 5,
		"format":           "negotiate",
	}, "198.51.100.83:1234")
	if en2.Code != http.StatusOK {
		t.Fatalf("enroll ad-5g failed: %d (%s)", en2.Code, en2.Body.String())
	}
	peers := st.WGConfig().Peers
	var p1, p2 model.WGPeer
	for _, p := range peers {
		if p.Name == "ad-default" {
			p1 = p
		}
		if p.Name == "ad-5g" {
			p2 = p
		}
	}
	if p1.TrafficLimitBytes != 20*1024*1024*1024 {
		t.Fatalf("expected ad-default capped at 20 GiB, got %d", p1.TrafficLimitBytes)
	}
	if p2.TrafficLimitBytes != 5*1024*1024*1024 {
		t.Fatalf("expected ad-5g limit 5 GiB, got %d", p2.TrafficLimitBytes)
	}

	// 5. Mark p2 quota_exceeded: re-enroll must be rejected, enabling without reset must be rejected, enabling with reset_traffic succeeds
	_, _ = st.UpdateWGPeer(p2.ID, func(p *model.WGPeer) error {
		p.TrafficUsedRx = 3 * 1024 * 1024 * 1024
		p.TrafficUsedTx = 2 * 1024 * 1024 * 1024
		p.Enabled = false
		p.Status = "quota_exceeded"
		return nil
	})
	reEnroll := postJSON(t, h, http.MethodPost, "/api/wg/enroll", map[string]any{
		"token":      "traffic-secret-1234",
		"name":       "ad-5g",
		"public_key": pub2,
		"format":     "negotiate",
	}, "198.51.100.83:1234")
	if reEnroll.Code != http.StatusForbidden {
		t.Fatalf("expected 403 blocking quota_exceeded re-enroll, got %d", reEnroll.Code)
	}
	badEnable := postJSON(t, h, http.MethodPut, "/api/wg/peers/"+p2.ID, map[string]any{
		"enabled": true,
	}, clientIP, cookie)
	if badEnable.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting enable without quota reset, got %d (%s)", badEnable.Code, badEnable.Body.String())
	}
	okReset := postJSON(t, h, http.MethodPut, "/api/wg/peers/"+p2.ID, map[string]any{
		"enabled":       true,
		"reset_traffic": true,
	}, clientIP, cookie)
	if okReset.Code != http.StatusOK {
		t.Fatalf("expected 200 enabling after reset_traffic, got %d (%s)", okReset.Code, okReset.Body.String())
	}
}

func TestUISPARoutesServeIndexHTML(t *testing.T) {
	_, _, h := newTestServer(t, "admin", "StrongPass!2026")
	prevVer := AppVersion
	AppVersion = "v1.2.3-spa"
	defer func() { AppVersion = prevVer }()

	for _, p := range []string{"/", "/index.html", "/dashboard", "/rules", "/wg", "/configs", "/settings", "/settings/"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090"+p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: expected 200, got %d", p, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("GET %s: expected text/html content type, got %q", p, ct)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `/app.js?v=v1.2.3-spa`) || !strings.Contains(body, `/style.css?v=v1.2.3-spa`) {
			t.Fatalf("GET %s: expected versioned asset URLs in index.html", p)
		}
	}

	for _, p := range []string{"/not-a-route", "/settings/extra", "/api/not-found"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090"+p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: expected 404, got %d", p, rec.Code)
		}
	}
}

func TestSoftwareUpdateDetectionAndSemver(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        int
	}{
		{"Realm 2.9.6 [brutal][batched-udp]", "v2.9.6", 0},
		{"Realm 2.9.5 [brutal]", "v2.9.6", -1},
		{"Realm 2.9.10", "v2.9.6", 1},
		{"v2.9", "v2.9.1", -1},
		{"unknown", "v2.9.6", 0},
		{"Realm 2.9.6", "", 0},
	}
	for _, tc := range cases {
		if got := compareSemver(tc.cur, tc.latest); got != tc.want {
			t.Fatalf("compareSemver(%q, %q) = %d, want %d", tc.cur, tc.latest, got, tc.want)
		}
	}

	srv, _, h := newTestServer(t, "admin", "StrongPass!2026")
	realmCalls := 0
	pkgRefreshFlags := []bool{}
	srv.swUpdates.realmFetcher = func() (string, error) {
		realmCalls++
		if realmCalls == 1 {
			return "v2.9.6", nil
		}
		return "v2.9.7", nil
	}
	srv.swUpdates.pkgChecker = func(refresh bool, pkgs ...string) map[string]wg.PackageStatus {
		pkgRefreshFlags = append(pkgRefreshFlags, refresh)
		return map[string]wg.PackageStatus{
			"wireguard-tools": {InstalledVersion: "1.0.20210914-1", LatestVersion: "1.0.20210914-1", UpdateAvailable: false},
			"ndppd":           {InstalledVersion: "0.2.5-6build1", LatestVersion: "0.2.5-7", UpdateAvailable: true},
			"nftables":        {InstalledVersion: "1.0.9-1", LatestVersion: "1.1.3-1", UpdateAvailable: true},
		}
	}

	clientIP := "203.0.113.91:12345"
	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, clientIP)
	cookie := loginRec.Result().Cookies()[0]

	fetch := func(path string) []softwareItem {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090"+path, nil)
		req.Host = "127.0.0.1:8090"
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d (%s)", path, rec.Code, rec.Body.String())
		}
		var out struct {
			Items []softwareItem `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return out.Items
	}

	// 1st call populates cache
	items1 := fetch("/api/software")
	if realmCalls != 1 {
		t.Fatalf("expected 1 realm fetch on cold cache, got %d", realmCalls)
	}
	if len(items1) != 4 || items1[0].LatestVersion != "v2.9.6" {
		t.Fatalf("unexpected items1: %+v", items1)
	}
	for _, it := range items1 {
		if !it.SupportsUpdate {
			t.Fatalf("expected all software items to support updates, got %+v", it)
		}
	}

	// 2nd normal call reuses cached realm latest version without re-fetching GitHub
	items2 := fetch("/api/software")
	if realmCalls != 1 || items2[0].LatestVersion != "v2.9.6" {
		t.Fatalf("expected cached realm version on normal GET, calls=%d latest=%q", realmCalls, items2[0].LatestVersion)
	}

	// 3rd call with ?check=1 bypasses cache and passes refresh=true to pkgChecker
	items3 := fetch("/api/software?check=1")
	if realmCalls != 2 || items3[0].LatestVersion != "v2.9.7" {
		t.Fatalf("expected forced check to refresh realm latest to v2.9.7, calls=%d latest=%q", realmCalls, items3[0].LatestVersion)
	}
	if len(pkgRefreshFlags) != 3 || pkgRefreshFlags[0] || pkgRefreshFlags[1] || !pkgRefreshFlags[2] {
		t.Fatalf("unexpected pkg refresh flags: %+v", pkgRefreshFlags)
	}
}

func TestWGAndForwardingMutualExclusionAndReuse(t *testing.T) {
	srv, st, h := newTestServer(t, "admin", "StrongPass!2026")
	srv.engMgr = engine.NewManager(st, netmgr.NewManager(), t.TempDir())

	// Configure static_pool mode with 1 reserved host IPv6 (::10) and 2 distributable pool IPv6s (::11, ::12).
	_, err := st.UpdateWGConfig(func(c *model.WGConfig) error {
		c.Enabled = true
		c.ParentInterface = "eth0"
		c.PrefixProbe = model.WGPrefixProbe{
			Interface:        "eth0",
			Passed:           true,
			Mode:             "static_pool",
			ReservedHostIPv6: "2001:db8:2::10",
			StaticPoolIPs:    []string{"2001:db8:2::11", "2001:db8:2::12"},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateWGConfig failed: %v", err)
	}

	clientIP := "203.0.113.95:12345"
	loginRec := postJSON(t, h, http.MethodPost, "/api/login", map[string]string{
		"username": "admin",
		"password": "StrongPass!2026",
	}, clientIP)
	cookie := loginRec.Result().Cookies()[0]

	doAuthed := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, "http://127.0.0.1:8090"+path, &buf)
		req.Host = "127.0.0.1:8090"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://127.0.0.1:8090")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Forwarding rules CAN reuse the same listen_ip across different ports.
	r1 := doAuthed(http.MethodPost, "/api/rules", map[string]any{
		"name":        "fwd-80",
		"enabled":     true,
		"protocol":    "tcp",
		"port_mode":   "single",
		"listen_ip":   "2001:db8:2::11",
		"listen_port": "80",
		"remote_host": "1.1.1.1",
		"remote_port": "80",
	})
	if r1.Code != http.StatusOK {
		t.Fatalf("expected first forwarding rule to succeed, got %d (%s)", r1.Code, r1.Body.String())
	}
	r2 := doAuthed(http.MethodPost, "/api/rules", map[string]any{
		"name":        "fwd-443",
		"enabled":     true,
		"protocol":    "tcp",
		"port_mode":   "single",
		"listen_ip":   "2001:db8:2::11",
		"listen_port": "443",
		"remote_host": "1.1.1.1",
		"remote_port": "443",
	})
	if r2.Code != http.StatusOK {
		t.Fatalf("expected forwarding IP reuse on different port to succeed, got %d (%s)", r2.Code, r2.Body.String())
	}

	// 2. WireGuard MUST skip ReservedHostIPv6 (::10) and forwarding-used IP (::11), allocating ::12.
	p1 := doAuthed(http.MethodPost, "/api/wg/peers", map[string]any{
		"name":       "wg-node-1",
		"prefix_len": 128,
	})
	if p1.Code != http.StatusOK {
		t.Fatalf("expected WG peer creation to succeed, got %d (%s)", p1.Code, p1.Body.String())
	}
	var p1Resp struct {
		Peer model.WGPeer `json:"peer"`
	}
	if err := json.Unmarshal(p1.Body.Bytes(), &p1Resp); err != nil {
		t.Fatalf("decode peer: %v", err)
	}
	if p1Resp.Peer.AssignedCIDR != "2001:db8:2::12/128" {
		t.Fatalf("expected WG to allocate 2001:db8:2::12/128, got %s", p1Resp.Peer.AssignedCIDR)
	}

	// 3. Second WG peer MUST fail (pool exhausted: ::10 reserved, ::11 forwarding, ::12 WG).
	p2 := doAuthed(http.MethodPost, "/api/wg/peers", map[string]any{
		"name":       "wg-node-2",
		"prefix_len": 128,
	})
	if p2.Code != http.StatusBadRequest {
		t.Fatalf("expected second WG peer to fail when pool exhausted, got %d (%s)", p2.Code, p2.Body.String())
	}

	// 4. Forwarding rule using WG's IP (::12) as listen_ip or through_ip MUST be rejected.
	rWGListen := doAuthed(http.MethodPost, "/api/rules", map[string]any{
		"name":        "fwd-wg-listen",
		"enabled":     true,
		"protocol":    "tcp",
		"port_mode":   "single",
		"listen_ip":   "2001:db8:2::12",
		"listen_port": "8080",
		"remote_host": "1.1.1.1",
	})
	if rWGListen.Code != http.StatusBadRequest {
		t.Fatalf("expected forwarding rule on WG listen_ip to be rejected, got %d (%s)", rWGListen.Code, rWGListen.Body.String())
	}
	rWGThrough := doAuthed(http.MethodPost, "/api/rules", map[string]any{
		"name":        "fwd-wg-through",
		"enabled":     true,
		"protocol":    "tcp",
		"port_mode":   "single",
		"listen_ip":   "2001:db8:2::11",
		"listen_port": "8081",
		"through_ip":  "2001:db8:2::12",
		"remote_host": "1.1.1.1",
	})
	if rWGThrough.Code != http.StatusBadRequest {
		t.Fatalf("expected forwarding rule on WG through_ip to be rejected, got %d (%s)", rWGThrough.Code, rWGThrough.Body.String())
	}

	// 5. Full-port forwarding rule on an IP blocks subsequent forwarding rules on that same listen_ip,
	//    while editing the full-port rule itself remains allowed.
	rAll := doAuthed(http.MethodPost, "/api/rules", map[string]any{
		"name":        "fwd-all",
		"enabled":     true,
		"protocol":    "tcp+udp",
		"port_mode":   "all",
		"listen_ip":   "2001:db8:2::99",
		"remote_host": "1.1.1.1",
	})
	if rAll.Code != http.StatusOK {
		t.Fatalf("expected full-port rule to succeed, got %d (%s)", rAll.Code, rAll.Body.String())
	}
	var allResp struct {
		Rule model.Rule `json:"rule"`
	}
	_ = json.Unmarshal(rAll.Body.Bytes(), &allResp)

	rAfterAll := doAuthed(http.MethodPost, "/api/rules", map[string]any{
		"name":        "fwd-after-all",
		"enabled":     true,
		"protocol":    "tcp",
		"port_mode":   "single",
		"listen_ip":   "2001:db8:2::99",
		"listen_port": "9000",
		"remote_host": "1.1.1.1",
	})
	if rAfterAll.Code != http.StatusBadRequest {
		t.Fatalf("expected rule on already full-port forwarded IP to be rejected, got %d (%s)", rAfterAll.Code, rAfterAll.Body.String())
	}

	rEditAll := doAuthed(http.MethodPut, "/api/rules/"+allResp.Rule.ID, map[string]any{
		"name":        "fwd-all-updated",
		"enabled":     true,
		"protocol":    "tcp+udp",
		"port_mode":   "all",
		"listen_ip":   "2001:db8:2::99",
		"remote_host": "8.8.8.8",
	})
	if rEditAll.Code != http.StatusOK {
		t.Fatalf("expected editing existing full-port rule to succeed, got %d (%s)", rEditAll.Code, rEditAll.Body.String())
	}
}

func TestResolvePeerDistModeRules(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }

	// Case 1: Host has /64 prefix + IPv4 egress.
	prefixHost := model.WGConfig{
		ParentCIDR: "2401:b60:e0da:3e::/64",
		PrefixProbe: model.WGPrefixProbe{
			Passed:              true,
			Mode:                "prefix",
			IPv4EgressAvailable: true,
		},
	}
	// Pure IPv4 peer -> gets public IPv6 only (already has IPv4).
	if m, withV4, err := resolvePeerDistMode(prefixHost, model.WGDistAuto, boolPtr(true), boolPtr(false)); err != nil || m != model.WGDistIPv6Public || withV4 {
		t.Fatalf("expected ipv6_public (withV4=false) for pure-v4 peer on /64 host, got %q withV4=%v (%v)", m, withV4, err)
	}
	// Dual-stack (NAT v4 + v6) peer -> gets public IPv6 only (already has IPv4).
	if m, withV4, err := resolvePeerDistMode(prefixHost, model.WGDistAuto, boolPtr(true), boolPtr(true)); err != nil || m != model.WGDistIPv6Public || withV4 {
		t.Fatalf("expected ipv6_public (withV4=false) for dual-stack peer on /64 host, got %q withV4=%v (%v)", m, withV4, err)
	}
	// Pure IPv6 peer (lacks IPv4) -> ALWAYS gets public IPv6 AND also gets NAT4 IPv4 egress.
	if m, withV4, err := resolvePeerDistMode(prefixHost, model.WGDistAuto, boolPtr(false), boolPtr(true)); err != nil || m != model.WGDistIPv6Public || !withV4 {
		t.Fatalf("expected ipv6_public + withV4=true for pure-v6 peer on /64 host, got %q withV4=%v (%v)", m, withV4, err)
	}

	// Case 2: Host has only single IPv6 (nat6) + IPv4 egress (no /64, no static pool).
	natHost := model.WGConfig{
		PrefixProbe: model.WGPrefixProbe{
			Passed:              true,
			Mode:                "nat6",
			ReservedHostIPv6:    "2001:db8:5::1",
			IPv4EgressAvailable: true,
		},
	}
	// Pure IPv4 peer (missing v6) -> gets ipv6_nat.
	if m, withV4, err := resolvePeerDistMode(natHost, model.WGDistAuto, boolPtr(true), boolPtr(false)); err != nil || m != model.WGDistIPv6NAT || withV4 {
		t.Fatalf("expected ipv6_nat for pure-v4 peer on single-v6 host, got %q withV4=%v (%v)", m, withV4, err)
	}
	// Pure IPv6 peer (missing v4) -> gets ipv4_nat.
	if m, withV4, err := resolvePeerDistMode(natHost, model.WGDistAuto, boolPtr(false), boolPtr(true)); err != nil || m != model.WGDistIPv4NAT || withV4 {
		t.Fatalf("expected ipv4_nat for pure-v6 peer on nat host, got %q withV4=%v (%v)", m, withV4, err)
	}
	// Dual-stack peer (missing nothing) on single-IP host -> auto mode must reject instead of handing out redundant NAT.
	if m, withV4, err := resolvePeerDistMode(natHost, model.WGDistAuto, boolPtr(true), boolPtr(true)); err == nil {
		t.Fatalf("expected error for dual-stack peer on single-IP host in auto mode, got %q withV4=%v", m, withV4)
	}
}



