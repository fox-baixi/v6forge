package web

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fox-baixi/v6forge/internal/auth"
	"github.com/fox-baixi/v6forge/internal/engine"
	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/netmgr"
	"github.com/fox-baixi/v6forge/internal/store"
	"github.com/fox-baixi/v6forge/internal/wg"
)

// AppVersion holds the running binary version injected from main.Version.
var AppVersion = "dev"

//go:embed static/*
var staticFS embed.FS

// Server serves the embedded Web UI and JSON REST API.
type Server struct {
	store     *store.Store
	netMgr    *netmgr.Manager
	engMgr    *engine.Manager
	wgMgr     *wg.Manager
	limiter   *auth.LoginLimiter
	wgLimiter *auth.LoginLimiter
	captcha   *auth.CaptchaStore
	swUpdates *softwareUpdateCache
}

func NewServer(st *store.Store, nm *netmgr.Manager, em *engine.Manager, wm *wg.Manager) *Server {
	return &Server{
		store:  st,
		netMgr: nm,
		engMgr: em,
		wgMgr:  wm,
		limiter: auth.NewLoginLimiter(
			auth.DefaultMaxLoginFailures,
			auth.DefaultFailureWindow,
			auth.DefaultLockoutDuration,
		),
		wgLimiter: auth.NewLoginLimiter(15, 10*time.Minute, 15*time.Minute),
		captcha:   auth.NewCaptchaStore(),
		swUpdates: newSoftwareUpdateCache(),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Auth endpoints
	mux.HandleFunc("GET /api/captcha", s.handleCaptcha)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/me", s.handleMe)

	// Protected API endpoints
	mux.Handle("GET /api/status", s.requireAuth(http.HandlerFunc(s.handleStatus)))
	mux.Handle("GET /api/network/interfaces", s.requireAuth(http.HandlerFunc(s.handleInterfaces)))

	// IP pool
	mux.Handle("GET /api/ips", s.requireAuth(http.HandlerFunc(s.handleListIPs)))
	mux.Handle("POST /api/ips/import-system", s.requireAuth(http.HandlerFunc(s.handleImportSystemIPs)))
	mux.Handle("POST /api/ips/generate", s.requireAuth(http.HandlerFunc(s.handleGenerateIPs)))
	mux.Handle("POST /api/ips/{id}/bind", s.requireAuth(http.HandlerFunc(s.handleBindIP)))
	mux.Handle("POST /api/ips/{id}/unbind", s.requireAuth(http.HandlerFunc(s.handleUnbindIP)))
	mux.Handle("DELETE /api/ips/{id}", s.requireAuth(http.HandlerFunc(s.handleDeleteIP)))

	// WireGuard IPv6 distribution
	s.registerWGRoutes(mux)

	// Forwarding rules
	mux.Handle("GET /api/rules", s.requireAuth(http.HandlerFunc(s.handleListRules)))
	mux.Handle("POST /api/rules", s.requireAuth(http.HandlerFunc(s.handleCreateRule)))
	mux.Handle("PUT /api/rules/{id}", s.requireAuth(http.HandlerFunc(s.handleUpdateRule)))
	mux.Handle("DELETE /api/rules/{id}", s.requireAuth(http.HandlerFunc(s.handleDeleteRule)))

	// Engine operations & config preview
	mux.Handle("POST /api/engine/apply", s.requireAuth(http.HandlerFunc(s.handleApplyEngine)))
	mux.Handle("GET /api/engine/configs", s.requireAuth(http.HandlerFunc(s.handleEngineConfigs)))

	// Settings & Software management
	mux.Handle("GET /api/settings", s.requireAuth(http.HandlerFunc(s.handleGetSettings)))
	mux.Handle("PUT /api/settings", s.requireAuth(http.HandlerFunc(s.handleUpdateSettings)))
	s.registerSoftwareRoutes(mux)

	// Embedded Web UI with automatic version cache-busting on index.html
	sub, _ := fs.Sub(staticFS, "static")
	fileSrv := http.FileServer(http.FS(sub))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && isUIRoute(r.URL.Path) {
			raw, err := staticFS.ReadFile("static/index.html")
			if err == nil {
				ver := url.QueryEscape(AppVersion)
				html := strings.ReplaceAll(string(raw), `href="/style.css"`, `href="/style.css?v=`+ver+`"`)
				html = strings.ReplaceAll(html, `src="/app.js"`, `src="/app.js?v=`+ver+`"`)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(html))
				}
				return
			}
		}
		fileSrv.ServeHTTP(w, r)
	})

	return securityHeaders(mux)
}

func isUIRoute(p string) bool {
	switch strings.TrimSuffix(p, "/") {
	case "", "/index.html", "/dashboard", "/rules", "/wg", "/configs", "/settings":
		return true
	default:
		return false
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		if auth.IsSecureRequest(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func isSameOriginRequest(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
		return true
	}
	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		u, err := url.Parse(referer)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func (s *Server) authenticateRequest(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(auth.SessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", false
	}
	settings := s.store.Settings()
	claims, err := auth.VerifyToken(cookie.Value, settings.SessionSecret)
	if err != nil {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(claims.Username), []byte(settings.AdminUsername)) != 1 {
		return "", false
	}
	return claims.Username, true
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !isSameOriginRequest(r) {
				writeError(w, http.StatusForbidden, "跨站请求被拒绝")
				return
			}
		}
		if _, ok := s.authenticateRequest(r); !ok {
			writeError(w, http.StatusUnauthorized, "会话无效或已过期，请重新登录")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func formatLockoutMessage(d time.Duration) string {
	secs := int(d.Seconds()) + 1
	if secs >= 60 {
		mins := secs / 60
		rem := secs % 60
		if rem > 0 {
			return fmt.Sprintf("登录失败次数过多，请 %d 分 %d 秒后再试", mins, rem)
		}
		return fmt.Sprintf("登录失败次数过多，请 %d 分钟后再试", mins)
	}
	return fmt.Sprintf("登录失败次数过多，请 %d 秒后再试", secs)
}

func (s *Server) handleCaptcha(w http.ResponseWriter, r *http.Request) {
	clientIP := auth.ClientIP(r)
	required := s.limiter.FailureCount(clientIP) > 0
	if !required && r.URL.Query().Get("force") != "1" {
		writeJSON(w, http.StatusOK, map[string]any{"required": false})
		return
	}
	id, img, _, err := s.captcha.Generate(clientIP)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成验证码失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"required":   true,
		"captcha_id": id,
		"image":      img,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !isSameOriginRequest(r) {
		writeError(w, http.StatusForbidden, "跨站请求被拒绝")
		return
	}
	clientIP := auth.ClientIP(r)
	if allowed, retryAfter := s.limiter.Check(clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		log.Printf("[auth] blocked login attempt from locked ip=%s retry_after=%s", clientIP, retryAfter.Round(time.Second))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":            formatLockoutMessage(retryAfter),
			"captcha_required": true,
		})
		return
	}

	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		CaptchaID   string `json:"captcha_id,omitempty"`
		CaptchaCode string `json:"captcha_code,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	// Allow first attempt without CAPTCHA; require CAPTCHA from the 2nd attempt onward after any failure.
	if s.limiter.FailureCount(clientIP) > 0 {
		if !s.captcha.Verify(clientIP, req.CaptchaID, req.CaptchaCode) {
			locked, retryAfter := s.limiter.RecordFailure(clientIP)
			if locked {
				w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
				log.Printf("[auth] login failed (captcha) and IP locked: ip=%s lock=%s", clientIP, retryAfter.Round(time.Second))
				writeJSON(w, http.StatusTooManyRequests, map[string]any{
					"error":            formatLockoutMessage(retryAfter),
					"captcha_required": true,
				})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":            "验证码错误或已过期，请重新输入",
				"captcha_required": true,
			})
			return
		}
	}

	settings := s.store.Settings()
	// Evaluate both username and password without short-circuiting to prevent timing-based username enumeration.
	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(settings.AdminUsername)) == 1
	passOK := auth.VerifyPassword(settings.AdminPasswordHash, req.Password)
	if !userOK || !passOK {
		locked, retryAfter := s.limiter.RecordFailure(clientIP)
		if locked {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
			log.Printf("[auth] login failed and IP locked: ip=%s user=%q lock=%s", clientIP, req.Username, retryAfter.Round(time.Second))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":            formatLockoutMessage(retryAfter),
				"captcha_required": true,
			})
			return
		}
		log.Printf("[auth] login failed: ip=%s user=%q", clientIP, req.Username)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":            "用户名或密码错误",
			"captcha_required": true,
		})
		return
	}

	s.limiter.Reset(clientIP)

	// Transparently upgrade legacy password hashes on successful login.
	if auth.NeedsRehash(settings.AdminPasswordHash) {
		if newHash, err := auth.HashPassword(req.Password); err == nil {
			_ = s.store.UpdateSettings(func(st *model.Settings) error {
				st.AdminPasswordHash = newHash
				return nil
			})
		}
	}

	token, err := auth.CreateToken(settings.AdminUsername, settings.SessionSecret, auth.SessionTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	auth.SetSessionCookie(w, r, token)
	log.Printf("[auth] login succeeded: ip=%s user=%q", clientIP, settings.AdminUsername)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": settings.AdminUsername})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !isSameOriginRequest(r) {
		writeError(w, http.StatusForbidden, "跨站请求被拒绝")
		return
	}
	if user, ok := s.authenticateRequest(r); ok {
		if _, err := s.store.RotateSessionSecret(); err != nil {
			log.Printf("[auth] rotate session secret on logout failed: %v", err)
		}
		log.Printf("[auth] logout and session revoked: ip=%s user=%q", auth.ClientIP(r), user)
	}
	auth.ClearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user, ok := s.authenticateRequest(r)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "username": user})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	enabledRules := 0
	for _, rule := range snap.Rules {
		if rule.Enabled {
			enabledRules++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"panel_version": AppVersion,
		"engine":        s.engMgr.Status(),
		"total_ips":     len(snap.ManagedIPs),
		"wg_peers":      len(snap.WireGuard.Peers),
		"total_rules":   len(snap.Rules),
		"enabled_rules": enabledRules,
	})
}

func (s *Server) wgInterfaceName() string {
	name := strings.TrimSpace(s.store.WGConfig().Interface)
	if name == "" {
		return "wg-v6"
	}
	return name
}

func (s *Server) wgAllocatedPrefixes() []string {
	peers := s.store.WGConfig().Peers
	out := make([]string, 0, len(peers))
	for _, p := range peers {
		if cidr := strings.TrimSpace(p.AssignedCIDR); cidr != "" {
			out = append(out, cidr)
		}
	}
	return out
}

func (s *Server) wgPeerConflict(addr netip.Addr) (peerName, assignedCIDR string, ok bool) {
	addr = addr.Unmap()
	for _, p := range s.store.WGConfig().Peers {
		pref, err := netip.ParsePrefix(strings.TrimSpace(p.AssignedCIDR))
		if err != nil {
			continue
		}
		if pref.Contains(addr) {
			return p.Name, p.AssignedCIDR, true
		}
	}
	return "", "", false
}

// forwardingUsedIPs returns canonical IP -> ruleName for every specific IP
// currently referenced by any forwarding rule's listen_ip or through_ip.
func (s *Server) forwardingUsedIPs() map[string]string {
	used := make(map[string]string)
	for _, r := range s.store.ListRules() {
		for _, raw := range []string{r.ListenIP, r.ThroughIP} {
			ip := strings.TrimSpace(raw)
			if ip == "" || ip == "0.0.0.0" || ip == "::" {
				continue
			}
			if a, err := netip.ParseAddr(ip); err == nil {
				canon := a.Unmap().String()
				if _, exists := used[canon]; !exists {
					used[canon] = r.Name
				}
			}
		}
	}
	return used
}

func canonicalListenIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0.0.0.0" || s == "::" {
		return s
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

// validateRuleIPConflicts enforces:
// 1. WireGuard and forwarding rules are strictly mutually exclusive on the same IP.
// 2. Forwarding rules may reuse the same listen_ip across port rules, EXCEPT an IP that
//    already has a full-port ("all") forwarding rule cannot be reused by another rule.
func (s *Server) validateRuleIPConflicts(rule model.Rule, excludeRuleID string) error {
	if lip := strings.TrimSpace(rule.ListenIP); lip != "" && lip != "0.0.0.0" && lip != "::" {
		if addr, err := netip.ParseAddr(lip); err == nil {
			if peerName, peerCIDR, conflict := s.wgPeerConflict(addr); conflict {
				return fmt.Errorf("监听 IP %s 已分配给 WireGuard 节点「%s」(%s)，WireGuard 与转发规则不能共用同一 IP", addr.Unmap().String(), peerName, peerCIDR)
			}
		}
	}
	if tip := strings.TrimSpace(rule.ThroughIP); tip != "" {
		if addr, err := netip.ParseAddr(tip); err == nil {
			if peerName, peerCIDR, conflict := s.wgPeerConflict(addr); conflict {
				return fmt.Errorf("出口 IP %s 已分配给 WireGuard 节点「%s」(%s)，WireGuard 与转发规则不能共用同一 IP", addr.Unmap().String(), peerName, peerCIDR)
			}
		}
	}

	targetListen := canonicalListenIP(rule.ListenIP)
	if targetListen != "" && targetListen != "0.0.0.0" && targetListen != "::" {
		for _, existing := range s.store.ListRules() {
			if existing.ID == excludeRuleID {
				continue
			}
			if canonicalListenIP(existing.ListenIP) != targetListen {
				continue
			}
			if existing.PortMode == model.PortModeAll {
				return fmt.Errorf("监听 IP %s 已配置全端口转发规则「%s」，不可再添加其他转发规则", targetListen, existing.Name)
			}
		}
	}
	return nil
}

// filterHostInterfaces excludes the panel's WireGuard virtual interface (e.g. wg-v6),
// loopback interfaces, ULA (fc00::/7) internal prefixes, and any WireGuard peer sub-prefixes
// so local IP pool splitting and primary IP detection never collide with WireGuard.
func (s *Server) filterHostInterfaces(ifaces []model.SystemInterface) []model.SystemInterface {
	wgIface := s.wgInterfaceName()
	var wgPeerPrefixes []netip.Prefix
	for _, cidr := range s.wgAllocatedPrefixes() {
		if p, err := netip.ParsePrefix(cidr); err == nil {
			wgPeerPrefixes = append(wgPeerPrefixes, p.Masked())
		}
	}

	out := make([]model.SystemInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Name == "lo" || strings.EqualFold(iface.Name, wgIface) {
			continue
		}
		cp := iface
		cleanPrefixes := make([]string, 0, len(iface.Prefixes))
		for _, raw := range iface.Prefixes {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				continue
			}
			p = p.Masked()
			// Exclude ULA / private IPv6 prefixes (e.g. fd52:5061:6e65:6c00::/64)
			if p.Addr().Is6() && p.Addr().IsPrivate() {
				continue
			}
			// Exclude prefixes that belong to / are sub-prefixes of WireGuard peer allocations
			isWGSub := false
			for _, wp := range wgPeerPrefixes {
				if p.Bits() >= wp.Bits() && wp.Contains(p.Addr()) {
					isWGSub = true
					break
				}
			}
			if isWGSub {
				continue
			}
			cleanPrefixes = append(cleanPrefixes, p.String())
		}
		cp.Prefixes = cleanPrefixes
		out = append(out, cp)
	}
	return out
}

type primaryIPInfo struct {
	Address   string `json:"address"`
	CIDR      string `json:"cidr"`
	Family    string `json:"family"`
	Interface string `json:"interface"`
}

func (s *Server) computePrimaryIPs(ifaces []model.SystemInterface) []primaryIPInfo {
	ifaces = s.filterHostInterfaces(ifaces)
	managed := s.store.ListManagedIPs()
	panelAddrBound := make(map[string]struct{})
	for _, m := range managed {
		if m.BindMode == model.BindModeAddr {
			if a, err := netip.ParseAddr(strings.TrimSpace(m.Address)); err == nil {
				panelAddrBound[a.Unmap().String()] = struct{}{}
			}
		}
	}

	out := make([]primaryIPInfo, 0)
	seen := make(map[string]struct{})
	addIfPrimary := func(cidr, family, ifaceName string) {
		raw := strings.Split(cidr, "/")[0]
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		canon := a.Unmap().String()
		if _, isPanelManaged := panelAddrBound[canon]; isPanelManaged {
			return
		}
		if _, dup := seen[canon]; dup {
			return
		}
		seen[canon] = struct{}{}
		out = append(out, primaryIPInfo{
			Address:   canon,
			CIDR:      cidr,
			Family:    family,
			Interface: ifaceName,
		})
	}

	for _, iface := range ifaces {
		for _, cidr := range iface.IPv4Addrs {
			addIfPrimary(cidr, "ipv4", iface.Name)
		}
		for _, cidr := range iface.IPv6Addrs {
			addIfPrimary(cidr, "ipv6", iface.Name)
		}
	}
	return out
}

func (s *Server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	ifaces, err := s.netMgr.ScanSystemInterfaces()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	filtered := s.filterHostInterfaces(ifaces)
	writeJSON(w, http.StatusOK, map[string]any{
		"interfaces":  filtered,
		"primary_ips": s.computePrimaryIPs(filtered),
	})
}

func (s *Server) handleListIPs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"managed_ips": s.store.ListManagedIPs(),
	})
}

func (s *Server) handleImportSystemIPs(w http.ResponseWriter, r *http.Request) {
	ifaces, err := s.netMgr.ScanSystemInterfaces()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var toAdd []model.ManagedIP
	for _, p := range s.computePrimaryIPs(s.filterHostInterfaces(ifaces)) {
		label := "主 IP (IPv4 - " + p.Interface + ")"
		if p.Family == "ipv6" {
			label = "主 IP (IPv6 - " + p.Interface + ")"
		}
		toAdd = append(toAdd, model.ManagedIP{
			Address:   p.Address,
			Family:    p.Family,
			Interface: p.Interface,
			BindMode:  model.BindModeExisting,
			Bound:     true,
			Remark:    label,
		})
	}
	added, err := s.store.AddManagedIPs(toAdd)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"added_count": len(added), "added": added})
}

func (s *Server) protectedIPSets() (gateways map[string]string, primaryHostIPs map[string]string, allExclude []string) {
	gateways = s.netMgr.ScanGatewayIPs()
	hostIPs := s.netMgr.ScanHostIPs()
	managed := s.store.ListManagedIPs()

	panelAddrBound := make(map[string]struct{})
	seen := make(map[string]struct{})
	addExclude := func(ip string) {
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			allExclude = append(allExclude, ip)
		}
	}

	for _, m := range managed {
		if a, err := netip.ParseAddr(strings.TrimSpace(m.Address)); err == nil {
			canon := a.Unmap().String()
			addExclude(canon)
			if m.BindMode == model.BindModeAddr {
				panelAddrBound[canon] = struct{}{}
			}
		}
	}
	for gw := range gateways {
		addExclude(gw)
	}
	primaryHostIPs = make(map[string]string)
	for ip, reason := range hostIPs {
		addExclude(ip)
		if _, isPanelManaged := panelAddrBound[ip]; !isPanelManaged {
			primaryHostIPs[ip] = reason
		}
	}
	return gateways, primaryHostIPs, allExclude
}

func (s *Server) handleGenerateIPs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		netmgr.GenerateRequest
		Interface string `json:"interface"`
		AutoBind  bool   `json:"auto_bind"`
		Remark    string `json:"remark"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	if strings.EqualFold(strings.TrimSpace(req.Interface), s.wgInterfaceName()) {
		writeError(w, http.StatusBadRequest, "不能绑定到 WireGuard 虚拟网卡，请选择物理公网网卡")
		return
	}

	gateways, primaryHostIPs, allExclude := s.protectedIPSets()
	wgPrefixes := s.wgAllocatedPrefixes()
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "custom" {
		req.Exclude = append(req.Exclude, allExclude...)
		req.ExcludePrefixes = append(req.ExcludePrefixes, wgPrefixes...)
	}

	ips, err := netmgr.GenerateIPsFromCIDR(req.GenerateRequest)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Safety guard: never allow binding/adding gateway IPs, host primary IPs, or WireGuard-allocated peer IPs.
	filteredIPs := make([]string, 0, len(ips))
	var warnings []string
	for _, ipStr := range ips {
		addr, _ := netip.ParseAddr(ipStr)
		canon := addr.Unmap().String()
		if reason, isGW := gateways[canon]; isGW {
			if mode == "custom" {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("拒绝添加网关 IP %s (%s)，绑定网关会导致网络中断", canon, reason))
				return
			}
			warnings = append(warnings, fmt.Sprintf("已跳过网关 IP %s", canon))
			continue
		}
		if reason, isPrimary := primaryHostIPs[canon]; isPrimary {
			if mode == "custom" {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("拒绝添加本机已有主 IP %s (%s)，请使用「一键导入本机已有 IP」", canon, reason))
				return
			}
			warnings = append(warnings, fmt.Sprintf("已跳过本机主 IP %s", canon))
			continue
		}
		if peerName, peerCIDR, conflict := s.wgPeerConflict(addr); conflict {
			if mode == "custom" {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("拒绝添加 IP %s：该地址已分配给 WireGuard 节点「%s」(%s)", canon, peerName, peerCIDR))
				return
			}
			warnings = append(warnings, fmt.Sprintf("已跳过 WireGuard 已分发 IP %s (%s)", canon, peerName))
			continue
		}
		filteredIPs = append(filteredIPs, canon)
	}
	if len(filteredIPs) == 0 {
		writeError(w, http.StatusBadRequest, "没有可添加的 IP（均已被占用或已分配给 WireGuard）")
		return
	}

	var items []model.ManagedIP
	for _, ipStr := range filteredIPs {
		addr, _ := netip.ParseAddr(ipStr)
		fam := "ipv4"
		if addr.Is6() {
			fam = "ipv6"
		}
		bound := false
		if req.AutoBind && req.Interface != "" {
			if err := s.netMgr.BindIP(ipStr, req.Interface); err != nil {
				warnings = append(warnings, ipStr+": "+err.Error())
			} else {
				bound = true
			}
		}
		items = append(items, model.ManagedIP{
			Address:   ipStr,
			Family:    fam,
			Interface: req.Interface,
			Subnet:    strings.TrimSpace(req.CIDR),
			BindMode:  model.BindModeAddr,
			Bound:     bound,
			Remark:    req.Remark,
		})
	}

	added, err := s.store.AddManagedIPs(items)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"added_count": len(added),
		"added":       added,
		"warnings":    warnings,
	})
}

func (s *Server) handleBindIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var target *model.ManagedIP
	for _, ip := range s.store.ListManagedIPs() {
		if ip.ID == id {
			cp := ip
			target = &cp
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "IP 不存在")
		return
	}
	gateways, _, _ := s.protectedIPSets()
	if reason, isGW := gateways[target.Address]; isGW {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("拒绝绑定网关 IP %s (%s)", target.Address, reason))
		return
	}
	if err := s.netMgr.BindIP(target.Address, target.Interface); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated, err := s.store.UpdateManagedIP(id, func(m *model.ManagedIP) {
		m.Bound = true
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleUnbindIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var target *model.ManagedIP
	for _, ip := range s.store.ListManagedIPs() {
		if ip.ID == id {
			cp := ip
			target = &cp
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "IP 不存在")
		return
	}
	if target.BindMode == model.BindModeExisting {
		writeError(w, http.StatusBadRequest, "为防止失联，不允许解绑系统原有 IP")
		return
	}
	if err := s.netMgr.UnbindIP(target.Address, target.Interface); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated, err := s.store.UpdateManagedIP(id, func(m *model.ManagedIP) {
		m.Bound = false
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	removed, err := s.store.DeleteManagedIP(id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "IP 不存在")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if removed.BindMode == model.BindModeAddr && removed.Bound && removed.Interface != "" {
		_ = s.netMgr.UnbindIP(removed.Address, removed.Interface)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	rules := s.store.ListRules()
	for i := range rules {
		rules[i].ResolvedEngine = engine.ResolveEngine(rules[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	var rule model.Rule
	if err := decodeJSON(r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := engine.ValidateRule(&rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.validateRuleIPConflicts(rule, ""); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.store.AddRule(rule)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applyErr := s.engMgr.ApplyAll()
	resp := map[string]any{"rule": saved}
	if applyErr != nil {
		resp["apply_warning"] = applyErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var rule model.Rule
	if err := decodeJSON(r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := engine.ValidateRule(&rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.validateRuleIPConflicts(rule, id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.store.UpdateRule(id, rule)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "规则不存在")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applyErr := s.engMgr.ApplyAll()
	resp := map[string]any{"rule": saved}
	if applyErr != nil {
		resp["apply_warning"] = applyErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteRule(id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "规则不存在")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applyErr := s.engMgr.ApplyAll()
	resp := map[string]any{"ok": true}
	if applyErr != nil {
		resp["apply_warning"] = applyErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleApplyEngine(w http.ResponseWriter, r *http.Request) {
	if err := s.engMgr.ApplyAll(); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     false,
			"error":  err.Error(),
			"status": s.engMgr.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": s.engMgr.Status(),
	})
}

func validateRealmBinaryPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/usr/local/bin/realm", nil
	}
	clean := filepath.Clean(p)
	if clean != "/usr/local/bin/realm" && clean != "/usr/bin/realm" {
		return "", errors.New("安全限制：realm 可执行路径仅允许 /usr/local/bin/realm 或 /usr/bin/realm")
	}
	return clean, nil
}

func (s *Server) handleEngineConfigs(w http.ResponseWriter, r *http.Request) {
	realmTOML, nftScript := s.engMgr.PreviewConfigs()
	logs := s.engMgr.RealmLogs(120)
	writeJSON(w, http.StatusOK, map[string]any{
		"realm_toml": realmTOML,
		"nft_script": nftScript,
		"realm_logs": logs,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	st := s.store.Settings()
	// Redact sensitive fields
	st.AdminPasswordHash = ""
	st.SessionSecret = ""
	writeJSON(w, http.StatusOK, struct {
		model.Settings
		PanelVersion string `json:"panel_version"`
		OSArch       string `json:"os_arch"`
		GoVersion    string `json:"go_version"`
	}{
		Settings:     st,
		PanelVersion: AppVersion,
		OSArch:       runtime.GOOS + "/" + runtime.GOARCH,
		GoVersion:    runtime.Version(),
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SSHPort         int    `json:"ssh_port"`
		ProtectedPorts  []int  `json:"protected_ports"`
		RealmBinaryPath string `json:"realm_binary_path"`
		RealmDNSMode    string `json:"realm_dns_mode"`
		RealmLogLevel   string `json:"realm_log_level"`
		DDNSIntervalSec int    `json:"ddns_interval_sec"`
		AutoApplyOnBoot bool   `json:"auto_apply_on_boot"`
		CurrentPassword string `json:"current_password,omitempty"`
		NewUsername     string `json:"new_username,omitempty"`
		NewPassword     string `json:"new_password,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	var validatedRealmPath string
	if strings.TrimSpace(req.RealmBinaryPath) != "" {
		vp, err := validateRealmBinaryPath(req.RealmBinaryPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		validatedRealmPath = vp
	}

	clientIP := auth.ClientIP(r)
	newUser := strings.TrimSpace(req.NewUsername)
	changingCreds := newUser != "" || req.NewPassword != ""
	if changingCreds {
		if allowed, retryAfter := s.limiter.Check(clientIP); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
			writeError(w, http.StatusTooManyRequests, formatLockoutMessage(retryAfter))
			return
		}
	}

	var updatedUsername string
	var wrongCurrentPassword bool

	err := s.store.UpdateSettings(func(st *model.Settings) error {
		if changingCreds {
			if req.CurrentPassword == "" {
				return errors.New("修改管理员用户名或密码时必须输入当前密码")
			}
			if !auth.VerifyPassword(st.AdminPasswordHash, req.CurrentPassword) {
				wrongCurrentPassword = true
				return errors.New("当前密码不正确")
			}
			if req.NewPassword != "" {
				if len(req.NewPassword) < 8 || strings.TrimSpace(req.NewPassword) == "" {
					return errors.New("新密码长度至少 8 位且不能全为空格")
				}
			}
		}

		if req.SSHPort >= 1 && req.SSHPort <= 65535 {
			st.SSHPort = req.SSHPort
		} else if req.ProtectedPorts != nil {
			st.SSHPort = 0
		}
		if req.ProtectedPorts != nil {
			st.ProtectedPorts = req.ProtectedPorts
		}
		if validatedRealmPath != "" {
			st.RealmBinaryPath = validatedRealmPath
		}
		if req.RealmDNSMode != "" {
			st.RealmDNSMode = req.RealmDNSMode
		}
		if req.RealmLogLevel != "" {
			st.RealmLogLevel = req.RealmLogLevel
		}
		if req.DDNSIntervalSec >= 10 {
			st.DDNSIntervalSec = req.DDNSIntervalSec
		}
		st.AutoApplyOnBoot = req.AutoApplyOnBoot

		if changingCreds {
			if newUser != "" {
				st.AdminUsername = newUser
			}
			if req.NewPassword != "" {
				hash, err := auth.HashPassword(req.NewPassword)
				if err != nil {
					return err
				}
				st.AdminPasswordHash = hash
			}
			newSecret, err := auth.GenerateSecret(32)
			if err != nil {
				return err
			}
			st.SessionSecret = newSecret
			updatedUsername = st.AdminUsername
		}
		return nil
	})
	if err != nil {
		if wrongCurrentPassword {
			if locked, retryAfter := s.limiter.RecordFailure(clientIP); locked {
				w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
				writeError(w, http.StatusTooManyRequests, formatLockoutMessage(retryAfter))
				return
			}
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if changingCreds {
		s.limiter.Reset(clientIP)
		// Force logout of ALL sessions including the current browser so the user re-authenticates with new credentials.
		auth.ClearSessionCookie(w, r)
		log.Printf("[auth] admin credentials updated; all sessions revoked and re-login required: ip=%s user=%q", clientIP, updatedUsername)
	}

	if s.engMgr != nil {
		_ = s.engMgr.ApplyAll()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"session_rotated":  changingCreds,
		"relogin_required": changingCreds,
	})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || mediaType != "application/json" {
			return errors.New("unsupported content type")
		}
	} else {
		return errors.New("missing content-type header")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
