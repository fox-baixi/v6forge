package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fox-baixi/v6forge/internal/auth"
	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/store"
	"github.com/fox-baixi/v6forge/internal/wg"
)

func (s *Server) registerWGRoutes(mux *http.ServeMux) {
	// Admin protected WireGuard IPv6 distribution endpoints
	mux.Handle("GET /api/wg/status", s.requireAuth(http.HandlerFunc(s.handleWGStatus)))
	mux.Handle("POST /api/wg/probe", s.requireAuth(http.HandlerFunc(s.handleWGProbe)))
	mux.Handle("PUT /api/wg/config", s.requireAuth(http.HandlerFunc(s.handleWGUpdateConfig)))
	mux.Handle("POST /api/wg/peers", s.requireAuth(http.HandlerFunc(s.handleWGCreatePeer)))
	mux.Handle("PUT /api/wg/peers/{id}", s.requireAuth(http.HandlerFunc(s.handleWGUpdatePeer)))
	mux.Handle("DELETE /api/wg/peers/{id}", s.requireAuth(http.HandlerFunc(s.handleWGDeletePeer)))
	mux.Handle("POST /api/wg/peers/prune-expired", s.requireAuth(http.HandlerFunc(s.handleWGPruneExpired)))
	mux.Handle("GET /api/wg/peers/{id}/config", s.requireAuth(http.HandlerFunc(s.handleWGPeerConfig)))

	// Client provisioning, negotiation & self-uninstall endpoints (token-authenticated + rate-limited)
	mux.HandleFunc("GET /api/wg/script/{token}", s.handleWGPeerScript)
	mux.HandleFunc("GET /api/wg/enroll", s.handleWGEnrollScript)
	mux.HandleFunc("GET /u/{token}", s.handleWGShortUninstall)
	mux.HandleFunc("POST /api/wg/enroll", s.handleWGEnrollApply)
	mux.HandleFunc("POST /api/wg/enroll/confirm", s.handleWGEnrollConfirm)
	mux.HandleFunc("POST /api/wg/enroll/reverse", s.handleWGEnrollReverse)
	mux.HandleFunc("POST /api/wg/unenroll", s.handleWGUnenroll)
}

type wgNetworkHints struct {
	IsNATIPv4      bool   `json:"is_nat_ipv4"`
	LocalIPv4      string `json:"local_ipv4,omitempty"`
	PublicIPv4     string `json:"public_ipv4,omitempty"`
	PrimaryIPv6    string `json:"primary_ipv6,omitempty"`
	HasOutboundIP4 bool   `json:"has_outbound_ipv4"`
}

func (s *Server) detectWGNetworkHints() wgNetworkHints {
	hints := wgNetworkHints{
		HasOutboundIP4: wg.HasOutboundIPv4(),
	}
	if s.netMgr == nil {
		return hints
	}
	ifaces, err := s.netMgr.ScanSystemInterfaces()
	if err != nil {
		return hints
	}
	for _, p := range s.computePrimaryIPs(ifaces) {
		addr, err := netip.ParseAddr(p.Address)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if p.Family == "ipv4" {
			if wg.IsPublicIPv4(addr) {
				if hints.PublicIPv4 == "" {
					hints.PublicIPv4 = addr.String()
				}
			} else if hints.LocalIPv4 == "" {
				hints.LocalIPv4 = addr.String()
			}
		} else if p.Family == "ipv6" && addr.IsGlobalUnicast() && !addr.IsPrivate() {
			if hints.PrimaryIPv6 == "" {
				hints.PrimaryIPv6 = addr.String()
			}
		}
	}
	hints.IsNATIPv4 = hints.PublicIPv4 == ""
	return hints
}

func (s *Server) detectPanelBaseURL(r *http.Request, cfg model.WGConfig) string {
	if strings.TrimSpace(cfg.PanelBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(cfg.PanelBaseURL), "/")
	}
	scheme := "http"
	if auth.IsSecureRequest(r) {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = fmt.Sprintf("127.0.0.1:%d", s.store.Settings().PanelPort)
	}
	return scheme + "://" + host
}

func (s *Server) handleWGStatus(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard 模块未初始化")
		return
	}
	s.wgMgr.SyncLiveness(time.Now())

	cfg, _ := s.wgMgr.EnsureServerKeys()

	forceProbe := r.URL.Query().Get("probe") == "1"
	if s.netMgr != nil {
		if forceProbe || cfg.PrefixProbe.CheckedAt.IsZero() || !cfg.PrefixProbe.Passed {
			if _, updatedCfg, err := s.runWGProbe("", ""); err == nil {
				cfg = updatedCfg
			}
		} else if cfg.PrefixProbe.Passed && !cfg.PrefixProbe.IPv4EgressAvailable {
			// Backfill IPv4 egress capability automatically for configs upgraded from older versions.
			var hostIfaces []model.SystemInterface
			if scanned, err := s.netMgr.ScanSystemInterfaces(); err == nil {
				hostIfaces = s.filterHostInterfaces(scanned)
			}
			if v4Avail, v4Iface, v4OutIP := wg.DetectIPv4Egress(hostIfaces); v4Avail {
				if updatedCfg, err := s.store.UpdateWGConfig(func(c *model.WGConfig) error {
					c.PrefixProbe.IPv4EgressAvailable = true
					c.PrefixProbe.IPv4Interface = v4Iface
					c.PrefixProbe.IPv4OutIP = v4OutIP
					return nil
				}); err == nil {
					cfg = updatedCfg
				}
			}
		}
	}

	runtimeSt := s.wgMgr.Status()
	hints := s.detectWGNetworkHints()
	poolStats := s.wgStaticPoolStats(cfg)

	cfg.ServerPrivateKey = ""
	for i := range cfg.Peers {
		cfg.Peers[i].PrivateKey = ""
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"runtime":               runtimeSt,
		"config":                cfg,
		"panel_base_url":        s.detectPanelBaseURL(r, cfg),
		"network_hints":         hints,
		"static_pool_stats":     poolStats,
		"offline_uninstall_cmd": wg.OfflineClientUninstallCommand(),
	})
}

func (s *Server) runWGProbe(prefix, iface string) (model.WGPrefixProbe, model.WGConfig, error) {
	prefix = strings.TrimSpace(prefix)
	iface = strings.TrimSpace(iface)

	var hostIfaces []model.SystemInterface
	if s.netMgr != nil {
		if scanned, err := s.netMgr.ScanSystemInterfaces(); err == nil {
			hostIfaces = s.filterHostInterfaces(scanned)
		}
	}

	if prefix == "" || iface == "" {
		for _, nic := range hostIfaces {
			if iface != "" && nic.Name != iface {
				continue
			}
			for _, p := range nic.Prefixes {
				if parsed, err := netip.ParsePrefix(p); err == nil && parsed.Addr().Is6() && parsed.Addr().IsGlobalUnicast() && !parsed.Addr().IsPrivate() && parsed.Bits() < 128 {
					if prefix == "" {
						prefix = parsed.Masked().String()
					}
					if iface == "" {
						iface = nic.Name
					}
					break
				}
			}
			if prefix != "" && iface != "" {
				break
			}
		}
	}
	// If no < /128 prefix was found, still pick the first host NIC that has public IPv6 addresses
	// so discrete static IPv6 pool or single-IPv6 NAT6 detection can run.
	if iface == "" {
		for _, nic := range hostIfaces {
			for _, raw := range nic.IPv6Addrs {
				ipStr := strings.TrimSpace(strings.Split(raw, "/")[0])
				if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is6() && addr.IsGlobalUnicast() && !addr.IsPrivate() {
					iface = nic.Name
					break
				}
			}
			if iface != "" {
				break
			}
		}
	}

	var gateways map[string]string
	var exclude []string
	if s.netMgr != nil {
		gateways, _, exclude = s.protectedIPSets()
	}

	probe := s.wgMgr.ProbePrefixPermission(prefix, iface, exclude)

	// Fallback 1: if full /64 prefix permission is unavailable, check whether the host has
	// multiple discrete static public IPv6 addresses (reserving 1 default IPv6 for the host).
	if !probe.Passed && iface != "" {
		curCfg := s.store.WGConfig()
		candidates, attached := s.collectHostStaticIPv6Candidates(iface, hostIfaces, curCfg)
		staticProbe := s.wgMgr.ProbeStaticIPv6Pool(iface, candidates, attached, curCfg.PrefixProbe.ReservedHostIPv6, gateways)
		if staticProbe.Passed {
			if staticProbe.Prefix == "" && prefix != "" {
				staticProbe.Prefix = prefix
			}
			probe = staticProbe
		} else if len(candidates) >= 2 {
			// Host had >=2 static IPv6s but connectivity check failed; surface that specific error.
			probe = staticProbe
		} else if len(candidates) == 1 {
			// Fallback 2: host has only 1 public IPv6 -> allow shared NAT66 IPv6 egress-only mode.
			nat6Probe := s.wgMgr.ProbeSingleIPv6Egress(iface, candidates, gateways)
			if nat6Probe.Passed {
				if nat6Probe.Prefix == "" && prefix != "" {
					nat6Probe.Prefix = prefix
				}
				probe = nat6Probe
			}
		}
	}

	// Always detect host IPv4 egress capability (for pure-IPv6 peers needing IPv4 egress).
	v4Avail, v4Iface, v4OutIP := wg.DetectIPv4Egress(hostIfaces)
	probe.IPv4EgressAvailable = v4Avail
	probe.IPv4Interface = v4Iface
	probe.IPv4OutIP = v4OutIP
	if !probe.Passed && v4Avail {
		probe.Passed = true
		if probe.Interface == "" {
			probe.Interface = v4Iface
		}
		probe.Message = fmt.Sprintf("检测通过（仅 IPv4 共享出口模式）：将通过 %s (%s) 提供共享 IPv4 出口 (NAT4)", v4OutIP, v4Iface)
	} else if probe.Passed && v4Avail {
		probe.Message += fmt.Sprintf(" · 同时支持 IPv4 共享出口 (%s)", v4OutIP)
	}

	// Compute default PUBLIC IPv4 endpoint OUTSIDE the Store write lock (never auto-fill private NAT IPv4!).
	var detectedEndpoint string
	if probe.Passed {
		hints := s.detectWGNetworkHints()
		if hints.PublicIPv4 != "" {
			detectedEndpoint = hints.PublicIPv4
		}
	}

	cfg, err := s.store.UpdateWGConfig(func(c *model.WGConfig) error {
		c.PrefixProbe = probe
		if probe.Passed {
			if probe.Prefix != "" && (c.ParentCIDR == "" || c.ParentCIDR != probe.Prefix) {
				c.ParentCIDR = probe.Prefix
			}
			if probe.Interface != "" && (c.ParentInterface == "" || c.ParentInterface != probe.Interface) {
				c.ParentInterface = probe.Interface
			}
			if probe.Mode == "static_pool" || probe.Mode == "nat6" || probe.Mode == "" {
				c.EnrollDefaultPrefix = 128
			}
			if c.Endpoint == "" && detectedEndpoint != "" {
				c.Endpoint = detectedEndpoint
			}
		} else {
			c.Enabled = false
			c.EnrollEnabled = false
		}
		return nil
	})
	if err != nil {
		return probe, model.WGConfig{}, err
	}
	if !probe.Passed {
		_ = s.wgMgr.Apply()
	}
	return probe, cfg, nil
}

func (s *Server) handleWGProbe(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard 模块未初始化")
		return
	}
	var req struct {
		Prefix    string `json:"prefix"`
		Interface string `json:"interface"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	probe, cfg, err := s.runWGProbe(req.Prefix, req.Interface)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	poolStats := s.wgStaticPoolStats(cfg)
	cfg.ServerPrivateKey = ""
	writeJSON(w, http.StatusOK, map[string]any{
		"probe":             probe,
		"config":            cfg,
		"static_pool_stats": poolStats,
	})
}

func (s *Server) handleWGUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard 模块未初始化")
		return
	}
	var req struct {
		Enabled                     bool                 `json:"enabled"`
		Interface                   string               `json:"interface"`
		ListenPort                  int                  `json:"listen_port"`
		ExternalPort                *int                 `json:"external_port,omitempty"`
		Endpoint                    string               `json:"endpoint"`
		PanelBaseURL                string               `json:"panel_base_url"`
		ParentCIDR                  string               `json:"parent_cidr"`
		ParentInterface             string               `json:"parent_interface"`
		MTU                         int                  `json:"mtu"`
		StaleDays                   int                  `json:"stale_days"`
		TrafficResetDay             *int                 `json:"traffic_reset_day,omitempty"`
		EnrollEnabled               bool                 `json:"enroll_enabled"`
		EnrollSecret                *string              `json:"enroll_secret,omitempty"`
		RotateEnrollSecret          bool                 `json:"rotate_enroll_secret"`
		EnrollDefaultPrefix         int                  `json:"enroll_default_prefix"`
		EnrollDefaultPriority       model.WGPriorityMode `json:"enroll_default_priority"`
		EnrollMaxPeers              int                  `json:"enroll_max_peers"`
		EnrollDefaultTrafficLimitGB *float64             `json:"enroll_default_traffic_limit_gb,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	if _, err := s.wgMgr.EnsureServerKeys(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	updated, err := s.store.UpdateWGConfig(func(c *model.WGConfig) error {
		if (req.Enabled || req.EnrollEnabled) && !c.PrefixProbe.Passed {
			return errors.New("未通过完整 IPv6 网段权限检测，无法开启 IPv6 WireGuard 分发")
		}
		if iface := strings.TrimSpace(req.Interface); iface != "" {
			if len(iface) > 15 || strings.ContainsAny(iface, " \t\n/\\;") {
				return errors.New("无效的 WireGuard 网卡名（最多 15 字符）")
			}
			c.Interface = iface
		}
		if req.ListenPort >= 1 && req.ListenPort <= 65535 {
			c.ListenPort = req.ListenPort
		}
		if req.ExternalPort != nil {
			ep := *req.ExternalPort
			if ep < 0 || ep > 65535 {
				return errors.New("无效的 UDP 外部端口（范围 1-65535，留空或 0 表示不启用）")
			}
			c.ExternalPort = ep
		}
		c.Endpoint = strings.TrimSpace(req.Endpoint)
		c.PanelBaseURL = strings.TrimRight(strings.TrimSpace(req.PanelBaseURL), "/")
		if cidr := strings.TrimSpace(req.ParentCIDR); cidr != "" {
			p, err := netip.ParsePrefix(cidr)
			if err != nil || !p.Addr().Is6() || p.Bits() >= 128 {
				return errors.New("无效的父 IPv6 网段（需为小于 /128 的网段如 /64）")
			}
			norm := p.Masked().String()
			if c.PrefixProbe.Prefix != "" && norm != c.PrefixProbe.Prefix {
				c.PrefixProbe.Passed = false
				c.PrefixProbe.Message = "父网段已变更，请重新检测完整 IPv6 权限"
				if req.Enabled || req.EnrollEnabled {
					return errors.New("父网段已变更，请先对新网段执行「检测 /64 完整权限」")
				}
			}
			c.ParentCIDR = norm
		}
		if pi := strings.TrimSpace(req.ParentInterface); pi != "" {
			c.ParentInterface = pi
		}
		if req.MTU >= 1280 && req.MTU <= 1500 {
			c.MTU = req.MTU
		}
		if req.StaleDays >= 0 && req.StaleDays <= 365 {
			c.StaleDays = req.StaleDays
		}
		if req.TrafficResetDay != nil {
			day := *req.TrafficResetDay
			if day < 0 || day > 31 {
				return errors.New("无效的流量重置日（范围 1-31，留空或 0 表示不自动重置）")
			}
			c.TrafficResetDay = day
		}
		c.Enabled = req.Enabled
		c.EnrollEnabled = req.EnrollEnabled && req.Enabled
		if req.EnrollDefaultPrefix >= 65 && req.EnrollDefaultPrefix <= 128 {
			c.EnrollDefaultPrefix = req.EnrollDefaultPrefix
		}
		if c.PrefixProbe.Mode == "static_pool" {
			c.EnrollDefaultPrefix = 128
		}
		if isValidWGPriority(req.EnrollDefaultPriority) {
			c.EnrollDefaultPriority = req.EnrollDefaultPriority
		}
		if req.EnrollMaxPeers >= 1 && req.EnrollMaxPeers <= 1000 {
			c.EnrollMaxPeers = req.EnrollMaxPeers
		}
		if req.EnrollDefaultTrafficLimitGB != nil {
			if _, err := wg.GBToBytes(*req.EnrollDefaultTrafficLimitGB); err != nil {
				return err
			}
			if *req.EnrollDefaultTrafficLimitGB <= 0 {
				c.EnrollDefaultTrafficLimitGB = 0
			} else {
				c.EnrollDefaultTrafficLimitGB = *req.EnrollDefaultTrafficLimitGB
			}
		}
		if req.RotateEnrollSecret {
			sec, err := auth.GenerateSecret(24)
			if err != nil {
				return err
			}
			c.EnrollSecret = sec
		} else if req.EnrollSecret != nil {
			customSec := strings.TrimSpace(*req.EnrollSecret)
			if customSec != "" {
				if len(customSec) < 12 || strings.ContainsAny(customSec, " \t\r\n\"'&?#/\\") {
					return errors.New("自定义自动发现密钥至少需要 12 位，且不能包含空格或 URL 特殊字符")
				}
				c.EnrollSecret = customSec
			}
		}
		if c.EnrollEnabled && c.EnrollSecret == "" {
			sec, err := auth.GenerateSecret(24)
			if err != nil {
				return err
			}
			c.EnrollSecret = sec
		}
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	applyErr := s.wgMgr.Apply()
	if s.engMgr != nil {
		_ = s.engMgr.ApplyAll()
	}

	var warnings []string
	if wg.IsPrivateOrNATIPv4(updated.Endpoint) {
		warnings = append(warnings, fmt.Sprintf("公网连接入口 %s 为内网/NAT IPv4，公网对端无法直连；请改为「NAT公网IP:外部映射端口」、留空走自动协商，或改填本机 [主IPv6]", updated.Endpoint))
	}
	if applyErr != nil {
		warnings = append(warnings, applyErr.Error())
	}

	updated.ServerPrivateKey = ""
	resp := map[string]any{"ok": true, "config": updated}
	if len(warnings) > 0 {
		resp["apply_warning"] = strings.Join(warnings, " | ")
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWGCreatePeer(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard 模块未初始化")
		return
	}
	var req struct {
		Name           string               `json:"name"`
		DistMode       model.WGDistMode     `json:"dist_mode,omitempty"` // auto (default), ipv6_public, ipv6_nat, ipv4_nat
		PrefixLen      int                  `json:"prefix_len"`
		Priority       model.WGPriorityMode `json:"priority"`
		ConnectMode    model.WGConnectMode  `json:"connect_mode"`  // auto (default), forward, reverse
		PeerEndpoint   string               `json:"peer_endpoint"` // required for manual reverse mode
		PeerPort       int                  `json:"peer_port"`     // default 51820
		TrafficLimitGB float64              `json:"traffic_limit_gb,omitempty"`
		CustomCIDR     string               `json:"custom_cidr,omitempty"`
		Remark         string               `json:"remark,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	cfg, err := s.wgMgr.EnsureServerKeys()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !cfg.PrefixProbe.Passed {
		writeError(w, http.StatusForbidden, "未通过网络权限检测，请先点击「检测网络权限」")
		return
	}

	distMode, withNAT4, err := resolvePeerDistMode(cfg, req.DistMode, nil, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if distMode == model.WGDistIPv6Public && cfg.PrefixProbe.Mode != "static_pool" && cfg.ParentCIDR == "" {
		writeError(w, http.StatusBadRequest, "请先检测并配置父 IPv6 网段")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = fmt.Sprintf("peer-%d", len(cfg.Peers)+1)
	}
	prio := req.Priority
	if prio == "" {
		prio = model.WGPriorityAuto
	}
	if !isValidWGPriority(prio) {
		writeError(w, http.StatusBadRequest, "无效的 IPv6 优先度模式")
		return
	}
	connMode := req.ConnectMode
	if connMode == "" {
		connMode = model.WGConnectAuto
	}
	if !isValidWGConnectMode(connMode) {
		writeError(w, http.StatusBadRequest, "无效的连接方向模式")
		return
	}
	peerPort := req.PeerPort
	if peerPort <= 0 || peerPort > 65535 {
		peerPort = 51820
	}
	trafficLimitBytes, err := wg.GBToBytes(req.TrafficLimitGB)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	peerEp := strings.TrimSpace(req.PeerEndpoint)
	if connMode == model.WGConnectReverse {
		if peerEp == "" {
			writeError(w, http.StatusBadRequest, "反向连接模式下必须填写对端公网 IPv4:UDP端口（例如 1.2.3.4:51820）")
			return
		}
		// Extract explicit port if user typed host:port
		if idx := strings.LastIndex(peerEp, ":"); idx > 0 && strings.Count(peerEp, ":") == 1 {
			if p, err := strconv.Atoi(strings.TrimSpace(peerEp[idx+1:])); err == nil && p >= 1 && p <= 65535 {
				peerPort = p
			}
		}
		peerEp = wg.FormatEndpoint(peerEp, peerPort)
	}

	prefixLen := req.PrefixLen
	if prefixLen == 0 {
		prefixLen = 128
	}

	assignedCIDR, clientIP, err := s.wgAllocateForPeerMode(cfg, distMode, prefixLen, strings.TrimSpace(req.CustomCIDR))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var nat4CIDR string
	if withNAT4 {
		nat4CIDR, _, err = wg.AllocateNAT4IP(cfg.Peers)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	privKey, pubKey, err := wg.GenerateKeyPair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	psk, err := wg.GeneratePresharedKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	negVia := ""
	if connMode == model.WGConnectReverse {
		negVia = "reverse_ipv4"
	}

	peer, err := s.store.AddWGPeer(model.WGPeer{
		Name:              name,
		Enabled:           true,
		Status:            "active",
		DistMode:          distMode,
		AssignedCIDR:      assignedCIDR,
		NAT4CIDR:          nat4CIDR,
		ClientIP:          clientIP,
		Priority:          prio,
		ConnectMode:       connMode,
		NegotiatedVia:     negVia,
		PeerEndpoint:      peerEp,
		PeerPort:          peerPort,
		PublicKey:         pubKey,
		PrivateKey:        privKey,
		PresharedKey:      psk,
		TrafficLimitBytes: trafficLimitBytes,
		Remark:            strings.TrimSpace(req.Remark),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if !cfg.Enabled {
		_, _ = s.store.UpdateWGConfig(func(c *model.WGConfig) error {
			c.Enabled = true
			return nil
		})
	}

	applyErr := s.wgMgr.Apply()
	if s.engMgr != nil {
		_ = s.engMgr.ApplyAll()
	}

	freshCfg := s.store.WGConfig()
	clientConf, _ := wg.BuildClientConfig(freshCfg, peer, "")
	baseURL := s.detectPanelBaseURL(r, freshCfg)
	peerSafe := peer
	peerSafe.PrivateKey = ""
	resp := map[string]any{
		"peer":          peerSafe,
		"client_config": clientConf,
		"install_cmd":   fmt.Sprintf("curl -fsSL %q | sudo bash", baseURL+"/api/wg/script/"+peer.DownloadToken),
		"uninstall_cmd": fmt.Sprintf("curl -fsSL %s/u/%s | sudo bash", baseURL, peer.DownloadToken),
	}
	if applyErr != nil {
		resp["apply_warning"] = applyErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWGUpdatePeer(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard 模块未初始化")
		return
	}
	id := r.PathValue("id")
	var req struct {
		Name           *string               `json:"name,omitempty"`
		Enabled        *bool                 `json:"enabled,omitempty"`
		Priority       *model.WGPriorityMode `json:"priority,omitempty"`
		ConnectMode    *model.WGConnectMode  `json:"connect_mode,omitempty"`
		PeerEndpoint   *string               `json:"peer_endpoint,omitempty"`
		PeerPort       *int                  `json:"peer_port,omitempty"`
		TrafficLimitGB *float64              `json:"traffic_limit_gb,omitempty"`
		ResetTraffic   bool                  `json:"reset_traffic,omitempty"`
		Remark         *string               `json:"remark,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	updated, err := s.store.UpdateWGPeer(id, func(p *model.WGPeer) error {
		if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
			p.Name = strings.TrimSpace(*req.Name)
		}
		if req.Remark != nil {
			p.Remark = strings.TrimSpace(*req.Remark)
		}
		if req.Priority != nil {
			if !isValidWGPriority(*req.Priority) {
				return errors.New("无效的 IPv6 优先度模式")
			}
			p.Priority = *req.Priority
		}
		if req.ConnectMode != nil {
			if !isValidWGConnectMode(*req.ConnectMode) {
				return errors.New("无效的连接方向模式")
			}
			p.ConnectMode = *req.ConnectMode
		}
		if req.PeerPort != nil && *req.PeerPort >= 1 && *req.PeerPort <= 65535 {
			p.PeerPort = *req.PeerPort
		}
		if req.PeerEndpoint != nil {
			ep := strings.TrimSpace(*req.PeerEndpoint)
			if ep != "" {
				port := p.PeerPort
				if port <= 0 {
					port = 51820
				}
				p.PeerEndpoint = wg.FormatEndpoint(ep, port)
			} else {
				p.PeerEndpoint = ""
			}
		}
		if req.ResetTraffic {
			p.TrafficUsedRx = 0
			p.TrafficUsedTx = 0
		}
		if req.TrafficLimitGB != nil {
			limitBytes, err := wg.GBToBytes(*req.TrafficLimitGB)
			if err != nil {
				return err
			}
			p.TrafficLimitBytes = limitBytes
		}
		if req.Enabled != nil {
			if *req.Enabled {
				if p.TrafficLimitBytes > 0 && (p.TrafficUsedRx+p.TrafficUsedTx) >= p.TrafficLimitBytes {
					return errors.New("该节点已达流量上限，请先提高流量限制、留空取消限制或勾选「重置已用流量」后再启用")
				}
				p.Enabled = true
				p.Status = "active"
				p.ExpiredAt = time.Time{}
				p.LastHandshakeAt = time.Now().UTC()
			} else {
				p.Enabled = false
				p.Status = "disabled"
			}
		} else if p.Enabled && p.Status == "active" && p.TrafficLimitBytes > 0 && (p.TrafficUsedRx+p.TrafficUsedTx) >= p.TrafficLimitBytes {
			p.Enabled = false
			p.Status = "quota_exceeded"
			p.ExpiredAt = time.Now().UTC()
		}
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "节点不存在")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	applyErr := s.wgMgr.Apply()
	updated.PrivateKey = ""
	resp := map[string]any{"peer": updated}
	if applyErr != nil {
		resp["apply_warning"] = applyErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWGDeletePeer(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard 模块未初始化")
		return
	}
	id := r.PathValue("id")
	if _, err := s.store.DeleteWGPeer(id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "节点不存在")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applyErr := s.wgMgr.Apply()
	resp := map[string]any{"ok": true}
	if applyErr != nil {
		resp["apply_warning"] = applyErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWGPruneExpired(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard 模块未初始化")
		return
	}
	removed, err := s.store.PruneExpiredWGPeers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(removed) > 0 {
		_ = s.wgMgr.Apply()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed_count": len(removed)})
}

func (s *Server) handleWGPeerConfig(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard 模块未初始化")
		return
	}
	id := r.PathValue("id")
	cfg := s.store.WGConfig()
	var target *model.WGPeer
	for i := range cfg.Peers {
		if cfg.Peers[i].ID == id {
			cp := cfg.Peers[i]
			target = &cp
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "节点不存在")
		return
	}

	clientConf, err := wg.BuildClientConfig(cfg, *target, "")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	installScript, _ := wg.BuildPeerInstallScript(cfg, *target)
	baseURL := s.detectPanelBaseURL(r, cfg)

	onlineCmd := ""
	uninstallCmd := ""
	if target.DownloadToken != "" {
		if target.PrivateKey != "" {
			onlineCmd = fmt.Sprintf("curl -fsSL %q | sudo bash", baseURL+"/api/wg/script/"+target.DownloadToken)
		}
		uninstallCmd = fmt.Sprintf("curl -fsSL %s/u/%s | sudo bash", baseURL, target.DownloadToken)
	} else if cfg.EnrollEnabled && cfg.EnrollSecret != "" {
		uninstallCmd = fmt.Sprintf("curl -fsSL %s/u/%s | sudo bash", baseURL, cfg.EnrollSecret)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"peer_name":             target.Name,
		"assigned_cidr":         target.AssignedCIDR,
		"priority":              target.Priority,
		"connect_mode":          target.ConnectMode,
		"negotiated_via":        target.NegotiatedVia,
		"auto_enrolled":         target.AutoEnrolled,
		"traffic_limit_bytes":   target.TrafficLimitBytes,
		"client_config":         clientConf,
		"install_script":        installScript,
		"online_cmd":            onlineCmd,
		"uninstall_cmd":         uninstallCmd,
		"offline_uninstall_cmd": wg.OfflineClientUninstallCommand(),
	})
}

// handleWGShortUninstall serves the client uninstall script on the short path `GET /u/{token}`.
// Accepts either a per-peer DownloadToken or the global EnrollSecret (when EnrollEnabled).
func (s *Server) handleWGShortUninstall(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		http.Error(w, "WireGuard unavailable", http.StatusServiceUnavailable)
		return
	}
	clientIP := auth.ClientIP(r)
	if allowed, retry := s.wgLimiter.Check(clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Error(w, "too many invalid requests", http.StatusTooManyRequests)
		return
	}

	token := strings.TrimSpace(r.PathValue("token"))
	cfg := s.store.WGConfig()
	isGlobal, matchedPeer := matchTokenOrEnroll(cfg, token)
	if !isGlobal && matchedPeer == nil {
		s.wgLimiter.RecordFailure(clientIP)
		http.Error(w, "uninstall script unavailable", http.StatusNotFound)
		return
	}

	baseURL := s.detectPanelBaseURL(r, cfg)
	script := wg.BuildClientUninstallScript(baseURL, token)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

// matchTokenOrEnroll checks whether token matches either the global EnrollSecret (when EnrollEnabled)
// or a specific peer's DownloadToken.
func matchTokenOrEnroll(cfg model.WGConfig, token string) (isGlobalEnroll bool, matchedPeer *model.WGPeer) {
	if token == "" {
		return false, nil
	}
	if cfg.EnrollEnabled && cfg.EnrollSecret != "" &&
		subtle.ConstantTimeCompare([]byte(token), []byte(cfg.EnrollSecret)) == 1 {
		return true, nil
	}
	for i := range cfg.Peers {
		p := &cfg.Peers[i]
		if p.DownloadToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(p.DownloadToken)) == 1 {
			cp := *p
			return false, &cp
		}
	}
	return false, nil
}

// handleWGPeerScript serves either:
// - `?action=uninstall`: client uninstall + server sync cleanup script
// - `connect_mode == "auto"`: 3-stage auto-negotiation bootstrap script
// - `connect_mode == "forward" / "reverse"`: direct install script
func (s *Server) handleWGPeerScript(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		http.Error(w, "WireGuard unavailable", http.StatusServiceUnavailable)
		return
	}
	clientIP := auth.ClientIP(r)
	if allowed, retry := s.wgLimiter.Check(clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Error(w, "too many invalid requests", http.StatusTooManyRequests)
		return
	}

	token := strings.TrimSpace(r.PathValue("token"))
	cfg := s.store.WGConfig()
	_, matched := matchTokenOrEnroll(cfg, token)
	if matched == nil {
		s.wgLimiter.RecordFailure(clientIP)
		http.Error(w, "peer script unavailable", http.StatusNotFound)
		return
	}

	baseURL := s.detectPanelBaseURL(r, cfg)
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("action")), "uninstall") {
		script := wg.BuildClientUninstallScript(baseURL, token)
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(script))
		return
	}

	if !cfg.Enabled || !cfg.PrefixProbe.Passed || !matched.Enabled || matched.Status != "active" || matched.PrivateKey == "" {
		s.wgLimiter.RecordFailure(clientIP)
		http.Error(w, "peer script unavailable or expired", http.StatusNotFound)
		return
	}

	var script string
	var err error
	if matched.ConnectMode == "" || matched.ConnectMode == model.WGConnectAuto {
		bits := 128
		if pref, perr := netip.ParsePrefix(matched.AssignedCIDR); perr == nil {
			bits = pref.Bits()
		}
		port := matched.PeerPort
		if port <= 0 {
			port = 51820
		}
		limitGB := float64(matched.TrafficLimitBytes) / float64(1024*1024*1024)
		script = wg.BuildEnrollBootstrapScript(baseURL, matched.DownloadToken, matched.Name, matched.Priority, bits, model.WGConnectAuto, port, limitGB, matched.PrivateKey)
	} else {
		script, err = wg.BuildPeerInstallScript(cfg, *matched)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

// handleWGEnrollScript serves the 3-stage auto-negotiation bootstrap script or `?action=uninstall` script.
func (s *Server) handleWGEnrollScript(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		http.Error(w, "WireGuard unavailable", http.StatusServiceUnavailable)
		return
	}
	clientIP := auth.ClientIP(r)
	if allowed, retry := s.wgLimiter.Check(clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Error(w, "too many invalid requests", http.StatusTooManyRequests)
		return
	}

	cfg := s.store.WGConfig()
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	isGlobal, matchedPeer := matchTokenOrEnroll(cfg, token)
	if !isGlobal && matchedPeer == nil {
		s.wgLimiter.RecordFailure(clientIP)
		log.Printf("[wg] rejected enroll script fetch from ip=%s", clientIP)
		http.Error(w, "主动获取入口未开启或密钥错误", http.StatusForbidden)
		return
	}

	baseURL := s.detectPanelBaseURL(r, cfg)
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("action")), "uninstall") {
		script := wg.BuildClientUninstallScript(baseURL, token)
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(script))
		return
	}

	if !cfg.Enabled || !cfg.PrefixProbe.Passed {
		http.Error(w, "WireGuard 分发未启用或未通过 /64 权限检测", http.StatusForbidden)
		return
	}

	name := strings.TrimSpace(r.URL.Query().Get("name"))
	prio := model.WGPriorityMode(strings.TrimSpace(r.URL.Query().Get("priority")))
	if !isValidWGPriority(prio) {
		prio = cfg.EnrollDefaultPriority
	}
	prefixLen := cfg.EnrollDefaultPrefix
	if rawPref := strings.TrimSpace(r.URL.Query().Get("prefix")); rawPref != "" {
		if n, err := strconv.Atoi(rawPref); err == nil && n >= 65 && n <= 128 {
			prefixLen = n
		}
	}
	connMode := model.WGConnectMode(strings.TrimSpace(r.URL.Query().Get("mode")))
	if !isValidWGConnectMode(connMode) {
		connMode = model.WGConnectAuto
	}
	peerPort := 51820
	if rawPort := strings.TrimSpace(r.URL.Query().Get("peer_port")); rawPort != "" {
		if n, err := strconv.Atoi(rawPort); err == nil && n >= 1 && n <= 65535 {
			peerPort = n
		}
	}
	trafficLimitGB := cfg.EnrollDefaultTrafficLimitGB
	if rawTraffic := strings.TrimSpace(r.URL.Query().Get("traffic_limit_gb")); rawTraffic != "" {
		if v, err := strconv.ParseFloat(rawTraffic, 64); err == nil && v > 0 {
			if _, bErr := wg.GBToBytes(v); bErr == nil && (trafficLimitGB <= 0 || v < trafficLimitGB) {
				trafficLimitGB = v
			}
		}
	}

	fixedPriv := ""
	if matchedPeer != nil {
		fixedPriv = matchedPeer.PrivateKey
		if name == "" {
			name = matchedPeer.Name
		}
	}

	script := wg.BuildEnrollBootstrapScript(baseURL, token, name, prio, prefixLen, connMode, peerPort, trafficLimitGB, fixedPriv)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

func (s *Server) buildNegotiateKVResponse(cfg model.WGConfig, peer model.WGPeer, hints wgNetworkHints) string {
	pref, _ := netip.ParsePrefix(peer.AssignedCIDR)
	clientIP := peer.ClientIP
	if clientIP == "" && pref.IsValid() {
		clientIP = pref.Addr().String()
	}
	addrWithMask := fmt.Sprintf("%s/%d", clientIP, pref.Bits())

	// Determine reachable server IPv4 endpoint (either explicit public/NAT-mapped IPv4/domain or NIC public IPv4)
	serverV4Ep := ""
	serverV6Ep := ""
	serverV6Host := ""

	epRaw := strings.TrimSpace(cfg.Endpoint)
	if epRaw != "" {
		// Check if user configured an IPv6 endpoint explicitly
		trimmedHost := strings.Trim(strings.Split(epRaw, "]")[0], "[")
		if a, err := netip.ParseAddr(epRaw); err == nil && a.Unmap().Is6() {
			serverV6Host = a.Unmap().String()
			serverV6Ep = wg.FormatEndpoint(epRaw, cfg.ListenPort)
		} else if strings.HasPrefix(epRaw, "[") {
			if a, err := netip.ParseAddr(trimmedHost); err == nil && a.Unmap().Is6() {
				serverV6Host = a.Unmap().String()
				serverV6Ep = wg.FormatEndpoint(epRaw, cfg.ListenPort)
			}
		} else if !wg.IsPrivateOrNATIPv4(epRaw) {
			serverV4Ep = wg.FormatEndpoint(epRaw, cfg.ListenPort)
		}
	}
	if serverV4Ep == "" && hints.PublicIPv4 != "" {
		serverV4Ep = wg.FormatEndpoint(hints.PublicIPv4, cfg.ListenPort)
	}
	if serverV6Ep == "" && hints.PrimaryIPv6 != "" {
		serverV6Host = hints.PrimaryIPv6
		serverV6Ep = wg.FormatEndpoint(hints.PrimaryIPv6, cfg.ListenPort)
	}

	serverV4ExtEp := ""
	serverV6ExtEp := ""
	if cfg.ExternalPort >= 1 && cfg.ExternalPort <= 65535 && cfg.ExternalPort != cfg.ListenPort {
		v4Host := ""
		if serverV4Ep != "" {
			if h, _, err := net.SplitHostPort(serverV4Ep); err == nil {
				v4Host = h
			}
		}
		if v4Host == "" && hints.HasOutboundIP4 && s.netMgr != nil {
			v4Host = detectServerPublicIPv4Cached()
		}
		if v4Host != "" {
			serverV4ExtEp = wg.FormatEndpoint(v4Host, cfg.ExternalPort)
			if serverV4Ep == "" {
				serverV4Ep = wg.FormatEndpoint(v4Host, cfg.ListenPort)
			}
		}
		if serverV6Host != "" {
			serverV6ExtEp = wg.FormatEndpoint(serverV6Host, cfg.ExternalPort)
		}
	}

	mtu := cfg.MTU
	if mtu < 1280 || mtu > 1500 {
		mtu = 1420
	}
	prio := peer.Priority
	if prio == "" {
		prio = model.WGPriorityAuto
	}
	connMode := peer.ConnectMode
	if connMode == "" {
		connMode = model.WGConnectAuto
	}

	return fmt.Sprintf(
		"ASSIGNED_CIDR=%s\nADDR_WITH_MASK=%s\nDIST_MODE=%s\nNAT4_CIDR=%s\nSERVER_PUBKEY=%s\nPSK=%s\nMTU=%d\nPRIORITY=%s\nSERVER_V4_EP=%s\nSERVER_V4_EXT_EP=%s\nSERVER_V6_EP=%s\nSERVER_V6_EXT_EP=%s\nSERVER_V6_HOST=%s\nSERVER_IS_NAT_V4=%t\nSERVER_HAS_OUT_V4=%t\nCONNECT_MODE=%s\n",
		peer.AssignedCIDR,
		addrWithMask,
		string(wg.EffectiveDistMode(peer)),
		strings.TrimSpace(peer.NAT4CIDR),
		cfg.ServerPublicKey,
		peer.PresharedKey,
		mtu,
		string(prio),
		serverV4Ep,
		serverV4ExtEp,
		serverV6Ep,
		serverV6ExtEp,
		serverV6Host,
		hints.IsNATIPv4,
		hints.HasOutboundIP4,
		string(connMode),
	)
}

// handleWGEnrollApply registers (or re-enrolls) a peer and returns either key-value negotiation
// parameters (`format == "negotiate"`) or a rendered client `wg-v6.conf`.
func (s *Server) handleWGEnrollApply(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		http.Error(w, "WireGuard unavailable", http.StatusServiceUnavailable)
		return
	}
	clientIP := auth.ClientIP(r)
	if allowed, retry := s.wgLimiter.Check(clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Error(w, "too many invalid requests", http.StatusTooManyRequests)
		return
	}

	var req struct {
		Token          string               `json:"token"`
		Name           string               `json:"name"`
		PublicKey      string               `json:"public_key"`
		DistMode       model.WGDistMode     `json:"dist_mode,omitempty"`
		HasIPv4        *bool                `json:"has_ipv4,omitempty"`
		HasIPv6        *bool                `json:"has_ipv6,omitempty"`
		Priority       model.WGPriorityMode `json:"priority"`
		PrefixLen      int                  `json:"prefix_len"`
		ConnectMode    model.WGConnectMode  `json:"connect_mode"`
		PeerPort       int                  `json:"peer_port"`
		TrafficLimitGB float64              `json:"traffic_limit_gb,omitempty"`
		Format         string               `json:"format"` // "negotiate" or default (wg.conf)
	}
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, "invalid json payload", http.StatusBadRequest)
		return
	}

	cfg := s.store.WGConfig()
	isGlobal, matchedPeer := matchTokenOrEnroll(cfg, strings.TrimSpace(req.Token))
	if !cfg.Enabled || !cfg.PrefixProbe.Passed || (!isGlobal && matchedPeer == nil) {
		s.wgLimiter.RecordFailure(clientIP)
		log.Printf("[wg] rejected enroll POST from ip=%s", clientIP)
		http.Error(w, "主动获取入口未开启或密钥错误", http.StatusForbidden)
		return
	}

	pubKey := strings.TrimSpace(req.PublicKey)
	if err := wg.ValidatePublicKey(pubKey); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	prio := req.Priority
	if !isValidWGPriority(prio) {
		prio = cfg.EnrollDefaultPriority
	}
	if prio == "" {
		prio = model.WGPriorityAuto
	}
	connMode := req.ConnectMode
	if !isValidWGConnectMode(connMode) {
		connMode = model.WGConnectAuto
	}
	peerPort := req.PeerPort
	if peerPort <= 0 || peerPort > 65535 {
		peerPort = 51820
	}

	hints := s.detectWGNetworkHints()

	// If authenticated by per-peer DownloadToken, strictly bind to that peer's public key
	if matchedPeer != nil {
		if matchedPeer.PublicKey != pubKey {
			http.Error(w, "公钥与预创建节点不匹配", http.StatusForbidden)
			return
		}
		if matchedPeer.Status == "quota_exceeded" || (matchedPeer.TrafficLimitBytes > 0 && (matchedPeer.TrafficUsedRx+matchedPeer.TrafficUsedTx) >= matchedPeer.TrafficLimitBytes) {
			http.Error(w, "该节点已达流量上限，请联系管理员重置或调整限额", http.StatusForbidden)
			return
		}
		updated, err := s.store.UpdateWGPeer(matchedPeer.ID, func(p *model.WGPeer) error {
			p.Enabled = true
			p.Status = "active"
			p.ExpiredAt = time.Time{}
			p.LastHandshakeAt = time.Now().UTC()
			if p.PeerPort <= 0 {
				p.PeerPort = peerPort
			}
			return nil
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = s.wgMgr.Apply()
		freshCfg := s.store.WGConfig()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if req.Format == "negotiate" {
			_, _ = w.Write([]byte(s.buildNegotiateKVResponse(freshCfg, updated, hints)))
		} else {
			conf, _ := wg.BuildClientConfig(freshCfg, updated, "<CLIENT_PRIVATE_KEY>")
			_, _ = w.Write([]byte(conf))
		}
		return
	}

	// Idempotent re-enroll if the same remote server (same public key) re-runs the script
	for _, existing := range cfg.Peers {
		if existing.PublicKey == pubKey {
			if existing.Status == "quota_exceeded" || (existing.TrafficLimitBytes > 0 && (existing.TrafficUsedRx+existing.TrafficUsedTx) >= existing.TrafficLimitBytes) {
				http.Error(w, "该节点已达流量上限，请联系管理员重置或调整限额", http.StatusForbidden)
				return
			}
			updated, err := s.store.UpdateWGPeer(existing.ID, func(p *model.WGPeer) error {
				if name := strings.TrimSpace(req.Name); name != "" {
					p.Name = name
				}
				p.Priority = prio
				p.ConnectMode = connMode
				p.PeerPort = peerPort
				p.Enabled = true
				p.Status = "active"
				p.ExpiredAt = time.Time{}
				p.LastHandshakeAt = time.Now().UTC()
				return nil
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = s.wgMgr.Apply()
			freshCfg := s.store.WGConfig()
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if req.Format == "negotiate" {
				_, _ = w.Write([]byte(s.buildNegotiateKVResponse(freshCfg, updated, hints)))
			} else {
				conf, _ := wg.BuildClientConfig(freshCfg, updated, "<CLIENT_PRIVATE_KEY>")
				_, _ = w.Write([]byte(conf))
			}
			return
		}
	}

	activeCount := 0
	for _, p := range cfg.Peers {
		if p.Enabled && p.Status == "active" {
			activeCount++
		}
	}
	if cfg.EnrollMaxPeers > 0 && activeCount >= cfg.EnrollMaxPeers {
		http.Error(w, fmt.Sprintf("已达到主动接入最大节点上限 (%d)", cfg.EnrollMaxPeers), http.StatusTooManyRequests)
		return
	}

	prefixLen := req.PrefixLen
	if prefixLen == 0 {
		prefixLen = cfg.EnrollDefaultPrefix
	}
	if prefixLen == 0 {
		prefixLen = 128
	}

	effectiveLimitGB := cfg.EnrollDefaultTrafficLimitGB
	if req.TrafficLimitGB > 0 {
		if _, err := wg.GBToBytes(req.TrafficLimitGB); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if effectiveLimitGB <= 0 || req.TrafficLimitGB < effectiveLimitGB {
			effectiveLimitGB = req.TrafficLimitGB
		}
	}
	trafficLimitBytes, err := wg.GBToBytes(effectiveLimitGB)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	distMode, withNAT4, err := resolvePeerDistMode(cfg, req.DistMode, req.HasIPv4, req.HasIPv6)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if distMode != model.WGDistIPv6Public || cfg.PrefixProbe.Mode == "static_pool" {
		prefixLen = 128
	}
	assignedCIDR, peerClientIP, err := s.wgAllocateForPeerMode(cfg, distMode, prefixLen, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var nat4CIDR string
	if withNAT4 {
		nat4CIDR, _, err = wg.AllocateNAT4IP(cfg.Peers)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	psk, err := wg.GeneratePresharedKey()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "auto-" + clientIP
	}

	peer, err := s.store.AddWGPeer(model.WGPeer{
		Name:              name,
		Enabled:           true,
		Status:            "active",
		DistMode:          distMode,
		AssignedCIDR:      assignedCIDR,
		NAT4CIDR:          nat4CIDR,
		ClientIP:          peerClientIP,
		Priority:          prio,
		ConnectMode:       connMode,
		PeerPort:          peerPort,
		PublicKey:         pubKey,
		PresharedKey:      psk,
		AutoEnrolled:      true,
		TrafficLimitBytes: trafficLimitBytes,
		Remark:            fmt.Sprintf("主动接入 (%s)", clientIP),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if err := s.wgMgr.Apply(); err != nil {
		log.Printf("[wg] enroll apply warning: %v", err)
	}
	log.Printf("[wg] auto-enrolled peer %q (%s) from ip=%s", peer.Name, peer.AssignedCIDR, clientIP)

	freshCfg := s.store.WGConfig()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if req.Format == "negotiate" {
		_, _ = w.Write([]byte(s.buildNegotiateKVResponse(freshCfg, peer, hints)))
		return
	}
	conf, err := wg.BuildClientConfig(freshCfg, peer, "<CLIENT_PRIVATE_KEY>")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write([]byte(conf))
}

// handleWGEnrollConfirm records which forward transport succeeded during auto-negotiation.
func (s *Server) handleWGEnrollConfirm(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		http.Error(w, "WireGuard unavailable", http.StatusServiceUnavailable)
		return
	}
	clientIP := auth.ClientIP(r)
	if allowed, retry := s.wgLimiter.Check(clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	var req struct {
		Token         string `json:"token"`
		PublicKey     string `json:"public_key"`
		NegotiatedVia string `json:"negotiated_via"`
	}
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cfg := s.store.WGConfig()
	isGlobal, matchedPeer := matchTokenOrEnroll(cfg, strings.TrimSpace(req.Token))
	if !isGlobal && matchedPeer == nil {
		s.wgLimiter.RecordFailure(clientIP)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	pubKey := strings.TrimSpace(req.PublicKey)
	via := strings.TrimSpace(req.NegotiatedVia)
	if via != "forward_ipv4" && via != "forward_ipv6" {
		http.Error(w, "invalid negotiated_via", http.StatusBadRequest)
		return
	}

	var targetID string
	for _, p := range cfg.Peers {
		if p.PublicKey == pubKey {
			if matchedPeer != nil && matchedPeer.ID != p.ID {
				continue
			}
			targetID = p.ID
			break
		}
	}
	if targetID == "" {
		http.Error(w, "peer not found", http.StatusNotFound)
		return
	}

	_, _ = s.store.UpdateWGPeer(targetID, func(p *model.WGPeer) error {
		p.NegotiatedVia = via
		p.PeerEndpoint = ""
		p.LastHandshakeAt = time.Now().UTC()
		return nil
	})
	_ = s.wgMgr.Apply()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "negotiated_via": via})
}

// handleWGEnrollReverse configures the server to actively initiate WireGuard handshake
// to the remote peer's public IPv4:port (Stage 3 fallback for outbound-only NAT IPv4 hosts).
func (s *Server) handleWGEnrollReverse(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		http.Error(w, "WireGuard unavailable", http.StatusServiceUnavailable)
		return
	}
	clientIP := auth.ClientIP(r)
	if allowed, retry := s.wgLimiter.Check(clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}

	var req struct {
		Token        string `json:"token"`
		PublicKey    string `json:"public_key"`
		PeerEndpoint string `json:"peer_endpoint"`
		PeerPort     int    `json:"peer_port"`
	}
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	cfg := s.store.WGConfig()
	isGlobal, matchedPeer := matchTokenOrEnroll(cfg, strings.TrimSpace(req.Token))
	if !cfg.Enabled || !cfg.PrefixProbe.Passed || (!isGlobal && matchedPeer == nil) {
		s.wgLimiter.RecordFailure(clientIP)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !wg.HasOutboundIPv4() {
		http.Error(w, "服务端无 IPv4 出站路由（纯 IPv6 机器），无法发起反向 IPv4 连接", http.StatusBadRequest)
		return
	}

	peerEp := strings.TrimSpace(req.PeerEndpoint)
	if peerEp == "" || wg.IsPrivateOrNATIPv4(peerEp) {
		http.Error(w, "对端地址不是有效的公网 IPv4，无法建立反向连接", http.StatusBadRequest)
		return
	}
	port := req.PeerPort
	if port <= 0 || port > 65535 {
		port = 51820
	}
	formattedEp := wg.FormatEndpoint(peerEp, port)
	pubKey := strings.TrimSpace(req.PublicKey)

	var targetID string
	for _, p := range cfg.Peers {
		if p.PublicKey == pubKey {
			if matchedPeer != nil && matchedPeer.ID != p.ID {
				continue
			}
			targetID = p.ID
			break
		}
	}
	if targetID == "" {
		http.Error(w, "peer not found", http.StatusNotFound)
		return
	}

	if _, err := s.store.UpdateWGPeer(targetID, func(p *model.WGPeer) error {
		p.PeerEndpoint = formattedEp
		p.PeerPort = port
		p.NegotiatedVia = "reverse_ipv4"
		p.Enabled = true
		p.Status = "active"
		p.LastHandshakeAt = time.Now().UTC()
		return nil
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if err := s.wgMgr.Apply(); err != nil {
		log.Printf("[wg] reverse apply warning: %v", err)
	}
	log.Printf("[wg] configured reverse WireGuard initiation for peer=%s -> endpoint=%s", targetID, formattedEp)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "peer_endpoint": formattedEp})
}

// handleWGUnenroll allows a remote peer running the uninstall script to cleanly remove itself
// from the server's WireGuard peers and NDP proxy table.
func (s *Server) handleWGUnenroll(w http.ResponseWriter, r *http.Request) {
	if s.wgMgr == nil {
		http.Error(w, "WireGuard unavailable", http.StatusServiceUnavailable)
		return
	}
	clientIP := auth.ClientIP(r)
	if allowed, retry := s.wgLimiter.Check(clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}

	var req struct {
		Token     string `json:"token"`
		PublicKey string `json:"public_key"`
	}
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	cfg := s.store.WGConfig()
	isGlobal, matchedPeer := matchTokenOrEnroll(cfg, strings.TrimSpace(req.Token))
	if !isGlobal && matchedPeer == nil {
		s.wgLimiter.RecordFailure(clientIP)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	pubKey := strings.TrimSpace(req.PublicKey)
	if pubKey == "" {
		http.Error(w, "missing public_key", http.StatusBadRequest)
		return
	}

	var targetID string
	for _, p := range cfg.Peers {
		if p.PublicKey == pubKey {
			if matchedPeer != nil && matchedPeer.ID != p.ID {
				continue
			}
			targetID = p.ID
			break
		}
	}
	if targetID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": false})
		return
	}

	removed, err := s.store.DeleteWGPeer(targetID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.wgMgr.Apply()
	log.Printf("[wg] peer %q (%s) self-unenrolled from ip=%s", removed.Name, removed.AssignedCIDR, clientIP)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": true})
}

func isValidWGPriority(p model.WGPriorityMode) bool {
	return p == model.WGPriorityAuto || p == model.WGPriorityDeprecated || p == model.WGPriorityPreferred || p == model.WGPriorityInboundOnly
}

func isValidWGConnectMode(m model.WGConnectMode) bool {
	return m == model.WGConnectAuto || m == model.WGConnectForward || m == model.WGConnectReverse
}

func validateCustomPeerCIDR(parentCIDR, custom string, excludeIPs []string, peers []model.WGPeer) (assignedCIDR, clientIP string, err error) {
	parent, err := netip.ParsePrefix(strings.TrimSpace(parentCIDR))
	if err != nil || !parent.Addr().Is6() {
		return "", "", errors.New("无效的父 IPv6 网段")
	}
	parent = parent.Masked()

	var pref netip.Prefix
	if strings.Contains(custom, "/") {
		pref, err = netip.ParsePrefix(custom)
		if err != nil || !pref.Addr().Is6() {
			return "", "", errors.New("无效的自定义 IPv6 CIDR")
		}
		pref = pref.Masked()
	} else {
		addr, err := netip.ParseAddr(custom)
		if err != nil || !addr.Is6() {
			return "", "", errors.New("无效的自定义 IPv6 地址")
		}
		pref = netip.PrefixFrom(addr.Unmap(), 128)
	}
	if pref.Bits() <= parent.Bits() || !parent.Contains(pref.Addr()) {
		return "", "", fmt.Errorf("自定义网段 %s 必须位于父网段 %s 内且掩码更小", pref.String(), parent.String())
	}
	for _, s := range excludeIPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && a.Is6() {
			if pref.Overlaps(netip.PrefixFrom(a.Unmap(), 128)) {
				return "", "", fmt.Errorf("自定义网段 %s 与受保护或已占用的本机 IP %s 冲突", pref.String(), a.String())
			}
		}
	}
	for _, p := range peers {
		if exist, err := netip.ParsePrefix(strings.TrimSpace(p.AssignedCIDR)); err == nil && pref.Overlaps(exist.Masked()) {
			return "", "", fmt.Errorf("自定义网段 %s 与现有节点 %q (%s) 冲突", pref.String(), p.Name, p.AssignedCIDR)
		}
	}
	if pref.Bits() == 128 {
		return pref.String(), pref.Addr().String(), nil
	}
	b := pref.Addr().As16()
	b[15] |= 1
	return pref.String(), netip.AddrFrom16(b).String(), nil
}

// collectHostStaticIPv6Candidates gathers all global unicast non-private IPv6 addresses
// on the target physical NIC, merged with previously recorded static pool IPs and active
// /128 WG peer IPs so re-probing while peers are active never drops distributed addresses.
func (s *Server) collectHostStaticIPv6Candidates(iface string, hostIfaces []model.SystemInterface, cfg model.WGConfig) (candidates []string, attached map[string]bool) {
	attached = make(map[string]bool)
	seen := make(map[string]struct{})
	add := func(raw string, isAttached bool) {
		ipStr := strings.TrimSpace(raw)
		if idx := strings.IndexByte(ipStr, '/'); idx > 0 {
			ipStr = ipStr[:idx]
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return
		}
		addr = addr.Unmap()
		if !addr.Is6() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
			return
		}
		canon := addr.String()
		if isAttached {
			attached[canon] = true
		}
		if _, dup := seen[canon]; !dup {
			seen[canon] = struct{}{}
			candidates = append(candidates, canon)
		}
	}

	for _, nic := range hostIfaces {
		if iface != "" && nic.Name != iface {
			continue
		}
		for _, raw := range nic.IPv6Addrs {
			add(raw, true)
		}
	}
	if cfg.PrefixProbe.ReservedHostIPv6 != "" {
		add(cfg.PrefixProbe.ReservedHostIPv6, false)
	}
	for _, raw := range cfg.PrefixProbe.StaticPoolIPs {
		add(raw, false)
	}
	for _, p := range cfg.Peers {
		if pref, err := netip.ParsePrefix(strings.TrimSpace(p.AssignedCIDR)); err == nil && pref.Bits() == 128 {
			add(pref.Addr().String(), false)
		}
	}
	return candidates, attached
}

// wgStaticPoolIPs returns the live list of distributable static IPv6s (excluding ReservedHostIPv6).
func (s *Server) wgStaticPoolIPs(cfg model.WGConfig) []string {
	reserved := ""
	if a, err := netip.ParseAddr(strings.TrimSpace(cfg.PrefixProbe.ReservedHostIPv6)); err == nil {
		reserved = a.Unmap().String()
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, len(cfg.PrefixProbe.StaticPoolIPs))
	add := func(raw string) {
		ipStr := strings.TrimSpace(raw)
		if idx := strings.IndexByte(ipStr, '/'); idx > 0 {
			ipStr = ipStr[:idx]
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return
		}
		addr = addr.Unmap()
		if !addr.Is6() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
			return
		}
		canon := addr.String()
		if canon == reserved {
			return
		}
		if _, dup := seen[canon]; !dup {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}

	for _, ip := range cfg.PrefixProbe.StaticPoolIPs {
		add(ip)
	}
	if s.netMgr != nil && cfg.ParentInterface != "" {
		if scanned, err := s.netMgr.ScanSystemInterfaces(); err == nil {
			for _, nic := range s.filterHostInterfaces(scanned) {
				if nic.Name != cfg.ParentInterface {
					continue
				}
				for _, raw := range nic.IPv6Addrs {
					add(raw)
				}
			}
		}
	}
	return out
}

// wgAllocationExcludes returns all IPv6 addresses that WireGuard must never allocate:
// - In prefix mode: gateways, host primary IPs, managed IPs, reserved host IPv6, and forwarding-used IPs.
// - In static_pool mode: reserved host IPv6 (always kept for host), gateways, and forwarding-used IPs.
func (s *Server) wgAllocationExcludes(cfg model.WGConfig) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		canon := a.Unmap().String()
		if _, dup := seen[canon]; !dup {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}

	if cfg.PrefixProbe.ReservedHostIPv6 != "" {
		add(cfg.PrefixProbe.ReservedHostIPv6)
	}
	for ip := range s.forwardingUsedIPs() {
		add(ip)
	}
	if s.netMgr != nil {
		if cfg.PrefixProbe.Mode == "static_pool" {
			for gw := range s.netMgr.ScanGatewayIPs() {
				add(gw)
			}
		} else {
			_, _, allExclude := s.protectedIPSets()
			for _, ip := range allExclude {
				add(ip)
			}
		}
	}
	return out
}

type wgStaticPoolSummary struct {
	Total             int    `json:"total"`
	Available         int    `json:"available"`
	UsedByWG          int    `json:"used_by_wg"`
	UsedByForwarding  int    `json:"used_by_forwarding"`
	ReservedHostIPv6  string `json:"reserved_host_ipv6,omitempty"`
}

func (s *Server) wgStaticPoolStats(cfg model.WGConfig) *wgStaticPoolSummary {
	if cfg.PrefixProbe.Mode != "static_pool" {
		return nil
	}
	pool := s.wgStaticPoolIPs(cfg)
	fwdUsed := s.forwardingUsedIPs()
	var gateways map[string]string
	if s.netMgr != nil {
		gateways = s.netMgr.ScanGatewayIPs()
	}
	wgPeers := make(map[string]struct{}, len(cfg.Peers))
	for _, p := range cfg.Peers {
		if pref, err := netip.ParsePrefix(strings.TrimSpace(p.AssignedCIDR)); err == nil && pref.Bits() == 128 {
			wgPeers[pref.Addr().Unmap().String()] = struct{}{}
		}
	}

	stats := &wgStaticPoolSummary{
		ReservedHostIPv6: cfg.PrefixProbe.ReservedHostIPv6,
	}
	for _, ip := range pool {
		if _, isGW := gateways[ip]; isGW {
			continue
		}
		stats.Total++
		if _, inWG := wgPeers[ip]; inWG {
			stats.UsedByWG++
		} else if _, inFwd := fwdUsed[ip]; inFwd {
			stats.UsedByForwarding++
		} else {
			stats.Available++
		}
	}
	return stats
}

// resolvePeerDistMode decides what resource a WireGuard peer receives:
// 1. If host has a public IPv6 subnet/pool: ALWAYS give public IPv6 regardless of peer stack;
//    and if the peer lacks IPv4 and host has IPv4 egress, also provide IPv4 NAT egress (withNAT4=true).
// 2. If host has NO public IPv6 subnet/pool (single IP only): ONLY provide the egress stack
//    that the peer is missing (missing v4 -> NAT4, missing v6 -> NAT6; if peer has both -> reject in auto mode).
func resolvePeerDistMode(cfg model.WGConfig, requested model.WGDistMode, hasIPv4, hasIPv6 *bool) (distMode model.WGDistMode, withNAT4 bool, err error) {
	p := cfg.PrefixProbe
	hasPublicV6 := p.Mode == "prefix" || p.Mode == "static_pool" || (p.Mode == "" && p.Passed && strings.TrimSpace(cfg.ParentCIDR) != "")
	hasNAT6 := p.Mode == "nat6"
	hasNAT4 := p.IPv4EgressAvailable

	switch requested {
	case model.WGDistIPv4NAT:
		if !hasNAT4 {
			return "", false, errors.New("当前宿主机未检测到可用 IPv4 出口，无法分发 IPv4 共享出口")
		}
		return model.WGDistIPv4NAT, false, nil
	case model.WGDistIPv6NAT:
		if hasPublicV6 {
			return model.WGDistIPv6Public, false, nil
		}
		if !hasNAT6 {
			return "", false, errors.New("当前宿主机未检测到可用 IPv6，无法分发 IPv6 出口")
		}
		return model.WGDistIPv6NAT, false, nil
	case model.WGDistIPv6Public:
		if hasPublicV6 {
			return model.WGDistIPv6Public, false, nil
		}
		if hasNAT6 {
			return model.WGDistIPv6NAT, false, nil
		}
		return "", false, errors.New("当前宿主机未检测到可用 IPv6")
	case "", model.WGDistAuto:
		// Rule 1: Host has public IPv6 subnet/pool -> ALWAYS give public IPv6;
		// if peer lacks IPv4 and host has IPv4 egress, also attach NAT4 egress.
		if hasPublicV6 {
			needV4 := hasIPv4 != nil && !*hasIPv4 && hasNAT4
			return model.WGDistIPv6Public, needV4, nil
		}
		// Rule 2: Host only has single IP (no subnet/pool) -> strictly give only the missing egress stack.
		if hasIPv4 != nil || hasIPv6 != nil {
			missingV4 := hasIPv4 != nil && !*hasIPv4
			missingV6 := hasIPv6 != nil && !*hasIPv6
			if missingV4 && hasNAT4 {
				return model.WGDistIPv4NAT, false, nil
			}
			if missingV6 && hasNAT6 {
				return model.WGDistIPv6NAT, false, nil
			}
			if !missingV4 && !missingV6 {
				return "", false, errors.New("服务端无独立 IPv6 网段可分配，且对端已同时具备 IPv4 和 IPv6，无需补充出口（如需借用出口请在面板手动指定）")
			}
			if missingV4 && !hasNAT4 {
				return "", false, errors.New("对端缺少 IPv4 出口，但服务端未检测到可用 IPv4 出口")
			}
			return "", false, errors.New("对端缺少 IPv6 出口，但服务端未检测到可用 IPv6 出口")
		}
		// Manual creation with "auto" when host has no public IPv6 subnet/pool
		if hasNAT6 {
			return model.WGDistIPv6NAT, false, nil
		}
		if hasNAT4 {
			return model.WGDistIPv4NAT, false, nil
		}
		return "", false, errors.New("宿主机未检测到可用的 IPv6 或 IPv4 分发能力，请先点击「检测网络权限」")
	default:
		return "", false, fmt.Errorf("无效的分发模式: %s", requested)
	}
}

func (s *Server) wgAllocateForPeerMode(cfg model.WGConfig, distMode model.WGDistMode, prefixLen int, customCIDR string) (assignedCIDR, clientIP string, err error) {
	switch distMode {
	case model.WGDistIPv4NAT:
		return wg.AllocateNAT4IP(cfg.Peers)
	case model.WGDistIPv6NAT:
		return wg.AllocateNAT6IP(cfg.Peers)
	default:
		exclude := s.wgAllocationExcludes(cfg)
		if cfg.PrefixProbe.Mode == "static_pool" {
			if prefixLen != 0 && prefixLen != 128 {
				return "", "", errors.New("当前为独立 IPv6 池模式，仅支持分发 /128 单地址")
			}
			poolIPs := s.wgStaticPoolIPs(cfg)
			if customCIDR != "" {
				return validateCustomPoolCIDR(poolIPs, customCIDR, exclude, cfg.Peers)
			}
			return wg.AllocatePeerFromPool(poolIPs, exclude, cfg.Peers)
		}
		if customCIDR != "" {
			return validateCustomPeerCIDR(cfg.ParentCIDR, customCIDR, exclude, cfg.Peers)
		}
		return wg.AllocatePeerRange(cfg.ParentCIDR, prefixLen, exclude, cfg.Peers)
	}
}

func validateCustomPoolCIDR(poolIPs []string, custom string, excludeIPs []string, peers []model.WGPeer) (assignedCIDR, clientIP string, err error) {
	var addr netip.Addr
	if strings.Contains(custom, "/") {
		pref, pErr := netip.ParsePrefix(strings.TrimSpace(custom))
		if pErr != nil || !pref.Addr().Is6() {
			return "", "", errors.New("无效的自定义 IPv6 CIDR")
		}
		if pref.Bits() != 128 {
			return "", "", errors.New("当前为独立 IPv6 池模式，仅支持分发 /128 单地址")
		}
		addr = pref.Addr().Unmap()
	} else {
		a, aErr := netip.ParseAddr(strings.TrimSpace(custom))
		if aErr != nil || !a.Is6() {
			return "", "", errors.New("无效的自定义 IPv6 地址")
		}
		addr = a.Unmap()
	}

	canon := addr.String()
	inPool := false
	for _, p := range poolIPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(p)); err == nil && a.Unmap().String() == canon {
			inPool = true
			break
		}
	}
	if !inPool {
		return "", "", fmt.Errorf("自定义地址 %s 不在可分发的独立 IPv6 池中（可能是宿主机保留默认 IPv6 或非本机地址）", canon)
	}
	for _, s := range excludeIPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && a.Unmap().String() == canon {
			return "", "", fmt.Errorf("地址 %s 已被转发规则占用或为受保护地址，WireGuard 无法分配", canon)
		}
	}
	cand := netip.PrefixFrom(addr, 128)
	for _, p := range peers {
		if exist, err := netip.ParsePrefix(strings.TrimSpace(p.AssignedCIDR)); err == nil && cand.Overlaps(exist.Masked()) {
			return "", "", fmt.Errorf("地址 %s 与现有节点 %q (%s) 冲突", canon, p.Name, p.AssignedCIDR)
		}
	}
	return cand.String(), canon, nil
}

var (
	pubIPv4CacheMu  sync.Mutex
	pubIPv4CacheVal string
	pubIPv4CacheAt  time.Time
)

// detectServerPublicIPv4Cached probes the server's external egress public IPv4 over tcp4
// (for NAT IPv4 hosts that have an external UDP port mapping and leave Endpoint blank).
func detectServerPublicIPv4Cached() string {
	pubIPv4CacheMu.Lock()
	if pubIPv4CacheVal != "" && time.Since(pubIPv4CacheAt) < 10*time.Minute {
		val := pubIPv4CacheVal
		pubIPv4CacheMu.Unlock()
		return val
	}
	pubIPv4CacheMu.Unlock()

	dialer := &net.Dialer{Timeout: 2500 * time.Millisecond}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", addr)
			},
		},
	}
	for _, endpoint := range []string{"https://api.ipify.org", "https://ipv4.icanhazip.com"} {
		resp, err := client.Get(endpoint)
		if err != nil {
			continue
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 64))
		_ = resp.Body.Close()
		if rErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		s := strings.TrimSpace(string(body))
		if a, pErr := netip.ParseAddr(s); pErr == nil && a.Unmap().Is4() && !wg.IsPrivateOrNATIPv4(a.Unmap().String()) {
			ip := a.Unmap().String()
			pubIPv4CacheMu.Lock()
			pubIPv4CacheVal = ip
			pubIPv4CacheAt = time.Now()
			pubIPv4CacheMu.Unlock()
			return ip
		}
	}
	return ""
}

