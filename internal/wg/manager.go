package wg

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"math"
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/netmgr"
	"github.com/fox-baixi/v6forge/internal/store"
)

const (
	serverLinkULA        = "fd52:5061:6e65:6c00::1/64"
	serverNAT6Subnet     = "fd52:5061:6e65:6c00::/64"
	serverNAT4Addr       = "10.66.66.1/24"
	serverNAT4Subnet     = "10.66.66.0/24"
	wgNATTableName       = "v6forge_wg_nat"
	clientRouteTableID   = 51820
	clientV4RouteTableID = 51821
	clientV4OrigTableID  = 51822
)

// EffectiveDistMode resolves the peer's distribution mode with backward-compatible inference.
func EffectiveDistMode(p model.WGPeer) model.WGDistMode {
	if p.DistMode == model.WGDistIPv6Public || p.DistMode == model.WGDistIPv6NAT || p.DistMode == model.WGDistIPv4NAT {
		return p.DistMode
	}
	if pref, err := netip.ParsePrefix(strings.TrimSpace(p.AssignedCIDR)); err == nil {
		if pref.Addr().Unmap().Is4() {
			return model.WGDistIPv4NAT
		}
		if nat6Pref, pErr := netip.ParsePrefix(serverNAT6Subnet); pErr == nil && nat6Pref.Contains(pref.Addr().Unmap()) {
			return model.WGDistIPv6NAT
		}
	}
	return model.WGDistIPv6Public
}

// PeerLiveStats contains live kernel telemetry from `wg show <iface> dump`.
type PeerLiveStats struct {
	Endpoint        string `json:"endpoint,omitempty"`
	LatestHandshake int64  `json:"latest_handshake"`
	RxBytes         int64  `json:"rx_bytes"`
	TxBytes         int64  `json:"tx_bytes"`
	Online          bool   `json:"online"`
}

// RuntimeStatus summarizes host WireGuard/ndppd tool availability and live state.
type RuntimeStatus struct {
	WGInstalled    bool                     `json:"wg_installed"`
	WGVersion      string                   `json:"wg_version,omitempty"`
	NDPPDInstalled bool                     `json:"ndppd_installed"`
	Running        bool                     `json:"running"`
	Interface      string                   `json:"interface"`
	LastError      string                   `json:"last_error,omitempty"`
	LivePeers      map[string]PeerLiveStats `json:"live_peers"` // keyed by peer public key
}

type detachedHostAddr struct {
	Iface string
	CIDR  string
}

// Manager manages the host WireGuard IPv6 distribution interface, NDP proxy,
// peer allocation, client config generation, and stale-peer liveness expiration.
type Manager struct {
	mu                sync.Mutex
	store             *store.Store
	netMgr            *netmgr.Manager
	dataDir           string
	lastError         string
	ndppdCmd          *exec.Cmd
	activeProxies     map[string]string           // ip -> parentIface currently proxied via `ip -6 neigh`
	activeRoutes      map[string]string           // cidr -> wgIface currently routed
	detachedHostAddrs map[string]detachedHostAddr // ip -> original host NIC CIDR temporarily detached for WG
	probeDialFn       func(ctx context.Context, srcIP string) (string, error)
}

func NewManager(st *store.Store, nm *netmgr.Manager, dataDir string) *Manager {
	return &Manager{
		store:             st,
		netMgr:            nm,
		dataDir:           dataDir,
		activeProxies:     make(map[string]string),
		activeRoutes:      make(map[string]string),
		detachedHostAddrs: make(map[string]detachedHostAddr),
	}
}

// EnsureServerKeys ensures the WireGuard config has a server X25519 key pair.
func (m *Manager) EnsureServerKeys() (model.WGConfig, error) {
	cfg := m.store.WGConfig()
	if cfg.ServerPrivateKey != "" && cfg.ServerPublicKey != "" {
		return cfg, nil
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return model.WGConfig{}, err
	}
	return m.store.UpdateWGConfig(func(c *model.WGConfig) error {
		if c.ServerPrivateKey == "" || c.ServerPublicKey == "" {
			c.ServerPrivateKey = priv
			c.ServerPublicKey = pub
		}
		return nil
	})
}

// FindTool locates a CLI binary via PATH and falls back to standard Linux bin/sbin directories
// (important under systemd units where /usr/sbin or /sbin may be omitted from PATH).
func FindTool(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil && p != "" {
		return p, true
	}
	for _, dir := range []string{"/usr/bin", "/usr/sbin", "/sbin", "/bin", "/usr/local/bin", "/usr/local/sbin"} {
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, true
		}
	}
	return "", false
}

func findTool(name string) (string, bool) {
	return FindTool(name)
}

// InstallPackages installs one or more Linux system packages via the detected package manager.
func InstallPackages(pkgs ...string) error {
	if runtime.GOOS != "linux" {
		return errors.New("仅支持在 Linux 服务器上自动安装系统软件包")
	}
	if len(pkgs) == 0 {
		return nil
	}
	if aptBin, ok := FindTool("apt-get"); ok {
		aptEnv := []string{"DEBIAN_FRONTEND=noninteractive"}
		if _, err := runCmdEnv(60*time.Second, aptEnv, aptBin, "update", "-qq"); err != nil {
			return fmt.Errorf("apt-get update 失败: %w", err)
		}
		args := append([]string{"install", "-y", "-qq", "-o", "Dpkg::Options::=--force-confold"}, pkgs...)
		if _, err := runCmdEnv(120*time.Second, aptEnv, aptBin, args...); err != nil {
			return fmt.Errorf("安装 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	if dnfBin, ok := FindTool("dnf"); ok {
		args := append([]string{"install", "-y", "-q"}, pkgs...)
		if _, err := runCmd(120*time.Second, dnfBin, args...); err != nil {
			return fmt.Errorf("dnf 安装 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	if yumBin, ok := FindTool("yum"); ok {
		args := append([]string{"install", "-y", "-q"}, pkgs...)
		if _, err := runCmd(120*time.Second, yumBin, args...); err != nil {
			return fmt.Errorf("yum 安装 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	if apkBin, ok := FindTool("apk"); ok {
		args := append([]string{"add", "--no-cache"}, pkgs...)
		if _, err := runCmd(120*time.Second, apkBin, args...); err != nil {
			return fmt.Errorf("apk 安装 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	return errors.New("未找到受支持的包管理器 (apt-get/dnf/yum/apk)，请手动安装")
}

// UninstallPackages removes one or more Linux system packages via the detected package manager.
func UninstallPackages(pkgs ...string) error {
	if runtime.GOOS != "linux" {
		return errors.New("仅支持在 Linux 服务器上自动卸载系统软件包")
	}
	if len(pkgs) == 0 {
		return nil
	}
	if aptBin, ok := FindTool("apt-get"); ok {
		aptEnv := []string{"DEBIAN_FRONTEND=noninteractive"}
		args := append([]string{"remove", "-y", "-qq"}, pkgs...)
		if _, err := runCmdEnv(120*time.Second, aptEnv, aptBin, args...); err != nil {
			return fmt.Errorf("卸载 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	if dnfBin, ok := FindTool("dnf"); ok {
		args := append([]string{"remove", "-y", "-q"}, pkgs...)
		if _, err := runCmd(120*time.Second, dnfBin, args...); err != nil {
			return fmt.Errorf("dnf 卸载 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	if yumBin, ok := FindTool("yum"); ok {
		args := append([]string{"remove", "-y", "-q"}, pkgs...)
		if _, err := runCmd(120*time.Second, yumBin, args...); err != nil {
			return fmt.Errorf("yum 卸载 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	if apkBin, ok := FindTool("apk"); ok {
		args := append([]string{"del", "--no-cache"}, pkgs...)
		if _, err := runCmd(120*time.Second, apkBin, args...); err != nil {
			return fmt.Errorf("apk 卸载 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	return errors.New("未找到受支持的包管理器 (apt-get/dnf/yum/apk)，请手动卸载")
}

// PackageStatus describes installed and candidate versions for a Linux system package.
type PackageStatus struct {
	InstalledVersion string
	LatestVersion    string
	UpdateAvailable  bool
}

// UpgradePackages upgrades one or more installed Linux system packages via the detected package manager.
func UpgradePackages(pkgs ...string) error {
	if runtime.GOOS != "linux" {
		return errors.New("仅支持在 Linux 服务器上自动更新系统软件包")
	}
	if len(pkgs) == 0 {
		return nil
	}
	if aptBin, ok := FindTool("apt-get"); ok {
		aptEnv := []string{"DEBIAN_FRONTEND=noninteractive"}
		if _, err := runCmdEnv(60*time.Second, aptEnv, aptBin, "update", "-qq"); err != nil {
			return fmt.Errorf("apt-get update 失败: %w", err)
		}
		args := append([]string{"install", "-y", "-qq", "-o", "Dpkg::Options::=--force-confold"}, pkgs...)
		if _, err := runCmdEnv(120*time.Second, aptEnv, aptBin, args...); err != nil {
			return fmt.Errorf("更新 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	if dnfBin, ok := FindTool("dnf"); ok {
		args := append([]string{"upgrade", "-y", "-q"}, pkgs...)
		if _, err := runCmd(120*time.Second, dnfBin, args...); err != nil {
			return fmt.Errorf("dnf 更新 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	if yumBin, ok := FindTool("yum"); ok {
		args := append([]string{"update", "-y", "-q"}, pkgs...)
		if _, err := runCmd(120*time.Second, yumBin, args...); err != nil {
			return fmt.Errorf("yum 更新 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	if apkBin, ok := FindTool("apk"); ok {
		args := append([]string{"upgrade", "--no-cache"}, pkgs...)
		if _, err := runCmd(120*time.Second, apkBin, args...); err != nil {
			return fmt.Errorf("apk 更新 %s 失败: %w", strings.Join(pkgs, " "), err)
		}
		return nil
	}
	return errors.New("未找到受支持的包管理器 (apt-get/dnf/yum/apk)，请手动更新")
}

// CheckPackagesStatus inspects installed and available versions for the given Linux system packages.
// When refresh is true, it refreshes the local package index (best-effort) before querying.
func CheckPackagesStatus(refresh bool, pkgs ...string) map[string]PackageStatus {
	res := make(map[string]PackageStatus, len(pkgs))
	if runtime.GOOS != "linux" || len(pkgs) == 0 {
		return res
	}
	cEnv := []string{"LC_ALL=C", "LANG=C"}

	if aptCacheBin, ok := FindTool("apt-cache"); ok {
		if refresh {
			if aptBin, ok := FindTool("apt-get"); ok {
				_, _ = runCmdEnv(45*time.Second, append(cEnv, "DEBIAN_FRONTEND=noninteractive"), aptBin, "update", "-qq")
			}
		}
		args := append([]string{"policy"}, pkgs...)
		if out, err := runCmdEnv(10*time.Second, cEnv, aptCacheBin, args...); err == nil {
			parsed := parseAptCachePolicy(out)
			dpkgBin, hasDpkg := FindTool("dpkg")
			for name, st := range parsed {
				if st.InstalledVersion != "" && st.LatestVersion != "" && st.InstalledVersion != st.LatestVersion {
					if hasDpkg {
						_, cmpErr := runCmdEnv(3*time.Second, cEnv, dpkgBin, "--compare-versions", st.InstalledVersion, "lt", st.LatestVersion)
						st.UpdateAvailable = cmpErr == nil
					} else {
						st.UpdateAvailable = true
					}
				}
				res[name] = st
			}
		}
		return res
	}

	if dnfBin, ok := FindTool("dnf"); ok {
		return checkRPMStatus(dnfBin, refresh, pkgs, cEnv)
	}
	if yumBin, ok := FindTool("yum"); ok {
		return checkRPMStatus(yumBin, refresh, pkgs, cEnv)
	}

	if apkBin, ok := FindTool("apk"); ok {
		if refresh {
			_, _ = runCmdEnv(30*time.Second, cEnv, apkBin, "update", "-q")
		}
		instArgs := append([]string{"list", "-I"}, pkgs...)
		if out, err := runCmdEnv(10*time.Second, cEnv, apkBin, instArgs...); err == nil {
			for k, v := range parseApkInstalled(out, pkgs) {
				res[k] = PackageStatus{InstalledVersion: v, LatestVersion: v}
			}
		}
		upArgs := append([]string{"list", "-u"}, pkgs...)
		if out, err := runCmdEnv(10*time.Second, cEnv, apkBin, upArgs...); err == nil {
			for k, v := range parseApkUpgradable(out, pkgs) {
				st := res[k]
				st.LatestVersion = v
				if st.InstalledVersion != "" {
					st.UpdateAvailable = true
				}
				res[k] = st
			}
		}
		return res
	}

	return res
}

func checkRPMStatus(mgrBin string, refresh bool, pkgs []string, cEnv []string) map[string]PackageStatus {
	res := make(map[string]PackageStatus, len(pkgs))
	if rpmBin, ok := FindTool("rpm"); ok {
		args := append([]string{"-q", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"}, pkgs...)
		out, _ := runCmdEnv(8*time.Second, cEnv, rpmBin, args...)
		for _, line := range strings.Split(out, "\n") {
			parts := strings.Split(strings.TrimSpace(line), "\t")
			if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
				res[parts[0]] = PackageStatus{
					InstalledVersion: parts[1],
					LatestVersion:    parts[1],
				}
			}
		}
	}
	args := []string{"check-update", "-q"}
	if !refresh {
		args = append(args, "-C")
	}
	args = append(args, pkgs...)
	out, _ := runCmdEnv(30*time.Second, cEnv, mgrBin, args...)
	for name, latest := range parseDnfCheckUpdate(out, pkgs) {
		st := res[name]
		st.LatestVersion = latest
		if st.InstalledVersion != "" && latest != "" && latest != st.InstalledVersion {
			st.UpdateAvailable = true
		}
		res[name] = st
	}
	return res
}

func parseAptCachePolicy(out string) map[string]PackageStatus {
	res := make(map[string]PackageStatus)
	curPkg := ""
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.HasSuffix(line, ":") {
			curPkg = strings.TrimSuffix(strings.TrimSpace(line), ":")
			if _, ok := res[curPkg]; !ok {
				res[curPkg] = PackageStatus{}
			}
			continue
		}
		if curPkg == "" {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Installed:") {
			ver := strings.TrimSpace(strings.TrimPrefix(trimmed, "Installed:"))
			if ver != "" && ver != "(none)" {
				st := res[curPkg]
				st.InstalledVersion = ver
				res[curPkg] = st
			}
		} else if strings.HasPrefix(trimmed, "Candidate:") {
			ver := strings.TrimSpace(strings.TrimPrefix(trimmed, "Candidate:"))
			if ver != "" && ver != "(none)" {
				st := res[curPkg]
				st.LatestVersion = ver
				res[curPkg] = st
			}
		}
	}
	return res
}

func parseDnfCheckUpdate(out string, pkgs []string) map[string]string {
	want := make(map[string]struct{}, len(pkgs))
	for _, p := range pkgs {
		want[p] = struct{}{}
	}
	res := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		if idx := strings.LastIndex(name, "."); idx > 0 {
			name = name[:idx]
		}
		if _, ok := want[name]; ok {
			res[name] = fields[1]
		}
	}
	return res
}

func parseApkInstalled(out string, pkgs []string) map[string]string {
	res := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		tok := fields[0]
		for _, p := range pkgs {
			prefix := p + "-"
			if strings.HasPrefix(tok, prefix) {
				ver := strings.TrimPrefix(tok, prefix)
				if ver != "" && ver[0] >= '0' && ver[0] <= '9' {
					res[p] = ver
				}
			}
		}
	}
	return res
}

func parseApkUpgradable(out string, pkgs []string) map[string]string {
	res := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "[upgradable") {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		tok := fields[0]
		for _, p := range pkgs {
			prefix := p + "-"
			if strings.HasPrefix(tok, prefix) {
				ver := strings.TrimPrefix(tok, prefix)
				if ver != "" && ver[0] >= '0' && ver[0] <= '9' {
					res[p] = ver
				}
			}
		}
	}
	return res
}

// ClearStaleToolError clears cached missing-tool errors after installing tools.
func (m *Manager) ClearStaleToolError() {
	m.mu.Lock()
	if strings.Contains(m.lastError, "未检测到 wireguard-tools") || strings.Contains(m.lastError, "未安装 ndppd") {
		m.lastError = ""
	}
	m.mu.Unlock()
}

// StopNDPPD stops any running ndppd daemon managed by the panel.
func (m *Manager) StopNDPPD() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopNDPPDLocked()
}

// Status returns live WireGuard tool availability, interface state, and per-peer handshake/traffic stats.
func (m *Manager) Status() RuntimeStatus {
	m.mu.Lock()
	lastErr := m.lastError
	m.mu.Unlock()

	cfg := m.store.WGConfig()
	st := RuntimeStatus{
		Interface: cfg.Interface,
		LastError: lastErr,
		LivePeers: make(map[string]PeerLiveStats),
	}
	if wgPath, ok := findTool("wg"); ok {
		st.WGInstalled = true
		if strings.Contains(st.LastError, "未检测到 wireguard-tools") {
			st.LastError = ""
		}
		if out, err := runCmd(3*time.Second, wgPath, "--version"); err == nil {
			st.WGVersion = strings.TrimSpace(out)
		}
		if runtime.GOOS == "linux" && cfg.Interface != "" {
			if _, err := runCmd(3*time.Second, "ip", "link", "show", "dev", cfg.Interface); err == nil {
				st.Running = true
				if dump, err := runCmd(3*time.Second, wgPath, "show", cfg.Interface, "dump"); err == nil {
					st.LivePeers = parseWGDump(dump, time.Now())
				}
			}
		}
	}
	if _, ok := findTool("ndppd"); ok {
		st.NDPPDInstalled = true
	}
	return st
}

// Apply reconciles the host WireGuard interface, routes, and NDP proxy rules with Store state.
func (m *Manager) Apply() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg, err := m.EnsureServerKeys()
	if err != nil {
		m.lastError = err.Error()
		return err
	}

	if !cfg.Enabled {
		m.teardownLocked(cfg)
		m.lastError = ""
		return nil
	}

	if !cfg.PrefixProbe.Passed {
		err := errors.New("未通过完整 IPv6 网段权限检测，拒绝启动 IPv6 WireGuard 分发")
		m.lastError = err.Error()
		return err
	}

	if runtime.GOOS != "linux" {
		m.lastError = ""
		return nil
	}

	wgPath, ok := findTool("wg")
	if !ok {
		err = errors.New("未检测到 wireguard-tools (wg 命令)，请前往「系统设置 → 软件管理」安装")
		m.lastError = err.Error()
		return err
	}

	if err := m.netMgr.EnsureKernelForwarding(); err != nil {
		log.Printf("[wg] forwarding warning: %v", err)
	}
	if cfg.ParentInterface != "" {
		_ = m.netMgr.SetSysctl("net.ipv6.conf."+cfg.ParentInterface+".proxy_ndp", "1")
		_ = m.netMgr.SetSysctl("net.ipv6.conf.all.proxy_ndp", "1")
	}

	iface := cfg.Interface
	if iface == "" {
		iface = "wg-v6"
	}

	// Ensure interface exists
	if _, err := runCmd(5*time.Second, "ip", "link", "show", "dev", iface); err != nil {
		if _, err := runCmd(5*time.Second, "ip", "link", "add", "dev", iface, "type", "wireguard"); err != nil {
			m.lastError = err.Error()
			return fmt.Errorf("创建 WireGuard 网卡 %s 失败: %w", iface, err)
		}
	}
	mtu := cfg.MTU
	if mtu < 1280 || mtu > 1500 {
		mtu = 1420
	}
	_, _ = runCmd(5*time.Second, "ip", "link", "set", "dev", iface, "mtu", strconv.Itoa(mtu))
	_, _ = runCmd(5*time.Second, "ip", "-6", "addr", "replace", serverLinkULA, "dev", iface)
	if _, err := runCmd(5*time.Second, "ip", "link", "set", "up", "dev", iface); err != nil {
		m.lastError = err.Error()
		return fmt.Errorf("启动 WireGuard 网卡 %s 失败: %w", iface, err)
	}

	// Write pure wg-format config (0600) and sync without dropping active peers
	confText := BuildServerWGConfig(cfg)
	confPath := filepath.Join(m.dataDir, iface+".conf")
	if err := os.MkdirAll(m.dataDir, 0o700); err != nil {
		m.lastError = err.Error()
		return err
	}
	if err := os.WriteFile(confPath, []byte(confText), 0o600); err != nil {
		m.lastError = err.Error()
		return err
	}
	if _, err := runCmd(5*time.Second, wgPath, "syncconf", iface, confPath); err != nil {
		m.lastError = err.Error()
		return fmt.Errorf("应用 wg syncconf 失败: %w", err)
	}

	// Reconcile routes, NDP proxies, and NAT4/NAT6 egress rules
	desiredRoutes := make(map[string]string)
	desiredProxies := make(map[string]string)
	var subnetProxies []string
	var hasNAT4, hasNAT6 bool

	for _, p := range cfg.Peers {
		if !p.Enabled || p.Status != "active" || p.AssignedCIDR == "" {
			continue
		}
		distMode := EffectiveDistMode(p)
		switch distMode {
		case model.WGDistIPv4NAT:
			hasNAT4 = true
			// Server wg-v6 interface holds serverNAT4Addr (/24), which already routes all 10.66.66.x/32 peers.
		case model.WGDistIPv6NAT:
			hasNAT6 = true
			desiredRoutes[p.AssignedCIDR] = iface
		default:
			if strings.TrimSpace(p.NAT4CIDR) != "" {
				hasNAT4 = true
			}
			desiredRoutes[p.AssignedCIDR] = iface
			if prefix, err := netip.ParsePrefix(p.AssignedCIDR); err == nil {
				if prefix.Bits() == 128 && cfg.ParentInterface != "" {
					desiredProxies[prefix.Addr().String()] = cfg.ParentInterface
				} else if prefix.Bits() < 128 && cfg.ParentInterface != "" {
					subnetProxies = append(subnetProxies, prefix.Masked().String())
				}
			}
		}
	}

	if hasNAT4 {
		_, _ = runCmd(3*time.Second, "ip", "-4", "addr", "replace", serverNAT4Addr, "dev", iface)
	}

	// Detach any active /128 public peer IP that is currently bound on ParentInterface
	// (e.g. discrete static IPv6 pool mode) so kernel local-route doesn't hijack it.
	// Never detach the reserved default host IPv6.
	reservedHostIP := strings.TrimSpace(cfg.PrefixProbe.ReservedHostIPv6)
	if cfg.ParentInterface != "" && len(desiredProxies) > 0 {
		hostCIDRs := readInterfaceIPv6CIDRs(cfg.ParentInterface)
		for ipStr, dev := range desiredProxies {
			if ipStr == reservedHostIP {
				continue
			}
			if origCIDR, bound := hostCIDRs[ipStr]; bound {
				if _, err := runCmd(3*time.Second, "ip", "-6", "addr", "del", origCIDR, "dev", dev); err == nil {
					if _, recorded := m.detachedHostAddrs[ipStr]; !recorded {
						m.detachedHostAddrs[ipStr] = detachedHostAddr{Iface: dev, CIDR: origCIDR}
					}
				}
			}
		}
	}

	// Remove stale routes
	for oldCIDR, oldIface := range m.activeRoutes {
		if _, keep := desiredRoutes[oldCIDR]; !keep {
			_, _ = runCmd(3*time.Second, "ip", "-6", "route", "del", oldCIDR, "dev", oldIface)
			delete(m.activeRoutes, oldCIDR)
		}
	}
	// Apply desired routes
	for cidr, targetIface := range desiredRoutes {
		_, _ = runCmd(3*time.Second, "ip", "-6", "route", "replace", cidr, "dev", targetIface)
		m.activeRoutes[cidr] = targetIface
	}

	// Remove stale single-IP NDP proxies
	for oldIP, oldDev := range m.activeProxies {
		if _, keep := desiredProxies[oldIP]; !keep {
			_, _ = runCmd(3*time.Second, "ip", "-6", "neigh", "del", "proxy", oldIP, "dev", oldDev)
			delete(m.activeProxies, oldIP)
		}
	}
	// Restore any detached host static IPv6s that are no longer assigned to active WG peers
	for oldIP, info := range m.detachedHostAddrs {
		if _, keep := desiredProxies[oldIP]; !keep {
			restoreHostStaticIPv6(info)
			delete(m.detachedHostAddrs, oldIP)
		}
	}
	// Apply desired single-IP NDP proxies
	for ipStr, dev := range desiredProxies {
		_, _ = runCmd(3*time.Second, "ip", "-6", "neigh", "replace", "proxy", ipStr, "dev", dev)
		m.activeProxies[ipStr] = dev
	}

	// Manage ndppd if subnet prefixes (< /128) are delegated
	var warns []string
	if len(subnetProxies) > 0 && cfg.ParentInterface != "" {
		if err := m.syncNDPPDLocked(cfg.ParentInterface, subnetProxies); err != nil {
			warns = append(warns, err.Error())
		}
	} else {
		m.stopNDPPDLocked()
	}

	// Manage isolated nftables NAT masquerade for NAT4 / NAT6 shared egress peers
	v4OutIface := strings.TrimSpace(cfg.PrefixProbe.IPv4Interface)
	if v4OutIface == "" {
		v4OutIface = cfg.ParentInterface
	}
	v6OutIface := strings.TrimSpace(cfg.ParentInterface)
	if err := m.syncWGNATLocked(iface, v4OutIface, v6OutIface, hasNAT4, hasNAT6); err != nil {
		warns = append(warns, err.Error())
	}

	warnMsg := strings.Join(warns, " | ")
	m.lastError = warnMsg
	if warnMsg != "" {
		return errors.New(warnMsg)
	}
	return nil
}

// Cleanup tears down the WireGuard interface, NDP proxies, and ndppd during uninstall.
func (m *Manager) Cleanup() {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.store.WGConfig()
	m.teardownLocked(cfg)
}

func (m *Manager) teardownLocked(cfg model.WGConfig) {
	m.stopNDPPDLocked()
	if runtime.GOOS != "linux" {
		return
	}
	m.flushWGNATLocked()
	for ipStr, dev := range m.activeProxies {
		_, _ = runCmd(3*time.Second, "ip", "-6", "neigh", "del", "proxy", ipStr, "dev", dev)
	}
	m.activeProxies = make(map[string]string)

	// Also clean any persisted /128 proxies even after restart
	if cfg.ParentInterface != "" {
		for _, p := range cfg.Peers {
			if pref, err := netip.ParsePrefix(p.AssignedCIDR); err == nil && pref.Bits() == 128 {
				_, _ = runCmd(3*time.Second, "ip", "-6", "neigh", "del", "proxy", pref.Addr().String(), "dev", cfg.ParentInterface)
			}
		}
	}
	for cidr, dev := range m.activeRoutes {
		_, _ = runCmd(3*time.Second, "ip", "-6", "route", "del", cidr, "dev", dev)
	}
	m.activeRoutes = make(map[string]string)

	for oldIP, info := range m.detachedHostAddrs {
		restoreHostStaticIPv6(info)
		delete(m.detachedHostAddrs, oldIP)
	}

	if cfg.Interface != "" {
		_, _ = runCmd(5*time.Second, "ip", "link", "del", "dev", cfg.Interface)
	}
}

func readInterfaceIPv6CIDRs(iface string) map[string]string {
	out, err := runCmd(3*time.Second, "ip", "-6", "-o", "addr", "show", "dev", iface, "scope", "global")
	if err != nil {
		return nil
	}
	res := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "inet6" {
				cidr := fields[i+1]
				if pref, err := netip.ParsePrefix(cidr); err == nil {
					res[pref.Addr().Unmap().String()] = cidr
				}
				break
			}
		}
	}
	return res
}

func restoreHostStaticIPv6(info detachedHostAddr) {
	if info.Iface == "" || info.CIDR == "" {
		return
	}
	if _, err := runCmd(3*time.Second, "ip", "-6", "addr", "replace", info.CIDR, "dev", info.Iface, "nodad", "preferred_lft", "0"); err != nil {
		_, _ = runCmd(3*time.Second, "ip", "-6", "addr", "replace", info.CIDR, "dev", info.Iface, "preferred_lft", "0")
	}
}

// BuildWGNATScript generates an isolated nftables script for WireGuard shared NAT44/NAT66 egress.
func BuildWGNATScript(wgIface, v4OutIface, v6OutIface string, enableNAT4, enableNAT6 bool) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("table inet %s\n", wgNATTableName))
	b.WriteString(fmt.Sprintf("delete table inet %s\n", wgNATTableName))
	if !enableNAT4 && !enableNAT6 {
		return b.String()
	}
	b.WriteString(fmt.Sprintf("table inet %s {\n", wgNATTableName))
	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority -10; policy accept;\n")
	b.WriteString(fmt.Sprintf("        iifname %q accept\n", wgIface))
	b.WriteString(fmt.Sprintf("        oifname %q ct state established,related accept\n", wgIface))
	b.WriteString("    }\n")
	b.WriteString("    chain postrouting {\n")
	b.WriteString("        type nat hook postrouting priority 100; policy accept;\n")
	if enableNAT4 {
		if v4OutIface != "" {
			b.WriteString(fmt.Sprintf("        ip saddr %s oifname %q masquerade\n", serverNAT4Subnet, v4OutIface))
		} else {
			b.WriteString(fmt.Sprintf("        ip saddr %s oifname != %q masquerade\n", serverNAT4Subnet, wgIface))
		}
	}
	if enableNAT6 {
		if v6OutIface != "" {
			b.WriteString(fmt.Sprintf("        ip6 saddr %s oifname %q masquerade\n", serverNAT6Subnet, v6OutIface))
		} else {
			b.WriteString(fmt.Sprintf("        ip6 saddr %s oifname != %q masquerade\n", serverNAT6Subnet, wgIface))
		}
	}
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}

func (m *Manager) syncWGNATLocked(wgIface, v4OutIface, v6OutIface string, enableNAT4, enableNAT6 bool) error {
	if !enableNAT4 && !enableNAT6 {
		m.flushWGNATLocked()
		return nil
	}
	nftBin, ok := findTool("nft")
	if !ok {
		return errors.New("已启用共享出口 (NAT4/NAT6)，但本机未安装 nftables，请前往「系统设置 → 软件管理」安装")
	}
	script := BuildWGNATScript(wgIface, v4OutIface, v6OutIface, enableNAT4, enableNAT6)
	scriptPath := filepath.Join(m.dataDir, "wg-nat.nft")
	if err := os.MkdirAll(m.dataDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		return err
	}
	if out, err := runCmd(5*time.Second, nftBin, "-f", scriptPath); err != nil {
		return fmt.Errorf("应用 WireGuard NAT 规则失败: %v (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

func (m *Manager) flushWGNATLocked() {
	if nftBin, ok := findTool("nft"); ok {
		_, _ = runCmd(3*time.Second, nftBin, "delete", "table", "inet", wgNATTableName)
	}
}

func (m *Manager) syncNDPPDLocked(parentIface string, subnets []string) error {
	ndppdBin, ok := findTool("ndppd")
	if !ok {
		return errors.New("已分发子网段 (< /128)，但本机未安装 ndppd，请前往「系统设置 → 软件管理」安装")
	}
	var b strings.Builder
	b.WriteString("route-ttl 30000\n")
	b.WriteString(fmt.Sprintf("proxy %s {\n", parentIface))
	b.WriteString("    router yes\n")
	b.WriteString("    timeout 500\n")
	b.WriteString("    ttl 30000\n")
	for _, sub := range subnets {
		b.WriteString(fmt.Sprintf("    rule %s {\n        static\n    }\n", sub))
	}
	b.WriteString("}\n")

	confPath := filepath.Join(m.dataDir, "ndppd.conf")
	if err := os.WriteFile(confPath, []byte(b.String()), 0o600); err != nil {
		return err
	}
	m.stopNDPPDLocked()
	cmd := exec.Command(ndppdBin, "-c", confPath)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动 ndppd 失败: %w", err)
	}
	m.ndppdCmd = cmd
	go func(c *exec.Cmd) { _ = c.Wait() }(cmd)
	return nil
}

func (m *Manager) stopNDPPDLocked() {
	if m.ndppdCmd != nil && m.ndppdCmd.Process != nil {
		_ = m.ndppdCmd.Process.Kill()
		m.ndppdCmd = nil
	}
	if runtime.GOOS == "linux" && m.dataDir != "" {
		_, _ = runCmd(3*time.Second, "pkill", "-f", filepath.Join(m.dataDir, "ndppd.conf"))
	}
}

const bytesPerGiB = 1024 * 1024 * 1024

// GBToBytes converts a traffic quota in GB (GiB) to bytes; <= 0 means unlimited (0).
func GBToBytes(gb float64) (int64, error) {
	if math.IsNaN(gb) || math.IsInf(gb, 0) || gb < 0 {
		return 0, errors.New("流量限制不能为负数或无效数值")
	}
	if gb == 0 {
		return 0, nil
	}
	if gb > 1048576 {
		return 0, errors.New("流量限制过大（最大 1048576 GB）")
	}
	b := int64(math.Round(gb * float64(bytesPerGiB)))
	if b <= 0 {
		b = 1
	}
	return b, nil
}

// SyncLiveness reads live WireGuard handshake timestamps and traffic counters, persists progress,
// automatically disables peers that exceed their traffic quota, and expires active peers inactive
// longer than StaleDays (default 3 days).
func (m *Manager) SyncLiveness(now time.Time) int {
	cfg := m.store.WGConfig()
	if len(cfg.Peers) == 0 {
		return 0
	}

	var liveMap map[string]PeerLiveStats
	if runtime.GOOS == "linux" && cfg.Enabled && cfg.Interface != "" {
		if wgPath, ok := findTool("wg"); ok {
			if dump, err := runCmd(3*time.Second, wgPath, "show", cfg.Interface, "dump"); err == nil {
				liveMap = parseWGDump(dump, now)
			}
		}
	}
	return m.syncLivenessWithLive(now, liveMap)
}

// LatestMonthlyResetTime returns the most recent 00:00:00 (in now's location) matching resetDay (1-31),
// clamping to the last day of shorter months (e.g. resetDay=31 in Feb -> Feb 28/29).
func LatestMonthlyResetTime(now time.Time, resetDay int) time.Time {
	if resetDay < 1 {
		resetDay = 1
	}
	if resetDay > 31 {
		resetDay = 31
	}
	loc := now.Location()
	makeDay := func(y int, m time.Month) time.Time {
		lastDay := time.Date(y, m+1, 0, 0, 0, 0, 0, loc).Day()
		d := resetDay
		if d > lastDay {
			d = lastDay
		}
		return time.Date(y, m, d, 0, 0, 0, 0, loc)
	}
	cand := makeDay(now.Year(), now.Month())
	if !cand.After(now) {
		return cand
	}
	prev := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, loc).AddDate(0, -1, 0)
	return makeDay(prev.Year(), prev.Month())
}

func (m *Manager) syncLivenessWithLive(now time.Time, liveMap map[string]PeerLiveStats) int {
	cfg := m.store.WGConfig()
	if len(cfg.Peers) == 0 {
		return 0
	}

	revokedCount := 0
	reEnabledCount := 0
	changed := false
	staleLimit := time.Duration(cfg.StaleDays) * 24 * time.Hour
	const persistDeltaThreshold = 1 << 20 // 1 MiB

	var cycleStart time.Time
	if cfg.TrafficResetDay >= 1 && cfg.TrafficResetDay <= 31 {
		cycleStart = LatestMonthlyResetTime(now, cfg.TrafficResetDay)
	}

	_, err := m.store.UpdateWGConfig(func(c *model.WGConfig) error {
		for i := range c.Peers {
			p := &c.Peers[i]

			// Monthly traffic reset check (runs before quota enforcement so quota_exceeded peers auto-recover).
			if !cycleStart.IsZero() {
				resetRef := p.TrafficLastResetAt
				if resetRef.IsZero() {
					resetRef = p.CreatedAt
				}
				if !resetRef.IsZero() && resetRef.Before(cycleStart) {
					p.TrafficUsedRx = 0
					p.TrafficUsedTx = 0
					p.TrafficLastResetAt = cycleStart.UTC()
					if live, ok := liveMap[p.PublicKey]; ok {
						p.LastKernelRx = live.RxBytes
						p.LastKernelTx = live.TxBytes
					}
					if p.Status == "quota_exceeded" {
						p.Enabled = true
						p.Status = "active"
						p.ExpiredAt = time.Time{}
						p.LastHandshakeAt = now.UTC()
						reEnabledCount++
						log.Printf("[wg] monthly reset (day %d): restored quota_exceeded peer %q (%s)", c.TrafficResetDay, p.Name, p.AssignedCIDR)
					}
					changed = true
				}
			}

			if live, ok := liveMap[p.PublicKey]; ok {
				if live.LatestHandshake > 0 {
					hsTime := time.Unix(live.LatestHandshake, 0).UTC()
					if hsTime.After(p.LastHandshakeAt) {
						// Persist if first handshake or advanced by >= 5 minutes
						if p.LastHandshakeAt.IsZero() || hsTime.Sub(p.LastHandshakeAt) >= 5*time.Minute {
							p.LastHandshakeAt = hsTime
							changed = true
						}
					}
				}

				// Accumulate traffic delta (if either kernel counter dropped, interface reset both)
				counterReset := live.RxBytes < p.LastKernelRx || live.TxBytes < p.LastKernelTx
				var deltaRx, deltaTx int64
				if counterReset {
					deltaRx = live.RxBytes
					deltaTx = live.TxBytes
				} else {
					deltaRx = live.RxBytes - p.LastKernelRx
					deltaTx = live.TxBytes - p.LastKernelTx
				}
				if deltaRx < 0 {
					deltaRx = 0
				}
				if deltaTx < 0 {
					deltaTx = 0
				}
				nextRx := p.TrafficUsedRx + deltaRx
				nextTx := p.TrafficUsedTx + deltaTx
				nextTotal := nextRx + nextTx
				hitQuota := p.Enabled && p.Status == "active" && p.TrafficLimitBytes > 0 && nextTotal >= p.TrafficLimitBytes

				if counterReset || hitQuota || (deltaRx+deltaTx) >= persistDeltaThreshold {
					p.TrafficUsedRx = nextRx
					p.TrafficUsedTx = nextTx
					p.LastKernelRx = live.RxBytes
					p.LastKernelTx = live.TxBytes
					changed = true
				}
			}

			if !p.Enabled || p.Status != "active" {
				continue
			}

			// Enforce traffic quota if configured (> 0)
			if p.TrafficLimitBytes > 0 && (p.TrafficUsedRx+p.TrafficUsedTx) >= p.TrafficLimitBytes {
				p.Enabled = false
				p.Status = "quota_exceeded"
				p.ExpiredAt = now.UTC()
				revokedCount++
				changed = true
				log.Printf("[wg] peer %q (%s) exceeded traffic limit (%d / %d bytes), disabled",
					p.Name, p.AssignedCIDR, p.TrafficUsedRx+p.TrafficUsedTx, p.TrafficLimitBytes)
				continue
			}

			if staleLimit <= 0 {
				continue
			}
			ref := p.LastHandshakeAt
			if ref.IsZero() {
				ref = p.CreatedAt
			}
			if !ref.IsZero() && now.Sub(ref) > staleLimit {
				p.Enabled = false
				p.Status = "expired"
				p.ExpiredAt = now.UTC()
				revokedCount++
				changed = true
				log.Printf("[wg] peer %q (%s) expired after %d days of inactivity", p.Name, p.AssignedCIDR, c.StaleDays)
			}
		}
		if !changed {
			return errNoChange
		}
		return nil
	})
	if err != nil && !errors.Is(err, errNoChange) {
		log.Printf("[wg] SyncLiveness persist warning: %v", err)
	}
	if (revokedCount > 0 || reEnabledCount > 0) && cfg.Enabled {
		if err := m.Apply(); err != nil {
			log.Printf("[wg] SyncLiveness apply warning: %v", err)
		}
	}
	return revokedCount
}

var errNoChange = errors.New("no change")

// BuildServerWGConfig generates the pure `wg syncconf` compatible configuration text.
// For reverse-mode peers (where the host behind outbound-only NAT IPv4 initiates to the peer),
// Endpoint and PersistentKeepalive are emitted on the server side.
func BuildServerWGConfig(cfg model.WGConfig) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", cfg.ServerPrivateKey))
	b.WriteString(fmt.Sprintf("ListenPort = %d\n", cfg.ListenPort))
	for _, p := range cfg.Peers {
		if !p.Enabled || p.Status != "active" || p.PublicKey == "" || p.AssignedCIDR == "" {
			continue
		}
		b.WriteString("\n[Peer]\n")
		b.WriteString(fmt.Sprintf("PublicKey = %s\n", p.PublicKey))
		if p.PresharedKey != "" {
			b.WriteString(fmt.Sprintf("PresharedKey = %s\n", p.PresharedKey))
		}
		if ep := strings.TrimSpace(p.PeerEndpoint); ep != "" && (p.ConnectMode == model.WGConnectReverse || p.NegotiatedVia == "reverse_ipv4") {
			port := p.PeerPort
			if port <= 0 || port > 65535 {
				port = 51820
			}
			b.WriteString(fmt.Sprintf("Endpoint = %s\n", FormatEndpoint(ep, port)))
			b.WriteString("PersistentKeepalive = 25\n")
		}
		allowed := p.AssignedCIDR
		if nat4 := strings.TrimSpace(p.NAT4CIDR); nat4 != "" {
			allowed += ", " + nat4
		}
		b.WriteString(fmt.Sprintf("AllowedIPs = %s\n", allowed))
	}
	return b.String()
}

// HasOutboundIPv4 reports whether this Linux host has a default IPv4 route (even if NAT).
func HasOutboundIPv4() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	out, err := runCmd(3*time.Second, "ip", "-4", "route", "show", "default")
	return err == nil && strings.TrimSpace(out) != ""
}

// IsPublicIPv4 reports whether addr is a globally routable public IPv4 address
// (excluding RFC1918 private, CGNAT 100.64.0.0/10, loopback, link-local, multicast, etc.).
func IsPublicIPv4(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.Is4() {
		return false
	}
	b := addr.As4()
	if b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224 {
		return false
	}
	if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
		return false // CGNAT RFC 6598 (common on NAT VPS)
	}
	if b[0] == 169 && b[1] == 254 {
		return false
	}
	if b[0] == 172 && b[1] >= 16 && b[1] <= 31 {
		return false
	}
	if b[0] == 192 && b[1] == 168 {
		return false
	}
	return true
}

// IsPrivateOrNATIPv4 reports whether endpoint's host part is a non-public IPv4 address.
func IsPrivateOrNATIPv4(endpoint string) bool {
	host := extractEndpointHost(endpoint)
	if a, err := netip.ParseAddr(host); err == nil && a.Unmap().Is4() {
		return !IsPublicIPv4(a)
	}
	return false
}

func extractEndpointHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 1 {
			return s[1:end]
		}
	}
	if idx := strings.LastIndex(s, ":"); idx > 0 && strings.Count(s, ":") == 1 {
		return s[:idx]
	}
	return s
}

// FormatEndpoint normalizes any user-provided WireGuard endpoint:
// - "" -> "<SERVER_IP>:<listenPort>"
// - "1.2.3.4" -> "1.2.3.4:<listenPort>"
// - "1.2.3.4:23456" (NAT mapped external UDP port) -> "1.2.3.4:23456"
// - "2401:b60::2" (bare IPv6) -> "[2401:b60::2]:<listenPort>"
// - "[2401:b60::2]" -> "[2401:b60::2]:<listenPort>"
// - "[2401:b60::2]:23456" -> "[2401:b60::2]:23456"
// - "wg.example.com" / "wg.example.com:23456" -> preserves explicit port or appends :<listenPort>
func FormatEndpoint(raw string, listenPort int) string {
	s := strings.TrimSpace(raw)
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 51820
	}
	if s == "" {
		return fmt.Sprintf("<SERVER_IP>:%d", listenPort)
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		if a.Is6() {
			return fmt.Sprintf("[%s]:%d", a.String(), listenPort)
		}
		return fmt.Sprintf("%s:%d", a.String(), listenPort)
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 1 {
			inner := s[1:end]
			rest := strings.TrimSpace(s[end+1:])
			if strings.HasPrefix(rest, ":") && len(rest) > 1 {
				return fmt.Sprintf("[%s]%s", inner, rest)
			}
			return fmt.Sprintf("[%s]:%d", inner, listenPort)
		}
	}
	if idx := strings.LastIndex(s, ":"); idx > 0 && strings.Count(s, ":") == 1 {
		host := strings.TrimSpace(s[:idx])
		port := strings.TrimSpace(s[idx+1:])
		if host != "" && port != "" {
			return host + ":" + port
		}
	}
	return fmt.Sprintf("%s:%d", s, listenPort)
}

// randomBigIntInRange returns a cryptographically random integer in [minVal, maxExclusive).
func randomBigIntInRange(minVal, maxExclusive *big.Int) (*big.Int, error) {
	span := new(big.Int).Sub(maxExclusive, minVal)
	if span.Sign() <= 0 {
		return nil, errors.New("empty allocation range")
	}
	r, err := rand.Int(rand.Reader, span)
	if err != nil {
		return nil, err
	}
	return r.Add(r, minVal), nil
}

// AllocatePeerRange allocates a random available /128 IP or child subnet from parentCIDR
// without colliding with gateways, host primary IPs, managed IPs, or existing WG peers.
func AllocatePeerRange(parentCIDR string, prefixLen int, excludeIPs []string, existingPeers []model.WGPeer) (assignedCIDR, clientIP string, err error) {
	parent, err := netip.ParsePrefix(strings.TrimSpace(parentCIDR))
	if err != nil || !parent.Addr().Is6() {
		return "", "", errors.New("无效的父 IPv6 网段")
	}
	parent = parent.Masked()
	if prefixLen == 0 {
		prefixLen = 128
	}
	if prefixLen <= parent.Bits() || prefixLen > 128 {
		return "", "", fmt.Errorf("分配掩码必须大于父网段 /%d 且不超过 /128", parent.Bits())
	}

	occupied := make([]netip.Prefix, 0, len(excludeIPs)+len(existingPeers))
	for _, s := range excludeIPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && a.Is6() {
			occupied = append(occupied, netip.PrefixFrom(a.Unmap(), 128))
		}
	}
	for _, p := range existingPeers {
		if pref, err := netip.ParsePrefix(strings.TrimSpace(p.AssignedCIDR)); err == nil {
			occupied = append(occupied, pref.Masked())
		}
	}

	overlapsOccupied := func(cand netip.Prefix) bool {
		for _, occ := range occupied {
			if cand.Overlaps(occ) {
				return true
			}
		}
		return false
	}

	baseInt := ipv6ToBigInt(parent.Addr())

	if prefixLen == 128 {
		hostBits := 128 - parent.Bits()
		maxHosts := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
		minOff := big.NewInt(0x1000)
		if minOff.Cmp(maxHosts) >= 0 {
			minOff = big.NewInt(2)
		}
		span := new(big.Int).Sub(maxHosts, minOff)
		if span.Sign() <= 0 {
			return "", "", errors.New("父网段内无可用 /128 地址")
		}
		tryHost := func(off *big.Int) (string, string, bool) {
			ip := bigIntToIPv6(new(big.Int).Add(baseInt, off))
			if !parent.Contains(ip) {
				return "", "", false
			}
			cand := netip.PrefixFrom(ip, 128)
			if overlapsOccupied(cand) {
				return "", "", false
			}
			return cand.String(), ip.String(), true
		}
		for attempt := 0; attempt < 256; attempt++ {
			off, rErr := randomBigIntInRange(minOff, maxHosts)
			if rErr != nil {
				break
			}
			if cidr, ipStr, ok := tryHost(off); ok {
				return cidr, ipStr, nil
			}
		}
		// Fallback wrap-around scan from a random offset for small/crowded prefixes.
		startRel, rErr := rand.Int(rand.Reader, span)
		if rErr != nil {
			startRel = big.NewInt(0)
		}
		for step := int64(0); step < 65536; step++ {
			stepBig := big.NewInt(step)
			if stepBig.Cmp(span) >= 0 {
				break
			}
			rel := new(big.Int).Add(startRel, stepBig)
			rel.Mod(rel, span)
			off := new(big.Int).Add(minOff, rel)
			if cidr, ipStr, ok := tryHost(off); ok {
				return cidr, ipStr, nil
			}
		}
		return "", "", errors.New("父网段内无可用 /128 地址")
	}

	subBits := prefixLen - parent.Bits()
	maxSubs := new(big.Int).Lsh(big.NewInt(1), uint(subBits))
	minIdx := big.NewInt(1) // Skip subnet 0 (where gateway / host primary IPs live)
	span := new(big.Int).Sub(maxSubs, minIdx)
	if span.Sign() <= 0 {
		return "", "", fmt.Errorf("父网段 %s 内无可用 /%d 子网", parent.String(), prefixLen)
	}
	shift := uint(128 - prefixLen)
	stepSize := new(big.Int).Lsh(big.NewInt(1), shift)

	trySub := func(idx *big.Int) (string, string, bool) {
		subBase := new(big.Int).Add(baseInt, new(big.Int).Mul(stepSize, idx))
		subAddr := bigIntToIPv6(subBase)
		if !parent.Contains(subAddr) {
			return "", "", false
		}
		cand := netip.PrefixFrom(subAddr, prefixLen).Masked()
		if overlapsOccupied(cand) {
			return "", "", false
		}
		cIP := bigIntToIPv6(new(big.Int).Add(subBase, big.NewInt(1)))
		return cand.String(), cIP.String(), true
	}

	for attempt := 0; attempt < 256; attempt++ {
		idx, rErr := randomBigIntInRange(minIdx, maxSubs)
		if rErr != nil {
			break
		}
		if cidr, cIP, ok := trySub(idx); ok {
			return cidr, cIP, nil
		}
	}
	// Fallback wrap-around scan from a random offset for small/crowded subnet spaces.
	startRel, rErr := rand.Int(rand.Reader, span)
	if rErr != nil {
		startRel = big.NewInt(0)
	}
	for step := int64(0); step < 65536; step++ {
		stepBig := big.NewInt(step)
		if stepBig.Cmp(span) >= 0 {
			break
		}
		rel := new(big.Int).Add(startRel, stepBig)
		rel.Mod(rel, span)
		idx := new(big.Int).Add(minIdx, rel)
		if cidr, cIP, ok := trySub(idx); ok {
			return cidr, cIP, nil
		}
	}
	return "", "", fmt.Errorf("父网段 %s 内无可用 /%d 子网", parent.String(), prefixLen)
}

// AllocatePeerFromPool allocates an available /128 IPv6 address from a discrete static IPv6 pool,
// excluding reserved host IPv6, gateways, forwarding-occupied IPs, and existing WireGuard peers.
func AllocatePeerFromPool(poolIPs []string, excludeIPs []string, existingPeers []model.WGPeer) (assignedCIDR, clientIP string, err error) {
	excluded := make(map[string]struct{}, len(excludeIPs))
	for _, s := range excludeIPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && a.Is6() {
			excluded[a.Unmap().String()] = struct{}{}
		}
	}
	var peerPrefixes []netip.Prefix
	for _, p := range existingPeers {
		if pref, err := netip.ParsePrefix(strings.TrimSpace(p.AssignedCIDR)); err == nil {
			peerPrefixes = append(peerPrefixes, pref.Masked())
		}
	}

	candidates := make([]netip.Addr, 0, len(poolIPs))
	seen := make(map[string]struct{}, len(poolIPs))
	for _, raw := range poolIPs {
		s := strings.TrimSpace(raw)
		if idx := strings.IndexByte(s, '/'); idx > 0 {
			s = s[:idx]
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !addr.Is6() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
			continue
		}
		canon := addr.String()
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		if _, skip := excluded[canon]; skip {
			continue
		}
		candPrefix := netip.PrefixFrom(addr, 128)
		conflict := false
		for _, occ := range peerPrefixes {
			if candPrefix.Overlaps(occ) {
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		candidates = append(candidates, addr)
	}

	if len(candidates) == 0 {
		return "", "", errors.New("可用独立 IPv6 池已耗尽（已保留默认主 IPv6，并排除被转发规则或现有节点占用的 IP）")
	}

	idx := 0
	if len(candidates) > 1 {
		if r, rErr := rand.Int(rand.Reader, big.NewInt(int64(len(candidates)))); rErr == nil {
			idx = int(r.Int64())
		}
	}
	chosen := candidates[idx]
	return netip.PrefixFrom(chosen, 128).String(), chosen.String(), nil
}

// AllocateNAT4IP allocates a private /32 IPv4 inside serverNAT4Subnet (10.66.66.2..254)
// for shared IPv4 NAT44 egress peers.
func AllocateNAT4IP(existingPeers []model.WGPeer) (assignedCIDR, clientIP string, err error) {
	used := make(map[string]struct{}, len(existingPeers)+2)
	used["10.66.66.0"] = struct{}{}
	used["10.66.66.1"] = struct{}{}
	used["10.66.66.255"] = struct{}{}
	for _, p := range existingPeers {
		for _, raw := range []string{p.AssignedCIDR, p.NAT4CIDR} {
			if pref, pErr := netip.ParsePrefix(strings.TrimSpace(raw)); pErr == nil && pref.Addr().Unmap().Is4() {
				used[pref.Addr().Unmap().String()] = struct{}{}
			}
		}
	}
	for host := 2; host <= 254; host++ {
		ipStr := fmt.Sprintf("10.66.66.%d", host)
		if _, taken := used[ipStr]; !taken {
			return ipStr + "/32", ipStr, nil
		}
	}
	return "", "", errors.New("IPv4 共享出口私网地址池 (10.66.66.0/24) 已满")
}

// AllocateNAT6IP allocates a private ULA /128 inside serverNAT6Subnet (fd52:5061:6e65:6c00::2..ffff)
// for shared IPv6 NAT66 egress peers when the host only has 1 public IPv6.
func AllocateNAT6IP(existingPeers []model.WGPeer) (assignedCIDR, clientIP string, err error) {
	base := netip.MustParsePrefix(serverNAT6Subnet).Addr()
	baseInt := ipv6ToBigInt(base)
	used := make(map[string]struct{}, len(existingPeers)+2)
	used[base.String()] = struct{}{}
	used[bigIntToIPv6(new(big.Int).Add(baseInt, big.NewInt(1))).String()] = struct{}{}
	for _, p := range existingPeers {
		if pref, pErr := netip.ParsePrefix(strings.TrimSpace(p.AssignedCIDR)); pErr == nil && pref.Addr().Unmap().Is6() {
			used[pref.Addr().Unmap().String()] = struct{}{}
		}
	}
	for host := int64(2); host <= 65535; host++ {
		ip := bigIntToIPv6(new(big.Int).Add(baseInt, big.NewInt(host)))
		ipStr := ip.String()
		if _, taken := used[ipStr]; !taken {
			return ipStr + "/128", ipStr, nil
		}
	}
	return "", "", errors.New("IPv6 共享出口 ULA 地址池已满")
}

// BuildClientConfig renders a complete client `wg-v6.conf` for IPv6 (public/NAT6) or IPv4 NAT egress.
func BuildClientConfig(cfg model.WGConfig, peer model.WGPeer, overridePrivateKey string) (string, error) {
	return BuildClientConfigWithEndpoint(cfg, peer, overridePrivateKey, "", false)
}

// BuildClientConfigWithEndpoint allows overriding endpoint/reverse behavior (used by auto-negotiation).
func BuildClientConfigWithEndpoint(cfg model.WGConfig, peer model.WGPeer, overridePrivateKey, overrideEndpoint string, forceReverse bool) (string, error) {
	priv := overridePrivateKey
	if priv == "" {
		priv = peer.PrivateKey
	}
	if priv == "" {
		priv = "<CLIENT_PRIVATE_KEY>"
	}
	if cfg.ServerPublicKey == "" {
		return "", errors.New("服务端 WireGuard 公钥尚未初始化")
	}

	isReverse := forceReverse || peer.ConnectMode == model.WGConnectReverse || peer.NegotiatedVia == "reverse_ipv4"
	endpoint := ""
	if !isReverse {
		epRaw := overrideEndpoint
		if epRaw == "" {
			epRaw = cfg.Endpoint
		}
		endpoint = FormatEndpoint(epRaw, cfg.ListenPort)
	}

	assignedPrefix, err := netip.ParsePrefix(peer.AssignedCIDR)
	if err != nil {
		return "", fmt.Errorf("无效分配网段 %q: %w", peer.AssignedCIDR, err)
	}
	clientIP := peer.ClientIP
	if clientIP == "" {
		clientIP = assignedPrefix.Addr().String()
	}
	addrWithMask := fmt.Sprintf("%s/%d", clientIP, assignedPrefix.Bits())

	mtu := cfg.MTU
	if mtu < 1280 || mtu > 1500 {
		mtu = 1420
	}

	prio := peer.Priority
	if prio == "" {
		prio = model.WGPriorityAuto
	}

	distMode := EffectiveDistMode(peer)
	isIPv4NAT := distMode == model.WGDistIPv4NAT

	var postUp, preDown, allowedIPs, stackLabel string
	if isIPv4NAT {
		var outerIPv4Host string
		if !isReverse {
			epHost := extractEndpointHost(endpoint)
			if a, err := netip.ParseAddr(epHost); err == nil && a.Unmap().Is4() {
				outerIPv4Host = a.Unmap().String()
			}
		}
		postUp, preDown = buildClientIPv4NATHooks(assignedPrefix.String(), prio, outerIPv4Host)
		allowedIPs = "0.0.0.0/0"
		stackLabel = "IPv4-Egress-Only (NAT4)"
	} else {
		// If connecting over IPv6 endpoint, pin a host /128 route via native gateway to prevent routing loops.
		var outerIPv6Host string
		if !isReverse {
			epHost := extractEndpointHost(endpoint)
			if a, err := netip.ParseAddr(epHost); err == nil && a.Unmap().Is6() {
				outerIPv6Host = a.Unmap().String()
			}
		}
		postUp, preDown = buildClientRoutingHooks(addrWithMask, assignedPrefix.String(), prio, outerIPv6Host)
		allowedIPs = "::/0"
		if distMode == model.WGDistIPv6NAT {
			stackLabel = "IPv6-Egress-Only (NAT6)"
		} else {
			stackLabel = "IPv6-Only"
		}
		if nat4CIDR := strings.TrimSpace(peer.NAT4CIDR); nat4CIDR != "" {
			var outerIPv4Host string
			if !isReverse {
				epHost := extractEndpointHost(endpoint)
				if a, err := netip.ParseAddr(epHost); err == nil && a.Unmap().Is4() {
					outerIPv4Host = a.Unmap().String()
				}
			}
			v4Up, v4Down := buildClientIPv4NATHooks(nat4CIDR, prio, outerIPv4Host)
			addrWithMask = addrWithMask + ", " + nat4CIDR
			allowedIPs = "::/0, 0.0.0.0/0"
			postUp = postUp + "; " + v4Up
			preDown = preDown + "; " + v4Down
			stackLabel = "IPv6 + IPv4-Egress (NAT4)"
		}
	}

	modeDesc := "forward (对端连本机)"
	if isReverse {
		modeDesc = "reverse (本机主动连对端)"
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("# V6Forge WireGuard Peer: %s\n", peer.Name))
	b.WriteString(fmt.Sprintf("# Assigned: %s | Priority: %s | Mode: %s | %s\n", peer.AssignedCIDR, prio, modeDesc, stackLabel))
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", priv))
	b.WriteString(fmt.Sprintf("Address = %s\n", addrWithMask))
	if isReverse {
		listenPort := peer.PeerPort
		if listenPort <= 0 || listenPort > 65535 {
			listenPort = 51820
		}
		b.WriteString(fmt.Sprintf("ListenPort = %d\n", listenPort))
	}
	b.WriteString(fmt.Sprintf("MTU = %d\n", mtu))
	b.WriteString("Table = off\n")
	b.WriteString(fmt.Sprintf("PostUp = %s\n", postUp))
	b.WriteString(fmt.Sprintf("PreDown = %s\n", preDown))
	b.WriteString("\n[Peer]\n")
	b.WriteString(fmt.Sprintf("PublicKey = %s\n", cfg.ServerPublicKey))
	if peer.PresharedKey != "" {
		b.WriteString(fmt.Sprintf("PresharedKey = %s\n", peer.PresharedKey))
	}
	if !isReverse {
		b.WriteString(fmt.Sprintf("Endpoint = %s\n", endpoint))
	}
	b.WriteString(fmt.Sprintf("AllowedIPs = %s\n", allowedIPs))
	if !isReverse {
		b.WriteString("PersistentKeepalive = 25\n")
	}
	return b.String(), nil
}

func buildClientIPv4NATHooks(assignedCIDR string, prio model.WGPriorityMode, outerIPv4Host string) (postUp, preDown string) {
	tbl := clientV4RouteTableID
	origTbl := clientV4OrigTableID
	var pinUp, pinDown string
	if outerIPv4Host != "" {
		pinUp = fmt.Sprintf(
			`ORIG=$(ip -4 route get %s 2>/dev/null | head -n1); DEV=$(echo "$ORIG" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}'); GW=$(echo "$ORIG" | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1);exit}}'); [ -n "$DEV" ] && [ "$DEV" != "%%i" ] && { [ -n "$GW" ] && ip -4 route replace %s/32 via "$GW" dev "$DEV" || ip -4 route replace %s/32 dev "$DEV"; } || true; `,
			outerIPv4Host, outerIPv4Host, outerIPv4Host,
		)
		pinDown = fmt.Sprintf("ip -4 route del %s/32 2>/dev/null || true; ", outerIPv4Host)
	}
	// Preserve original IPv4 inbound reply routing in origTbl so SSH/services on existing IPv4 never drop.
	keepOrigUp := fmt.Sprintf(
		`ORIG4=$(ip -4 route get 1.1.1.1 2>/dev/null | head -n1); ODEV=$(echo "$ORIG4" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}'); OGW=$(echo "$ORIG4" | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1);exit}}'); OSRC=$(echo "$ORIG4" | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1);exit}}'); if [ -n "$ODEV" ] && [ "$ODEV" != "%%i" ] && [ -n "$OSRC" ]; then [ -n "$OGW" ] && ip -4 route replace default via "$OGW" dev "$ODEV" table %d || ip -4 route replace default dev "$ODEV" table %d; ip -4 rule del from "$OSRC"/32 lookup %d 2>/dev/null || true; ip -4 rule add from "$OSRC"/32 lookup %d priority 900; fi; `,
		origTbl, origTbl, origTbl, origTbl,
	)
	keepOrigDown := fmt.Sprintf("ip -4 rule del priority 900 lookup %d 2>/dev/null || true; ip -4 route flush table %d 2>/dev/null || true; ", origTbl, origTbl)

	metric := 50
	if prio == model.WGPriorityDeprecated {
		metric = 2048
	}
	postUp = fmt.Sprintf(
		"%s%sip -4 route replace default dev %%i table %d; ip -4 rule del from %s lookup %d 2>/dev/null || true; ip -4 rule add from %s lookup %d priority 1000; ip -4 route replace default dev %%i metric %d",
		pinUp, keepOrigUp, tbl, assignedCIDR, tbl, assignedCIDR, tbl, metric,
	)
	preDown = fmt.Sprintf(
		"%s%sip -4 rule del from %s lookup %d 2>/dev/null || true; ip -4 route del default dev %%i table %d 2>/dev/null || true; ip -4 route del default dev %%i metric 50 2>/dev/null || true; ip -4 route del default dev %%i metric 2048 2>/dev/null || true",
		pinDown, keepOrigDown, assignedCIDR, tbl, tbl,
	)
	return postUp, preDown
}

func buildClientRoutingHooks(addrWithMask, assignedCIDR string, prio model.WGPriorityMode, outerIPv6Host string) (postUp, preDown string) {
	tbl := clientRouteTableID
	var pinUp, pinDown string
	if outerIPv6Host != "" {
		// Pin outer WG IPv6 endpoint to native gateway before adding WG default route (prevents routing loops).
		pinUp = fmt.Sprintf(
			"ORIG=$(ip -6 route get %s 2>/dev/null | head -n1); "+
				"DEV=$(echo \"$ORIG\" | awk '{for(i=1;i<=NF;i++) if($i==\"dev\"){print $(i+1);exit}}'); "+
				"GW=$(echo \"$ORIG\" | awk '{for(i=1;i<=NF;i++) if($i==\"via\"){print $(i+1);exit}}'); "+
				"[ -n \"$DEV\" ] && [ \"$DEV\" != \"%%i\" ] && { [ -n \"$GW\" ] && ip -6 route replace %s/128 via \"$GW\" dev \"$DEV\" || ip -6 route replace %s/128 dev \"$DEV\"; } || true; ",
			outerIPv6Host, outerIPv6Host, outerIPv6Host,
		)
		pinDown = fmt.Sprintf("ip -6 route del %s/128 2>/dev/null || true; ", outerIPv6Host)
	}

	switch prio {
	case model.WGPriorityAuto:
		// Auto-detect native IPv6 at interface up:
		// if a non-%i default IPv6 route exists -> deprecated (preferred_lft 0 + metric 2048);
		// otherwise (IPv4-only host) -> preferred (metric 50, normal source address).
		postUp = pinUp + fmt.Sprintf(
			"ip -6 route replace default dev %%i table %d; "+
				"ip -6 rule del from %s lookup %d 2>/dev/null || true; "+
				"ip -6 rule add from %s lookup %d priority 1000; "+
				"if ip -6 route show default 2>/dev/null | grep -vq \"dev %%i\"; then "+
				"ip -6 addr change %s dev %%i preferred_lft 0; ip -6 route replace default dev %%i metric 2048; "+
				"else ip -6 route replace default dev %%i metric 50; fi",
			tbl, assignedCIDR, tbl, assignedCIDR, tbl, addrWithMask,
		)
		preDown = pinDown + fmt.Sprintf(
			"ip -6 rule del from %s lookup %d 2>/dev/null || true; "+
				"ip -6 route del default dev %%i table %d 2>/dev/null || true; "+
				"ip -6 route del default dev %%i metric 50 2>/dev/null || true; "+
				"ip -6 route del default dev %%i metric 2048 2>/dev/null || true",
			assignedCIDR, tbl, tbl,
		)
	case model.WGPriorityPreferred:
		postUp = pinUp + fmt.Sprintf(
			"ip -6 route replace default dev %%i table %d; "+
				"ip -6 rule del from %s lookup %d 2>/dev/null || true; "+
				"ip -6 rule add from %s lookup %d priority 1000; "+
				"ip -6 route replace default dev %%i metric 50",
			tbl, assignedCIDR, tbl, assignedCIDR, tbl,
		)
		preDown = pinDown + fmt.Sprintf(
			"ip -6 rule del from %s lookup %d 2>/dev/null || true; "+
				"ip -6 route del default dev %%i table %d 2>/dev/null || true; "+
				"ip -6 route del default dev %%i metric 50 2>/dev/null || true",
			assignedCIDR, tbl, tbl,
		)
	case model.WGPriorityInboundOnly:
		postUp = pinUp + fmt.Sprintf(
			"ip -6 addr change %s dev %%i preferred_lft 0; "+
				"ip -6 route replace default dev %%i table %d; "+
				"ip -6 rule del from %s lookup %d 2>/dev/null || true; "+
				"ip -6 rule add from %s lookup %d priority 1000",
			addrWithMask, tbl, assignedCIDR, tbl, assignedCIDR, tbl,
		)
		preDown = pinDown + fmt.Sprintf(
			"ip -6 rule del from %s lookup %d 2>/dev/null || true; "+
				"ip -6 route del default dev %%i table %d 2>/dev/null || true",
			assignedCIDR, tbl, tbl,
		)
	default:
		postUp = pinUp + fmt.Sprintf(
			"ip -6 addr change %s dev %%i preferred_lft 0; "+
				"ip -6 route replace default dev %%i table %d; "+
				"ip -6 rule del from %s lookup %d 2>/dev/null || true; "+
				"ip -6 rule add from %s lookup %d priority 1000; "+
				"ip -6 route replace default dev %%i metric 2048",
			addrWithMask, tbl, assignedCIDR, tbl, assignedCIDR, tbl,
		)
		preDown = pinDown + fmt.Sprintf(
			"ip -6 rule del from %s lookup %d 2>/dev/null || true; "+
				"ip -6 route del default dev %%i table %d 2>/dev/null || true; "+
				"ip -6 route del default dev %%i metric 2048 2>/dev/null || true",
			assignedCIDR, tbl, tbl,
		)
	}
	return postUp, preDown
}

// OfflineClientUninstallCommand returns a concise command to cleanly uninstall wg-v6 on any peer.
func OfflineClientUninstallCommand() string {
	return `sudo wg-v6-uninstall 2>/dev/null || sudo bash -c 'wg-quick down wg-v6 2>/dev/null; ip link del wg-v6 2>/dev/null; ip -6 route flush table 51820 2>/dev/null; rm -f /etc/wireguard/wg-v6.*'`
}

// BuildClientUninstallScript generates a full bash script that tears down wg-v6 on the remote peer,
// cleans up all policy routing and config files, and optionally notifies the panel to unenroll the peer.
func BuildClientUninstallScript(panelBaseURL, token string) string {
	base := strings.TrimRight(strings.TrimSpace(panelBaseURL), "/")
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 权限运行 (sudo bash)"
  exit 1
fi

PANEL_URL=%q
AUTH_TOKEN=%q
WG_IFACE="wg-v6"
CONF_FILE="/etc/wireguard/${WG_IFACE}.conf"
KEY_FILE="/etc/wireguard/${WG_IFACE}.key"

PUB_KEY=""
if command -v wg >/dev/null 2>&1; then
  if [[ -s "${KEY_FILE}" ]]; then
    PUB_KEY="$(wg pubkey < "${KEY_FILE}" 2>/dev/null || true)"
  elif [[ -s "${CONF_FILE}" ]]; then
    PRIV_TMP="$(awk -F'= ' '/^PrivateKey = /{print $2; exit}' "${CONF_FILE}" | tr -d '[:space:]')"
    if [[ -n "${PRIV_TMP}" ]]; then
      PUB_KEY="$(printf '%%s\n' "${PRIV_TMP}" | wg pubkey 2>/dev/null || true)"
    fi
  fi
fi

echo "[1/3] 停止并禁用 WireGuard IPv6 隧道 (${WG_IFACE})..."
wg-quick down "${WG_IFACE}" >/dev/null 2>&1 || true
ip link del dev "${WG_IFACE}" >/dev/null 2>&1 || true
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable "wg-quick@${WG_IFACE}" >/dev/null 2>&1 || true
fi

echo "[2/3] 清理策略路由表 (table 51820) 与本地配置文件..."
while read -r pref; do
  [[ -n "${pref}" ]] && ip -6 rule del pref "${pref}" >/dev/null 2>&1 || true
done < <(ip -6 rule show 2>/dev/null | awk '/lookup 51820/{gsub(":", "", $1); print $1}')
ip -6 route flush table 51820 >/dev/null 2>&1 || true
rm -f "${CONF_FILE}" "${KEY_FILE}" /usr/local/bin/wg-v6-uninstall

echo "[3/3] 通知面板移除本节点..."
if [[ -n "${PANEL_URL}" && -n "${AUTH_TOKEN}" && -n "${PUB_KEY}" ]] && command -v curl >/dev/null 2>&1; then
  PAYLOAD="$(printf '{"token":"%%s","public_key":"%%s"}' "${AUTH_TOKEN}" "${PUB_KEY}")"
  if curl -fsS --max-time 8 -X POST -H 'Content-Type: application/json' -d "${PAYLOAD}" "${PANEL_URL}/api/wg/unenroll" >/dev/null 2>&1; then
    echo "已同步通知面板清理服务端节点与 NDP 代理。"
  else
    echo "提示：未能连接面板同步清理（可能已被管理员删除或网络不可达），本机已彻底清理完成。"
  fi
else
  echo "本机清理完成。"
fi

echo "=================================================="
echo " IPv6 WireGuard (${WG_IFACE}) 卸载完成！"
echo "=================================================="
`, base, token)
}

// BuildPeerInstallScript creates a ready-to-run self-contained offline bash installation script
// for a pre-created peer (works for both forward and reverse modes with zero panel reachability needed).
func BuildPeerInstallScript(cfg model.WGConfig, peer model.WGPeer) (string, error) {
	clientConf, err := BuildClientConfig(cfg, peer, "")
	if err != nil {
		return "", err
	}
	wgIface := "wg-v6"
	reverseNote := ""
	if peer.ConnectMode == model.WGConnectReverse || peer.NegotiatedVia == "reverse_ipv4" {
		port := peer.PeerPort
		if port <= 0 {
			port = 51820
		}
		reverseNote = fmt.Sprintf("\necho \" 反向模式: 请确保本机防火墙/安全组已放行 UDP %d，服务端将主动连接本机\"", port)
	}
	localUninstall := BuildClientUninstallScript("", "")
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 权限运行 (sudo bash)"
  exit 1
fi

install_wg_tools() {
  if command -v wg >/dev/null 2>&1 && command -v wg-quick >/dev/null 2>&1; then
    echo "[1/3] wireguard-tools 已安装，跳过。"
    return 0
  fi
  echo "[1/3] 正在安装 wireguard-tools..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y -qq wireguard-tools iproute2
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q wireguard-tools iproute
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q wireguard-tools iproute
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache wireguard-tools iproute2
  else
    echo "无法自动安装 wireguard-tools，请手动安装后重试"
    exit 1
  fi
}

install_wg_tools

echo "[2/3] 写入 /etc/wireguard/%s.conf ..."
mkdir -p /etc/wireguard
chmod 700 /etc/wireguard
cat >"/etc/wireguard/%s.conf" <<'EOF_WG_CONF'
%sEOF_WG_CONF
chmod 600 "/etc/wireguard/%s.conf"

cat >/usr/local/bin/wg-v6-uninstall <<'EOF_WG_UNINSTALL'
%sEOF_WG_UNINSTALL
chmod 755 /usr/local/bin/wg-v6-uninstall

echo "[3/3] 启动 WireGuard IPv6 隧道并设置开机自启..."
wg-quick down %s >/dev/null 2>&1 || true
wg-quick up %s
if command -v systemctl >/dev/null 2>&1; then
  systemctl enable "wg-quick@%s" >/dev/null 2>&1 || true
fi

echo "=================================================="
echo " IPv6 WireGuard 接入完成！"
echo " 分配地址: %s"
echo " 优先模式: %s"
echo " 查看状态: wg show %s"
echo " 一键卸载: sudo wg-v6-uninstall"%s
echo "=================================================="
`, wgIface, wgIface, clientConf, wgIface, localUninstall, wgIface, wgIface, wgIface, peer.AssignedCIDR, peer.Priority, wgIface, reverseNote), nil
}

// BuildEnrollBootstrapScript generates the intelligent 3-stage auto-negotiation bootstrap script.
// Works through Cloudflare Orange Cloud (https://xxx.xx) or direct panel IP:port.
// Negotiation order:
//   1) Forward IPv4 (peer -> server public/NAT-mapped IPv4)
//   2) Forward IPv6 (peer -> server [primary IPv6]:port, with outer /128 route pin)
//   3) Reverse IPv4 (server outbound NAT IPv4 -> peer public IPv4:peerPort)
// If all candidates fail, outputs a step-by-step diagnostic report explaining the exact cause.
func BuildEnrollBootstrapScript(panelBaseURL, authToken, peerName string, priority model.WGPriorityMode, prefixLen int, connectMode model.WGConnectMode, peerPort int, trafficLimitGB float64, fixedPrivKey string) string {
	base := strings.TrimRight(strings.TrimSpace(panelBaseURL), "/")
	if priority == "" {
		priority = model.WGPriorityAuto
	}
	if prefixLen <= 0 {
		prefixLen = 128
	}
	if connectMode == "" {
		connectMode = model.WGConnectAuto
	}
	if peerPort <= 0 || peerPort > 65535 {
		peerPort = 51820
	}
	trafficLimitStr := "0"
	if trafficLimitGB > 0 && !math.IsNaN(trafficLimitGB) && !math.IsInf(trafficLimitGB, 0) {
		trafficLimitStr = strconv.FormatFloat(trafficLimitGB, 'f', -1, 64)
	}
	localUninstall := BuildClientUninstallScript(base, authToken)
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 权限运行 (sudo bash)"
  exit 1
fi

PANEL_URL=%q
AUTH_TOKEN=%q
REQ_NAME=%q
REQ_PRIORITY=%q
REQ_PREFIX=%d
REQ_MODE=%q
PEER_PORT=%d
REQ_TRAFFIC_LIMIT_GB=%s
FIXED_PRIV_KEY=%q
WG_IFACE="wg-v6"
CONF_FILE="/etc/wireguard/${WG_IFACE}.conf"
KEY_FILE="/etc/wireguard/${WG_IFACE}.key"

if [[ -z "${REQ_NAME}" ]]; then
  REQ_NAME="$(hostname -s 2>/dev/null || hostname || echo node)"
fi
REQ_NAME="$(printf '%%s' "${REQ_NAME}" | tr -cd 'A-Za-z0-9._-')"
if [[ -z "${REQ_NAME}" ]]; then
  REQ_NAME="node"
fi

if ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1; then
  echo "[1/4] 正在安装 wireguard-tools..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y -qq wireguard-tools iproute2 curl
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q wireguard-tools iproute curl
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q wireguard-tools iproute curl
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache wireguard-tools iproute2 curl
  else
    echo "请先手动安装 wireguard-tools 后重试"
    exit 1
  fi
else
  echo "[1/4] wireguard-tools 已安装，跳过。"
fi

echo "[2/4] 准备 WireGuard 密钥并探测本机网络能力..."
mkdir -p /etc/wireguard
chmod 700 /etc/wireguard
if [[ -n "${FIXED_PRIV_KEY}" ]]; then
  PRIV_KEY="${FIXED_PRIV_KEY}"
  printf '%%s\n' "${PRIV_KEY}" >"${KEY_FILE}"
  chmod 600 "${KEY_FILE}"
elif [[ -s "${KEY_FILE}" ]]; then
  PRIV_KEY="$(cat "${KEY_FILE}")"
else
  PRIV_KEY="$(wg genkey)"
  printf '%%s\n' "${PRIV_KEY}" >"${KEY_FILE}"
  chmod 600 "${KEY_FILE}"
fi
PUB_KEY="$(printf '%%s\n' "${PRIV_KEY}" | wg pubkey)"

cat >/usr/local/bin/wg-v6-uninstall <<'EOF_WG_UNINSTALL'
%sEOF_WG_UNINSTALL
chmod 755 /usr/local/bin/wg-v6-uninstall

detect_public_ipv4() {
  local ip=""
  for url in "https://api.ipify.org" "https://ipv4.icanhazip.com" "https://ifconfig.me/ip"; do
    ip="$(curl -4fsS --max-time 3 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      echo "${ip}"
      return 0
    fi
  done
  return 0
}

has_native_ipv6() {
  ip -6 route get 2606:4700:4700::1111 >/dev/null 2>&1
}

has_native_ipv4() {
  ip -4 route get 1.1.1.1 >/dev/null 2>&1
}

HAS_NATIVE_V6=0
if has_native_ipv6; then HAS_NATIVE_V6=1; fi
HAS_NATIVE_V4=0
if has_native_ipv4; then HAS_NATIVE_V4=1; fi
HAS_V4_JSON="false"
[[ "${HAS_NATIVE_V4}" -eq 1 ]] && HAS_V4_JSON="true"
HAS_V6_JSON="false"
[[ "${HAS_NATIVE_V6}" -eq 1 ]] && HAS_V6_JSON="true"
MY_PUB_V4="$(detect_public_ipv4)"

echo "[3/4] 向面板控制面 (${PANEL_URL}) 申请地址与协商参数..."
PAYLOAD="$(printf '{"token":"%%s","name":"%%s","public_key":"%%s","priority":"%%s","prefix_len":%%d,"connect_mode":"%%s","peer_port":%%d,"traffic_limit_gb":%%s,"has_ipv4":%%s,"has_ipv6":%%s,"format":"negotiate"}' \
  "${AUTH_TOKEN}" "${REQ_NAME}" "${PUB_KEY}" "${REQ_PRIORITY}" "${REQ_PREFIX}" "${REQ_MODE}" "${PEER_PORT}" "${REQ_TRAFFIC_LIMIT_GB}" "${HAS_V4_JSON}" "${HAS_V6_JSON}")"

RESP_FILE="$(mktemp)"
trap 'rm -f "${RESP_FILE}"' EXIT
HTTP_CODE="$(curl -sS -o "${RESP_FILE}" -w '%%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  -d "${PAYLOAD}" \
  "${PANEL_URL}/api/wg/enroll")"

if [[ "${HTTP_CODE}" != "200" ]]; then
  echo "向面板申请失败 (HTTP ${HTTP_CODE}):"
  cat "${RESP_FILE}"
  echo ""
  exit 1
fi

get_kv() {
  awk -F= -v k="$1" '$1==k {sub(/^[^=]*=/, ""); print; exit}' "${RESP_FILE}"
}

ASSIGNED_CIDR="$(get_kv ASSIGNED_CIDR)"
ADDR_WITH_MASK="$(get_kv ADDR_WITH_MASK)"
DIST_MODE="$(get_kv DIST_MODE)"
NAT4_CIDR="$(get_kv NAT4_CIDR)"
SERVER_PUBKEY="$(get_kv SERVER_PUBKEY)"
PSK="$(get_kv PSK)"
MTU_VAL="$(get_kv MTU)"
PRIO_MODE="$(get_kv PRIORITY)"
SERVER_V4_EP="$(get_kv SERVER_V4_EP)"
SERVER_V4_EXT_EP="$(get_kv SERVER_V4_EXT_EP)"
SERVER_V6_EP="$(get_kv SERVER_V6_EP)"
SERVER_V6_EXT_EP="$(get_kv SERVER_V6_EXT_EP)"
SERVER_V6_HOST="$(get_kv SERVER_V6_HOST)"
SERVER_IS_NAT_V4="$(get_kv SERVER_IS_NAT_V4)"
SERVER_HAS_OUT_V4="$(get_kv SERVER_HAS_OUT_V4)"
NEG_MODE="$(get_kv CONNECT_MODE)"
[[ -z "${MTU_VAL}" ]] && MTU_VAL="1420"
[[ -z "${PRIO_MODE}" ]] && PRIO_MODE="auto"
[[ -z "${NEG_MODE}" ]] && NEG_MODE="${REQ_MODE}"
[[ -z "${DIST_MODE}" ]] && DIST_MODE="ipv6_public"

PRIO_DESC="${PRIO_MODE}"
if [[ "${DIST_MODE}" == "ipv4_nat" ]]; then
  PRIO_DESC="IPv4 共享出口 (NAT4)"
elif [[ "${PRIO_MODE}" == "auto" ]]; then
  if [[ "${HAS_NATIVE_V6}" -eq 1 ]]; then
    PRIO_DESC="auto (检测到原生 IPv6 → deprecated 只入/兜底出)"
  else
    PRIO_DESC="auto (无原生 IPv6 → preferred 正常双栈出入)"
  fi
fi

write_wg_conf() {
  local mode="$1"      # forward | reverse
  local ep="$2"        # endpoint for forward mode
  local pin_v6="$3"    # outer server ipv6 to pin (for forward_ipv6)
  local post_up="" pre_down="" allowed_ips="::/0" stack_label="IPv6-Only"

  if [[ "${DIST_MODE}" == "ipv4_nat" ]]; then
    allowed_ips="0.0.0.0/0"
    stack_label="IPv4-Egress-Only (NAT4)"
    local pin_v4="" pin_up="" pin_down=""
    if [[ "${mode}" == "forward" && -n "${ep}" && "${ep}" != \[* ]]; then
      pin_v4="${ep%%:*}"
    fi
    if [[ -n "${pin_v4}" && "${pin_v4}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      pin_up="ORIG=\$(ip -4 route get ${pin_v4} 2>/dev/null | head -n1); DEV=\$(echo \"\$ORIG\" | awk '{for(i=1;i<=NF;i++) if(\$i==\"dev\"){print \$(i+1);exit}}'); GW=\$(echo \"\$ORIG\" | awk '{for(i=1;i<=NF;i++) if(\$i==\"via\"){print \$(i+1);exit}}'); [ -n \"\$DEV\" ] && [ \"\$DEV\" != \"%%i\" ] && { [ -n \"\$GW\" ] && ip -4 route replace ${pin_v4}/32 via \"\$GW\" dev \"\$DEV\" || ip -4 route replace ${pin_v4}/32 dev \"\$DEV\"; } || true; "
      pin_down="ip -4 route del ${pin_v4}/32 2>/dev/null || true; "
    fi
    local keep_orig_up="ORIG4=\$(ip -4 route get 1.1.1.1 2>/dev/null | head -n1); ODEV=\$(echo \"\$ORIG4\" | awk '{for(i=1;i<=NF;i++) if(\$i==\"dev\"){print \$(i+1);exit}}'); OGW=\$(echo \"\$ORIG4\" | awk '{for(i=1;i<=NF;i++) if(\$i==\"via\"){print \$(i+1);exit}}'); OSRC=\$(echo \"\$ORIG4\" | awk '{for(i=1;i<=NF;i++) if(\$i==\"src\"){print \$(i+1);exit}}'); if [ -n \"\$ODEV\" ] && [ \"\$ODEV\" != \"%%i\" ] && [ -n \"\$OSRC\" ]; then [ -n \"\$OGW\" ] && ip -4 route replace default via \"\$OGW\" dev \"\$ODEV\" table 51822 || ip -4 route replace default dev \"\$ODEV\" table 51822; ip -4 rule del from \"\$OSRC\"/32 lookup 51822 2>/dev/null || true; ip -4 rule add from \"\$OSRC\"/32 lookup 51822 priority 900; fi; "
    local keep_orig_down="ip -4 rule del priority 900 lookup 51822 2>/dev/null || true; ip -4 route flush table 51822 2>/dev/null || true; "
    local v4_metric=50
    [[ "${PRIO_MODE}" == "deprecated" ]] && v4_metric=2048
    post_up="${pin_up}${keep_orig_up}ip -4 route replace default dev %%i table 51821; ip -4 rule del from ${ASSIGNED_CIDR} lookup 51821 2>/dev/null || true; ip -4 rule add from ${ASSIGNED_CIDR} lookup 51821 priority 1000; ip -4 route replace default dev %%i metric ${v4_metric}"
    pre_down="${pin_down}${keep_orig_down}ip -4 rule del from ${ASSIGNED_CIDR} lookup 51821 2>/dev/null || true; ip -4 route del default dev %%i table 51821 2>/dev/null || true; ip -4 route del default dev %%i metric 50 2>/dev/null || true; ip -4 route del default dev %%i metric 2048 2>/dev/null || true"
  else
    [[ "${DIST_MODE}" == "ipv6_nat" ]] && stack_label="IPv6-Egress-Only (NAT6)"
    local pin_up="" pin_down=""
    if [[ -n "${pin_v6}" ]]; then
      pin_up="ORIG=\$(ip -6 route get ${pin_v6} 2>/dev/null | head -n1); DEV=\$(echo \"\$ORIG\" | awk '{for(i=1;i<=NF;i++) if(\$i==\"dev\"){print \$(i+1);exit}}'); GW=\$(echo \"\$ORIG\" | awk '{for(i=1;i<=NF;i++) if(\$i==\"via\"){print \$(i+1);exit}}'); [ -n \"\$DEV\" ] && [ \"\$DEV\" != \"%%i\" ] && { [ -n \"\$GW\" ] && ip -6 route replace ${pin_v6}/128 via \"\$GW\" dev \"\$DEV\" || ip -6 route replace ${pin_v6}/128 dev \"\$DEV\"; } || true; "
      pin_down="ip -6 route del ${pin_v6}/128 2>/dev/null || true; "
    fi
    if [[ "${PRIO_MODE}" == "auto" ]]; then
      post_up="${pin_up}ip -6 route replace default dev %%i table 51820; ip -6 rule del from ${ASSIGNED_CIDR} lookup 51820 2>/dev/null || true; ip -6 rule add from ${ASSIGNED_CIDR} lookup 51820 priority 1000; if ip -6 route show default 2>/dev/null | grep -vq \"dev %%i\"; then ip -6 addr change ${ADDR_WITH_MASK} dev %%i preferred_lft 0; ip -6 route replace default dev %%i metric 2048; else ip -6 route replace default dev %%i metric 50; fi"
      pre_down="${pin_down}ip -6 rule del from ${ASSIGNED_CIDR} lookup 51820 2>/dev/null || true; ip -6 route del default dev %%i table 51820 2>/dev/null || true; ip -6 route del default dev %%i metric 50 2>/dev/null || true; ip -6 route del default dev %%i metric 2048 2>/dev/null || true"
    elif [[ "${PRIO_MODE}" == "preferred" ]]; then
      post_up="${pin_up}ip -6 route replace default dev %%i table 51820; ip -6 rule del from ${ASSIGNED_CIDR} lookup 51820 2>/dev/null || true; ip -6 rule add from ${ASSIGNED_CIDR} lookup 51820 priority 1000; ip -6 route replace default dev %%i metric 50"
      pre_down="${pin_down}ip -6 rule del from ${ASSIGNED_CIDR} lookup 51820 2>/dev/null || true; ip -6 route del default dev %%i table 51820 2>/dev/null || true; ip -6 route del default dev %%i metric 50 2>/dev/null || true"
    elif [[ "${PRIO_MODE}" == "inbound_only" ]]; then
      post_up="${pin_up}ip -6 addr change ${ADDR_WITH_MASK} dev %%i preferred_lft 0; ip -6 route replace default dev %%i table 51820; ip -6 rule del from ${ASSIGNED_CIDR} lookup 51820 2>/dev/null || true; ip -6 rule add from ${ASSIGNED_CIDR} lookup 51820 priority 1000"
      pre_down="${pin_down}ip -6 rule del from ${ASSIGNED_CIDR} lookup 51820 2>/dev/null || true; ip -6 route del default dev %%i table 51820 2>/dev/null || true"
    else
      post_up="${pin_up}ip -6 addr change ${ADDR_WITH_MASK} dev %%i preferred_lft 0; ip -6 route replace default dev %%i table 51820; ip -6 rule del from ${ASSIGNED_CIDR} lookup 51820 2>/dev/null || true; ip -6 rule add from ${ASSIGNED_CIDR} lookup 51820 priority 1000; ip -6 route replace default dev %%i metric 2048"
      pre_down="${pin_down}ip -6 rule del from ${ASSIGNED_CIDR} lookup 51820 2>/dev/null || true; ip -6 route del default dev %%i table 51820 2>/dev/null || true; ip -6 route del default dev %%i metric 2048 2>/dev/null || true"
    fi
  fi

  local iface_addr="${ADDR_WITH_MASK}"
  if [[ "${DIST_MODE}" != "ipv4_nat" && -n "${NAT4_CIDR}" ]]; then
    iface_addr="${ADDR_WITH_MASK}, ${NAT4_CIDR}"
    allowed_ips="::/0, 0.0.0.0/0"
    stack_label="IPv6 + IPv4-Egress (NAT4)"
    local v4_metric=50
    [[ "${PRIO_MODE}" == "deprecated" ]] && v4_metric=2048
    local v4_up="ip -4 route replace default dev %%i table 51821; ip -4 rule del from ${NAT4_CIDR} lookup 51821 2>/dev/null || true; ip -4 rule add from ${NAT4_CIDR} lookup 51821 priority 1000; ip -4 route replace default dev %%i metric ${v4_metric}"
    local v4_down="ip -4 rule del from ${NAT4_CIDR} lookup 51821 2>/dev/null || true; ip -4 route del default dev %%i table 51821 2>/dev/null || true; ip -4 route del default dev %%i metric 50 2>/dev/null || true; ip -4 route del default dev %%i metric 2048 2>/dev/null || true"
    post_up="${post_up}; ${v4_up}"
    pre_down="${pre_down}; ${v4_down}"
  fi

  {
    echo "# V6Forge WireGuard Peer: ${REQ_NAME}"
    echo "# Assigned: ${ASSIGNED_CIDR} | Priority: ${PRIO_MODE} | Mode: ${mode} | ${stack_label}"
    echo "[Interface]"
    echo "PrivateKey = ${PRIV_KEY}"
    echo "Address = ${iface_addr}"
    if [[ "${mode}" == "reverse" ]]; then
      echo "ListenPort = ${PEER_PORT}"
    fi
    echo "MTU = ${MTU_VAL}"
    echo "Table = off"
    echo "PostUp = ${post_up}"
    echo "PreDown = ${pre_down}"
    echo ""
    echo "[Peer]"
    echo "PublicKey = ${SERVER_PUBKEY}"
    if [[ -n "${PSK}" ]]; then
      echo "PresharedKey = ${PSK}"
    fi
    if [[ "${mode}" == "forward" ]]; then
      echo "Endpoint = ${ep}"
    fi
    echo "AllowedIPs = ${allowed_ips}"
    if [[ "${mode}" == "forward" ]]; then
      echo "PersistentKeepalive = 25"
    fi
  } >"${CONF_FILE}"
  chmod 600 "${CONF_FILE}"
}

wait_for_handshake() {
  local max_sec="$1"
  local i hs
  for ((i=1; i<=max_sec; i++)); do
    sleep 1
    hs="$(wg show "${WG_IFACE}" latest-handshakes 2>/dev/null | awk '{print $2; exit}' || echo 0)"
    if [[ -n "${hs}" && "${hs}" =~ ^[0-9]+$ && "${hs}" -gt 0 ]]; then
      return 0
    fi
  done
  return 1
}

confirm_mode() {
  local via="$1"
  local body
  body="$(printf '{"token":"%%s","public_key":"%%s","negotiated_via":"%%s"}' "${AUTH_TOKEN}" "${PUB_KEY}" "${via}")"
  curl -fsS --max-time 5 -X POST -H 'Content-Type: application/json' -d "${body}" "${PANEL_URL}/api/wg/enroll/confirm" >/dev/null 2>&1 || true
}

echo "[4/4] 开始自动协商最佳 WireGuard 连接方式..."
DIAG_LOG=()
CONNECTED_VIA=""

# Stage 1: Forward IPv4 (probe both external NAT-mapped UDP port and original listen port if configured)
if [[ "${NEG_MODE}" != "reverse" ]]; then
  V4_CANDS=()
  [[ -n "${SERVER_V4_EXT_EP}" ]] && V4_CANDS+=("${SERVER_V4_EXT_EP}")
  [[ -n "${SERVER_V4_EP}" && "${SERVER_V4_EP}" != "${SERVER_V4_EXT_EP}" ]] && V4_CANDS+=("${SERVER_V4_EP}")
  if [[ "${#V4_CANDS[@]}" -gt 0 ]]; then
    for cand_ep in "${V4_CANDS[@]}"; do
      echo " -> [尝试 1/3] 正向 IPv4 直连 (${cand_ep})..."
      write_wg_conf "forward" "${cand_ep}" ""
      wg-quick down "${WG_IFACE}" >/dev/null 2>&1 || true
      wg-quick up "${WG_IFACE}" >/dev/null 2>&1 || true
      if wait_for_handshake 5; then
        CONNECTED_VIA="forward_ipv4"
        confirm_mode "${CONNECTED_VIA}"
        break
      else
        DIAG_LOG+=("❌ [1/3 正向 IPv4] 连接 ${cand_ep} 握手超时：请检查服务端防火墙是否放行对应 UDP 端口，或 NAT 端口映射是否配置正确")
        wg-quick down "${WG_IFACE}" >/dev/null 2>&1 || true
      fi
    done
  else
    if [[ "${SERVER_IS_NAT_V4}" == "true" ]]; then
      DIAG_LOG+=("⏭️ [1/3 正向 IPv4] 跳过：服务端为 NAT/内网 IPv4 且未配置外部 UDP 映射端口")
    else
      DIAG_LOG+=("⏭️ [1/3 正向 IPv4] 跳过：服务端未配置 IPv4 入口")
    fi
  fi
fi

# Stage 2: Forward IPv6 (probe both external UDP port and original listen port if configured)
if [[ -z "${CONNECTED_VIA}" && "${NEG_MODE}" != "reverse" ]]; then
  V6_CANDS=()
  [[ -n "${SERVER_V6_EXT_EP}" ]] && V6_CANDS+=("${SERVER_V6_EXT_EP}")
  [[ -n "${SERVER_V6_EP}" && "${SERVER_V6_EP}" != "${SERVER_V6_EXT_EP}" ]] && V6_CANDS+=("${SERVER_V6_EP}")
  if [[ "${#V6_CANDS[@]}" -eq 0 ]]; then
    DIAG_LOG+=("⏭️ [2/3 正向 IPv6] 跳过：服务端未探测到可用主 IPv6 入口")
  elif [[ "${HAS_NATIVE_V6}" -ne 1 ]]; then
    DIAG_LOG+=("⏭️ [2/3 正向 IPv6] 跳过：本机没有原生 IPv6 连通性，无法通过 IPv6 直连服务端")
  else
    for cand_ep in "${V6_CANDS[@]}"; do
      echo " -> [尝试 2/3] 正向 IPv6 直连 (${cand_ep})..."
      write_wg_conf "forward" "${cand_ep}" "${SERVER_V6_HOST}"
      wg-quick down "${WG_IFACE}" >/dev/null 2>&1 || true
      wg-quick up "${WG_IFACE}" >/dev/null 2>&1 || true
      if wait_for_handshake 5; then
        CONNECTED_VIA="forward_ipv6"
        confirm_mode "${CONNECTED_VIA}"
        break
      else
        DIAG_LOG+=("❌ [2/3 正向 IPv6] 连接 ${cand_ep} 握手超时：请检查服务端 IPv6 防火墙是否放行对应 UDP 端口")
        wg-quick down "${WG_IFACE}" >/dev/null 2>&1 || true
      fi
    done
  fi
fi

# Stage 3: Reverse IPv4 (server outbound NAT IPv4 -> peer public IPv4:PEER_PORT)
if [[ -z "${CONNECTED_VIA}" && "${NEG_MODE}" != "forward" ]]; then
  if [[ "${SERVER_HAS_OUT_V4}" != "true" ]]; then
    DIAG_LOG+=("❌ [3/3 反向 IPv4] 无法启用：服务端无 IPv4 出站路由（纯 IPv6 机器），无法主动回连本机 IPv4")
  elif [[ -z "${MY_PUB_V4}" ]]; then
    DIAG_LOG+=("❌ [3/3 反向 IPv4] 无法启用：本机未探测到公网 IPv4（本机可能也是无公网入口的 NAT IPv4）")
  else
    echo " -> [尝试 3/3] 反向连接：本机监听 UDP ${PEER_PORT} (${MY_PUB_V4}:${PEER_PORT})，请求服务端主动连入..."
    write_wg_conf "reverse" "" ""
    wg-quick down "${WG_IFACE}" >/dev/null 2>&1 || true
    wg-quick up "${WG_IFACE}" >/dev/null 2>&1 || true
    REV_BODY="$(printf '{"token":"%%s","public_key":"%%s","peer_endpoint":"%%s:%%d","peer_port":%%d}' \
      "${AUTH_TOKEN}" "${PUB_KEY}" "${MY_PUB_V4}" "${PEER_PORT}" "${PEER_PORT}")"
    REV_ERR="$(mktemp)"
    REV_CODE="$(curl -sS -o "${REV_ERR}" -w '%%{http_code}' -X POST -H 'Content-Type: application/json' -d "${REV_BODY}" "${PANEL_URL}/api/wg/enroll/reverse" || echo 000)"
    if [[ "${REV_CODE}" != "200" ]]; then
      DIAG_LOG+=("❌ [3/3 反向 IPv4] 面板启用反向连接失败 (HTTP ${REV_CODE}): $(cat "${REV_ERR}")")
      rm -f "${REV_ERR}"
      wg-quick down "${WG_IFACE}" >/dev/null 2>&1 || true
    else
      rm -f "${REV_ERR}"
      if wait_for_handshake 7; then
        CONNECTED_VIA="reverse_ipv4"
      else
        DIAG_LOG+=("❌ [3/3 反向 IPv4] 服务端已向 ${MY_PUB_V4}:${PEER_PORT} 发起连接但握手超时：请检查本机防火墙/云厂商安全组是否放行 UDP ${PEER_PORT}，或本机是否处于无法入站的 NAT IPv4 后")
        wg-quick down "${WG_IFACE}" >/dev/null 2>&1 || true
      fi
    fi
  fi
fi

if [[ -z "${CONNECTED_VIA}" ]]; then
  echo "=================================================="
  echo " ❌ WireGuard 自动协商失败，未能建立有效握手！"
  echo "--------------------------------------------------"
  for line in "${DIAG_LOG[@]}"; do
    echo " ${line}"
  done
  echo "--------------------------------------------------"
  echo " 排查建议："
  echo " 1. 若服务端有公网 IPv4 / NAT 映射：确保服务端已放行对应 UDP 端口并在面板正确填写「公网IPv4:外部映射端口」；"
  echo " 2. 若本机有公网 IPv4（服务端为只出不进 NAT IPv4）：请在本机云厂商安全组 / ufw 放行 UDP ${PEER_PORT} 后重试；"
  echo " 3. 若需卸载清理本机残留配置，运行：sudo wg-v6-uninstall"
  echo "=================================================="
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl enable "wg-quick@${WG_IFACE}" >/dev/null 2>&1 || true
fi

echo "=================================================="
echo " ✅ IPv6 WireGuard 协商并接入成功！"
echo " 节点名称: ${REQ_NAME}"
echo " 连接方式: ${CONNECTED_VIA}"
echo " 分配地址: ${ASSIGNED_CIDR}"
echo " 优先模式: ${PRIO_DESC}"
echo " 查看状态: wg show ${WG_IFACE}"
echo " 一键卸载: sudo wg-v6-uninstall"
echo "=================================================="
`, base, authToken, peerName, string(priority), prefixLen, string(connectMode), peerPort, trafficLimitStr, fixedPrivKey, localUninstall)
}

func parseWGDump(dump string, now time.Time) map[string]PeerLiveStats {
	out := make(map[string]PeerLiveStats)
	lines := strings.Split(strings.TrimSpace(dump), "\n")
	// First line is interface; subsequent lines are peers:
	// pubkey \t psk \t endpoint \t allowed_ips \t latest_handshake \t rx \t tx \t keepalive
	for i := 1; i < len(lines); i++ {
		cols := strings.Split(lines[i], "\t")
		if len(cols) < 7 {
			continue
		}
		pub := strings.TrimSpace(cols[0])
		ep := strings.TrimSpace(cols[2])
		if ep == "(none)" {
			ep = ""
		}
		hs, _ := strconv.ParseInt(strings.TrimSpace(cols[4]), 10, 64)
		rx, _ := strconv.ParseInt(strings.TrimSpace(cols[5]), 10, 64)
		tx, _ := strconv.ParseInt(strings.TrimSpace(cols[6]), 10, 64)
		online := hs > 0 && now.Sub(time.Unix(hs, 0)) <= 3*time.Minute
		out[pub] = PeerLiveStats{
			Endpoint:        ep,
			LatestHandshake: hs,
			RxBytes:         rx,
			TxBytes:         tx,
			Online:          online,
		}
	}
	return out
}

func ipv6ToBigInt(addr netip.Addr) *big.Int {
	b := addr.As16()
	return new(big.Int).SetBytes(b[:])
}

func bigIntToIPv6(n *big.Int) netip.Addr {
	raw := n.Bytes()
	var buf [16]byte
	if len(raw) >= 16 {
		copy(buf[:], raw[len(raw)-16:])
	} else {
		copy(buf[16-len(raw):], raw)
	}
	return netip.AddrFrom16(buf)
}

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	return runCmdEnv(timeout, nil, name, args...)
}

func runCmdEnv(timeout time.Duration, extraEnv []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s failed: %v (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
