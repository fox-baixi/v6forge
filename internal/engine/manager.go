package engine

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/netmgr"
	"github.com/fox-baixi/v6forge/internal/store"
)

// Manager coordinates both realm and nftables engines as a unified dual-engine controller.
type Manager struct {
	mu            sync.Mutex
	store         *store.Store
	netMgr        *netmgr.Manager
	realm         *RealmEngine
	nft           *NftablesEngine
	lastAppliedAt string
}

func NewManager(st *store.Store, nm *netmgr.Manager, dataDir string) *Manager {
	return &Manager{
		store:  st,
		netMgr: nm,
		realm:  NewRealmEngine(dataDir),
		nft:    NewNftablesEngine(dataDir),
	}
}

// ResolveEngine determines which engine executes a rule when Engine is "auto".
func ResolveEngine(rule model.Rule) model.EngineType {
	if rule.Engine == model.EngineRealm || rule.Engine == model.EngineNftables {
		return rule.Engine
	}
	switch rule.PortMode {
	case model.PortModeAll:
		return model.EngineNftables
	case model.PortModeRange:
		if start, end, err := parsePortRange(rule.ListenPort); err == nil && (end-start+1) > 100 {
			return model.EngineNftables
		}
		return model.EngineRealm
	default:
		return model.EngineRealm
	}
}

// ValidateRule checks rule fields before saving.
func ValidateRule(rule *model.Rule) error {
	rule.Name = strings.TrimSpace(rule.Name)
	rule.ListenIP = strings.TrimSpace(rule.ListenIP)
	rule.ListenPort = strings.TrimSpace(rule.ListenPort)
	rule.ThroughIP = strings.TrimSpace(rule.ThroughIP)
	rule.OutIface = strings.TrimSpace(rule.OutIface)
	rule.RemoteHost = strings.TrimSpace(rule.RemoteHost)
	rule.RemotePort = strings.TrimSpace(rule.RemotePort)

	if rule.Name == "" {
		return errors.New("规则名称不能为空")
	}
	if rule.RemoteHost == "" {
		return errors.New("转发目标（域名或 IP）不能为空")
	}
	if rule.Engine == "" {
		rule.Engine = model.EngineAuto
	}
	if rule.Protocol == "" {
		rule.Protocol = model.ProtoBoth
	}
	if rule.PortMode == "" {
		rule.PortMode = model.PortModeSingle
	}
	if rule.ListenIP != "" && rule.ListenIP != "0.0.0.0" && rule.ListenIP != "::" {
		if _, err := netip.ParseAddr(rule.ListenIP); err != nil {
			return fmt.Errorf("无效的监听 IP: %s", rule.ListenIP)
		}
	}
	if rule.ThroughIP != "" {
		if _, err := netip.ParseAddr(rule.ThroughIP); err != nil {
			return fmt.Errorf("无效的出口 IP: %s", rule.ThroughIP)
		}
	}

	resolved := ResolveEngine(*rule)
	rule.ResolvedEngine = resolved

	if resolved == model.EngineRealm {
		if _, err := expandRulePorts(*rule, MaxRealmExpandedPorts); err != nil {
			return err
		}
	} else {
		// Validate port format for nftables
		switch rule.PortMode {
		case model.PortModeSingle:
			if _, err := parsePort(rule.ListenPort); err != nil {
				return fmt.Errorf("监听端口无效: %w", err)
			}
			if rule.RemotePort != "" {
				if _, err := parsePort(rule.RemotePort); err != nil {
					return fmt.Errorf("目标端口无效: %w", err)
				}
			}
		case model.PortModeList:
			if _, err := parsePortList(rule.ListenPort); err != nil {
				return err
			}
		case model.PortModeRange:
			if _, _, err := parsePortRange(rule.ListenPort); err != nil {
				return err
			}
		case model.PortModeAll:
			// Always valid; protected ports will be excluded automatically
		default:
			return fmt.Errorf("未知端口模式: %s", rule.PortMode)
		}
	}
	return nil
}

// ApplyAll partitions rules into realm vs nftables and applies both engines.
func (m *Manager) ApplyAll() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	snap := m.store.Snapshot()
	var realmRules []model.Rule
	var nftRules []model.Rule

	for _, r := range snap.Rules {
		if !r.Enabled {
			continue
		}
		if ResolveEngine(r) == model.EngineNftables {
			nftRules = append(nftRules, r)
		} else {
			realmRules = append(realmRules, r)
		}
	}

	if len(nftRules) > 0 {
		_ = m.netMgr.EnsureKernelForwarding()
	}

	var errs []string
	if err := m.realm.Apply(snap.Settings, realmRules); err != nil {
		errs = append(errs, "realm: "+err.Error())
	}

	nftSettings := snap.Settings
	if snap.WireGuard.Enabled && snap.WireGuard.ListenPort >= 1 && snap.WireGuard.ListenPort <= 65535 {
		nftSettings.ProtectedPorts = append(append([]int(nil), snap.Settings.ProtectedPorts...), snap.WireGuard.ListenPort)
	}

	primaryIPs := m.hostPrimaryIPs(snap)
	resolvedMap, nftErr := m.nft.Apply(nftSettings, nftRules, primaryIPs...)
	if nftErr != nil {
		errs = append(errs, "nftables: "+nftErr.Error())
	} else {
		for id, ip := range resolvedMap {
			_ = m.store.UpdateRuleResolvedRemote(id, ip)
		}
	}

	m.lastAppliedAt = time.Now().Format("2006-01-02 15:04:05")
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, " | "))
	}
	return nil
}

// hostPrimaryIPs returns the host's primary IPv4/IPv6 addresses (excluding panel-extracted
// BindModeAddr sub-IPs and WireGuard virtual interfaces) so global protected ports only
// shield the host's primary IPs and wildcard listeners.
func (m *Manager) hostPrimaryIPs(snap model.AppState) []string {
	panelAddrBound := make(map[string]struct{})
	seen := make(map[string]struct{})
	out := make([]string, 0)

	for _, ip := range snap.ManagedIPs {
		a, err := netip.ParseAddr(strings.TrimSpace(ip.Address))
		if err != nil {
			continue
		}
		canon := a.Unmap().String()
		if ip.BindMode == model.BindModeAddr {
			panelAddrBound[canon] = struct{}{}
		} else if ip.BindMode == model.BindModeExisting {
			if _, dup := seen[canon]; !dup {
				seen[canon] = struct{}{}
				out = append(out, canon)
			}
		}
	}

	if m.netMgr == nil {
		return out
	}
	ifaces, err := m.netMgr.ScanSystemInterfaces()
	if err != nil {
		return out
	}
	wgIface := strings.TrimSpace(snap.WireGuard.Interface)
	if wgIface == "" {
		wgIface = "wg-v6"
	}
	addPrimary := func(cidr string) {
		raw := strings.Split(strings.TrimSpace(cidr), "/")[0]
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		canon := a.Unmap().String()
		if _, isSub := panelAddrBound[canon]; isSub {
			return
		}
		if _, dup := seen[canon]; dup {
			return
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	for _, iface := range ifaces {
		if iface.Name == "lo" || iface.Name == wgIface {
			continue
		}
		for _, cidr := range iface.IPv4Addrs {
			addPrimary(cidr)
		}
		for _, cidr := range iface.IPv6Addrs {
			addPrimary(cidr)
		}
	}
	return out
}

// SyncDDNS re-resolves domain targets used by nftables rules and reloads if any IP changed.
func (m *Manager) SyncDDNS() {
	snap := m.store.Snapshot()
	changed := false
	for _, r := range snap.Rules {
		if !r.Enabled || ResolveEngine(r) != model.EngineNftables {
			continue
		}
		// Skip literal IPs
		host := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(r.RemoteHost), "]"), "[")
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		family, _, _, err := parseNftListen(strings.TrimSpace(r.ListenIP))
		if err != nil {
			continue
		}
		resolved, err := resolveHostForFamily(host, family)
		if err != nil {
			continue
		}
		if resolved.String() != r.ResolvedRemote {
			changed = true
			break
		}
	}
	if changed {
		_ = m.ApplyAll()
	}
}

// Status returns combined status of both engines and Linux kernel forwarding flags.
func (m *Manager) Status() model.EngineStatus {
	settings := m.store.Settings()
	rInst, rVer, rRun, rPID, rCount, rErr := m.realm.Status(settings.RealmBinaryPath)
	nAvail, nVer, nCount, nErr := m.nft.Status()

	m.mu.Lock()
	lastApplied := m.lastAppliedAt
	m.mu.Unlock()

	return model.EngineStatus{
		RealmInstalled:   rInst,
		RealmVersion:     rVer,
		RealmRunning:     rRun,
		RealmPID:         rPID,
		RealmRuleCount:   rCount,
		RealmLastError:   rErr,
		NftAvailable:     nAvail,
		NftVersion:       nVer,
		NftRuleCount:     nCount,
		NftLastError:     nErr,
		IPv4Forward:      m.netMgr.ReadSysctlBool("net.ipv4.ip_forward"),
		IPv6Forward:      m.netMgr.ReadSysctlBool("net.ipv6.conf.all.forwarding"),
		IPv6NonLocalBind: m.netMgr.ReadSysctlBool("net.ipv6.ip_nonlocal_bind"),
		LastAppliedAt:    lastApplied,
	}
}

// PreviewConfigs returns the current generated realm.toml and nftables.nft contents.
func (m *Manager) PreviewConfigs() (realmTOML string, nftScript string) {
	if raw, err := os.ReadFile(m.realm.ConfigPath()); err == nil {
		realmTOML = string(raw)
	}
	if raw, err := os.ReadFile(m.nft.ScriptPath()); err == nil {
		nftScript = string(raw)
	}
	return realmTOML, nftScript
}

// RealmLogs returns recent realm log lines.
func (m *Manager) RealmLogs(lines int) string {
	return m.realm.ReadLogs(lines)
}

// Stop cleans up running child processes on panel shutdown.
func (m *Manager) Stop() {
	m.realm.Stop()
}

// StopRealm stops the running realm process (used before uninstalling realm).
func (m *Manager) StopRealm() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.realm.Stop()
}

// ClearNftTable flushes/deletes the panel's nftables table (used before uninstalling nftables).
func (m *Manager) ClearNftTable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, _ = m.nft.Apply(m.store.Settings(), nil)
}
