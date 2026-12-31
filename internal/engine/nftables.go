package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fox-baixi/v6forge/internal/model"
)

const NftTableName = "v6forge"

// NftablesEngine manages an isolated `table inet v6forge` for kernel-level
// full-port, large port-range, and high-throughput NAT forwarding on Debian.
type NftablesEngine struct {
	mu         sync.Mutex
	dataDir    string
	scriptPath string
	ruleCount  int
	lastError  string
}

func NewNftablesEngine(dataDir string) *NftablesEngine {
	return &NftablesEngine{
		dataDir:    dataDir,
		scriptPath: filepath.Join(dataDir, "nftables.nft"),
	}
}

func (n *NftablesEngine) ScriptPath() string {
	return n.scriptPath
}

// BuildScript generates an atomic nftables script and returns (script, resolvedMap, activeRuleCount, error).
// Global protected ports (SSH/panel/settings.ProtectedPorts) are applied ONLY to wildcard
// listeners (0.0.0.0 / ::) and host primary IPs; dedicated non-primary sub-IPs only exclude
// ports explicitly specified in rule.ExcludePorts.
func (n *NftablesEngine) BuildScript(settings model.Settings, rules []model.Rule, primaryIPs ...string) (string, map[string]string, int, error) {
	resolvedMap := make(map[string]string)
	primarySet := make(map[netip.Addr]struct{}, len(primaryIPs))
	for _, raw := range primaryIPs {
		ipStr := strings.Split(strings.TrimSpace(raw), "/")[0]
		if a, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err == nil {
			primarySet[a.Unmap()] = struct{}{}
		}
	}

	var preLines []string
	var postLines []string
	activeCount := 0

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}

		// Determine listen family (ipv4 or ipv6)
		listenIP := strings.TrimSpace(rule.ListenIP)
		family, listenAddr, isWildcard, err := parseNftListen(listenIP)
		if err != nil {
			return "", nil, 0, fmt.Errorf("规则 %q 监听地址无效: %w", rule.Name, err)
		}

		// Resolve remote host to matching IP family
		remoteIP, err := resolveHostForFamily(strings.TrimSpace(rule.RemoteHost), family)
		if err != nil {
			return "", nil, 0, fmt.Errorf("规则 %q 目标 %q 解析失败: %w", rule.Name, rule.RemoteHost, err)
		}
		resolvedMap[rule.ID] = remoteIP.String()

		// Validate optional through_ip (SNAT source)
		var snatIP netip.Addr
		hasSNAT := false
		if strings.TrimSpace(rule.ThroughIP) != "" {
			parsed, err := netip.ParseAddr(strings.TrimSpace(rule.ThroughIP))
			if err != nil {
				return "", nil, 0, fmt.Errorf("规则 %q 出口 IP %q 无效", rule.Name, rule.ThroughIP)
			}
			parsed = parsed.Unmap()
			if (family == "ip" && !parsed.Is4()) || (family == "ip6" && !parsed.Is6()) {
				return "", nil, 0, fmt.Errorf("规则 %q 的出口 IP (%s) 必须与监听 IP 协议族一致 (nftables 同族 NAT 限制)", rule.Name, parsed.String())
			}
			snatIP = parsed
			hasSNAT = true
		}

		protos := expandProtos(rule.Protocol)
		applyGlobalProtection := isWildcard
		if !isWildcard {
			_, applyGlobalProtection = primarySet[listenAddr.Unmap()]
		}
		excluded := collectExcludedPorts(settings, rule, applyGlobalProtection)

		for _, proto := range protos {
			matchParts := []string{}
			if !isWildcard {
				matchParts = append(matchParts, fmt.Sprintf("%s daddr %s", family, listenAddr.String()))
			}

			var dnatTarget string
			switch rule.PortMode {
			case model.PortModeAll:
				if len(excluded) > 0 {
					matchParts = append(matchParts, fmt.Sprintf("%s dport != { %s }", proto, joinInts(excluded)))
				} else {
					matchParts = append(matchParts, fmt.Sprintf("meta l4proto %s", proto))
				}
				dnatTarget = fmt.Sprintf("dnat %s to %s", family, remoteIP.String())

			case model.PortModeRange:
				start, end, err := parsePortRange(rule.ListenPort)
				if err != nil {
					return "", nil, 0, fmt.Errorf("规则 %q: %w", rule.Name, err)
				}
				matchParts = append(matchParts, fmt.Sprintf("%s dport %d-%d", proto, start, end))
				dnatTarget = fmt.Sprintf("dnat %s to %s", family, remoteIP.String())

			case model.PortModeList:
				ports, err := parsePortList(rule.ListenPort)
				if err != nil {
					return "", nil, 0, fmt.Errorf("规则 %q: %w", rule.Name, err)
				}
				matchParts = append(matchParts, fmt.Sprintf("%s dport { %s }", proto, joinInts(ports)))
				dnatTarget = fmt.Sprintf("dnat %s to %s", family, remoteIP.String())

			case model.PortModeSingle, "":
				lp, err := parsePort(rule.ListenPort)
				if err != nil {
					return "", nil, 0, fmt.Errorf("规则 %q 监听端口无效: %w", rule.Name, err)
				}
				rp := lp
				if strings.TrimSpace(rule.RemotePort) != "" {
					rp, err = parsePort(rule.RemotePort)
					if err != nil {
						return "", nil, 0, fmt.Errorf("规则 %q 目标端口无效: %w", rule.Name, err)
					}
				}
				matchParts = append(matchParts, fmt.Sprintf("%s dport %d", proto, lp))
				if family == "ip6" {
					dnatTarget = fmt.Sprintf("dnat ip6 to [%s]:%d", remoteIP.String(), rp)
				} else {
					dnatTarget = fmt.Sprintf("dnat ip to %s:%d", remoteIP.String(), rp)
				}
			default:
				return "", nil, 0, fmt.Errorf("未知端口模式: %s", rule.PortMode)
			}

			comment := fmt.Sprintf("rule:%s", rule.ID)
			preLines = append(preLines, fmt.Sprintf("        %s %s comment %q", strings.Join(matchParts, " "), dnatTarget, comment))

			// Postrouting SNAT / masquerade so return packets flow back through this Linux host
			postMatch := []string{fmt.Sprintf("%s daddr %s", family, remoteIP.String()), fmt.Sprintf("meta l4proto %s", proto)}
			if strings.TrimSpace(rule.OutIface) != "" {
				postMatch = append(postMatch, fmt.Sprintf("oifname %q", strings.TrimSpace(rule.OutIface)))
			}
			if hasSNAT {
				postLines = append(postLines, fmt.Sprintf("        %s snat %s to %s comment %q", strings.Join(postMatch, " "), family, snatIP.String(), comment))
			} else {
				postLines = append(postLines, fmt.Sprintf("        %s masquerade comment %q", strings.Join(postMatch, " "), comment))
			}
		}
		activeCount++
	}

	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Auto-generated by v6forge. Isolated table so existing firewall rules remain untouched.\n\n")
	b.WriteString(fmt.Sprintf("table inet %s\n", NftTableName))
	b.WriteString(fmt.Sprintf("delete table inet %s\n\n", NftTableName))

	if activeCount > 0 {
		b.WriteString(fmt.Sprintf("table inet %s {\n", NftTableName))
		b.WriteString("    chain prerouting {\n")
		b.WriteString("        type nat hook prerouting priority dstnat; policy accept;\n")
		for _, line := range preLines {
			b.WriteString(line + "\n")
		}
		b.WriteString("    }\n\n")
		b.WriteString("    chain postrouting {\n")
		b.WriteString("        type nat hook postrouting priority srcnat; policy accept;\n")
		for _, line := range postLines {
			b.WriteString(line + "\n")
		}
		b.WriteString("    }\n")
		b.WriteString("}\n")
	}

	return b.String(), resolvedMap, activeCount, nil
}

// Apply writes the nftables script and atomically loads it with `nft -f`.
func (n *NftablesEngine) Apply(settings model.Settings, rules []model.Rule, primaryIPs ...string) (map[string]string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	script, resolvedMap, count, err := n.BuildScript(settings, rules, primaryIPs...)
	if err != nil {
		n.lastError = err.Error()
		return nil, err
	}
	if err := os.MkdirAll(n.dataDir, 0o755); err != nil {
		n.lastError = err.Error()
		return nil, err
	}
	if err := os.WriteFile(n.scriptPath, []byte(script), 0o644); err != nil {
		n.lastError = err.Error()
		return nil, err
	}
	n.ruleCount = count

	if runtime.GOOS != "linux" {
		n.lastError = "非 Linux 环境仅生成 nftables 规则，不执行内核加载"
		return resolvedMap, nil
	}

	if _, err := exec.LookPath("nft"); err != nil {
		if count == 0 {
			n.lastError = ""
			return resolvedMap, nil
		}
		n.lastError = "系统未安装 nftables (请运行 apt install -y nftables)"
		return nil, errors.New(n.lastError)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "-f", n.scriptPath).CombinedOutput()
	if err != nil {
		n.lastError = fmt.Sprintf("加载 nftables 规则失败: %v (%s)", err, strings.TrimSpace(string(out)))
		return nil, errors.New(n.lastError)
	}

	n.lastError = ""
	return resolvedMap, nil
}

// Flush removes the panel's isolated nftables table.
func (n *NftablesEngine) Flush() {
	if runtime.GOOS != "linux" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "nft", "delete", "table", "inet", NftTableName).Run()
}

// Status reports nftables availability and rule count.
func (n *NftablesEngine) Status() (available bool, version string, count int, lastErr string) {
	if _, err := exec.LookPath("nft"); err == nil {
		available = true
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "nft", "-v").CombinedOutput()
		if err == nil {
			version = strings.TrimSpace(string(out))
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return available, version, n.ruleCount, n.lastError
}

func parseNftListen(listenIP string) (family string, addr netip.Addr, isWildcard bool, err error) {
	if listenIP == "" || listenIP == "0.0.0.0" {
		return "ip", netip.IPv4Unspecified(), true, nil
	}
	if listenIP == "::" {
		return "ip6", netip.IPv6Unspecified(), true, nil
	}
	parsed, err := netip.ParseAddr(listenIP)
	if err != nil {
		return "", netip.Addr{}, false, fmt.Errorf("无效监听 IP %q", listenIP)
	}
	parsed = parsed.Unmap()
	if parsed.Is4() {
		return "ip", parsed, false, nil
	}
	return "ip6", parsed, false, nil
}

func resolveHostForFamily(host, family string) (netip.Addr, error) {
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if parsed, err := netip.ParseAddr(host); err == nil {
		parsed = parsed.Unmap()
		if family == "ip" && !parsed.Is4() {
			return netip.Addr{}, errors.New("nftables IPv4 规则的目标地址必须是 IPv4（跨协议 v4↔v6 请使用 realm 引擎）")
		}
		if family == "ip6" && !parsed.Is6() {
			return netip.Addr{}, errors.New("nftables IPv6 规则的目标地址必须是 IPv6（跨协议 v4↔v6 请使用 realm 引擎）")
		}
		return parsed, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	network := "ip4"
	if family == "ip6" {
		network = "ip6"
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("域名 %q 无法解析到 %s 地址", host, network)
	}
	return ips[0].Unmap(), nil
}

func expandProtos(p model.Protocol) []string {
	switch p {
	case model.ProtoTCP:
		return []string{"tcp"}
	case model.ProtoUDP:
		return []string{"udp"}
	default:
		return []string{"tcp", "udp"}
	}
}

func collectExcludedPorts(settings model.Settings, rule model.Rule, applyGlobalProtection bool) []int {
	set := make(map[int]struct{})
	if applyGlobalProtection {
		if settings.SSHPort > 0 {
			set[settings.SSHPort] = struct{}{}
		}
		if settings.PanelPort > 0 {
			set[settings.PanelPort] = struct{}{}
		}
		for _, p := range settings.ProtectedPorts {
			if p >= 1 && p <= 65535 {
				set[p] = struct{}{}
			}
		}
	}
	if strings.TrimSpace(rule.ExcludePorts) != "" {
		for _, raw := range strings.Split(rule.ExcludePorts, ",") {
			if p, err := parsePort(raw); err == nil {
				set[p] = struct{}{}
			}
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func parsePortList(s string) ([]int, error) {
	parts := strings.Split(s, ",")
	var ports []int
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := parsePort(p)
		if err != nil {
			return nil, fmt.Errorf("无效端口 %q", p)
		}
		ports = append(ports, v)
	}
	if len(ports) == 0 {
		return nil, errors.New("端口列表不能为空")
	}
	sort.Ints(ports)
	return ports, nil
}

func joinInts(nums []int) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ", ")
}
