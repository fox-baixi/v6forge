package wg

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/netmgr"
)

var defaultIPv6ProbeTargets = []string{
	"[2606:4700:4700::1111]:443", // Cloudflare IPv6
	"[2001:4860:4860::8888]:443", // Google IPv6
	"[2606:4700:4700::1001]:53",  // Cloudflare DNS TCP
	"[2001:4860:4860::8844]:53",  // Google DNS TCP
}

// SetProbeDialFunc overrides the outbound dialer used during prefix permission probing (for tests).
func (m *Manager) SetProbeDialFunc(fn func(ctx context.Context, srcIP string) (string, error)) {
	m.probeDialFn = fn
}

// dialFromIPv6 tests whether a temporary non-primary IPv6 address can complete a real
// outbound TCP handshake to any public IPv6 endpoint concurrently within ctx deadline.
func dialFromIPv6(ctx context.Context, srcIP string) (string, error) {
	parsed := net.ParseIP(srcIP)
	if parsed == nil {
		return "", fmt.Errorf("无效测试 IPv6: %s", srcIP)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	type dialRes struct {
		target string
		err    error
	}
	ch := make(chan dialRes, len(defaultIPv6ProbeTargets))
	var wg sync.WaitGroup
	for _, target := range defaultIPv6ProbeTargets {
		wg.Add(1)
		go func(tgt string) {
			defer wg.Done()
			dialer := &net.Dialer{
				Timeout:   3500 * time.Millisecond,
				LocalAddr: &net.TCPAddr{IP: parsed},
			}
			conn, err := dialer.DialContext(probeCtx, "tcp6", tgt)
			if err == nil {
				_ = conn.Close()
				ch <- dialRes{target: tgt}
				return
			}
			ch <- dialRes{target: tgt, err: err}
		}(target)
	}
	go func() {
		wg.Wait()
		close(ch)
	}()

	var lastErr error
	for r := range ch {
		if r.err == nil {
			cancel()
			return r.target, nil
		}
		lastErr = r.err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无可用公网 IPv6 测试目标")
	}
	return "", lastErr
}

// bindDeprecatedProbeIP attaches a temporary /128 IPv6 with preferred_lft 0 so it
// never alters default outbound IPv6 source selection for any other host process.
func bindDeprecatedProbeIP(probeIP, iface string) error {
	_, err := runCmd(5*time.Second, "ip", "-6", "addr", "replace", probeIP+"/128", "dev", iface, "nodad", "preferred_lft", "0")
	if err != nil {
		_, err = runCmd(5*time.Second, "ip", "-6", "addr", "replace", probeIP+"/128", "dev", iface, "preferred_lft", "0")
	}
	return err
}

// ProbePrefixPermission tests whether the host truly has full routable permission
// on the given IPv6 prefix (beyond its single primary IPv6 address).
// It temporarily binds a random unused /128 inside the prefix (deprecated so it never
// affects host traffic), verifies outbound IPv6 connectivity concurrently, and unbinds it.
func (m *Manager) ProbePrefixPermission(prefixCIDR, iface string, excludeIPs []string) model.WGPrefixProbe {
	now := time.Now().UTC()
	prefixCIDR = strings.TrimSpace(prefixCIDR)
	iface = strings.TrimSpace(iface)

	res := model.WGPrefixProbe{
		Prefix:    prefixCIDR,
		Interface: iface,
		CheckedAt: now,
	}

	p, err := netip.ParsePrefix(prefixCIDR)
	if err != nil || !p.Addr().Is6() {
		res.Message = "未检测到有效的 IPv6 网段前缀（例如 /64），无法开放 IPv6 WireGuard 分发"
		return res
	}
	p = p.Masked()
	res.Prefix = p.String()

	if p.Bits() >= 128 {
		res.Message = fmt.Sprintf("当前仅为单地址 %s（无完整子网权限），IPv6 WireGuard 分发暂不开放", p.String())
		return res
	}
	if !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() {
		res.Message = fmt.Sprintf("网段 %s 不是公网 IPv6 前缀，无法对外分发", p.String())
		return res
	}
	if iface == "" {
		res.Message = "未指定绑定的物理网卡"
		return res
	}

	// Pick an unused random probe IP inside the prefix (never gateway / host primary / existing IP).
	ips, err := netmgr.GenerateIPsFromCIDR(netmgr.GenerateRequest{
		CIDR:    p.String(),
		Mode:    "random",
		Count:   1,
		Exclude: excludeIPs,
	})
	if err != nil || len(ips) == 0 {
		res.Message = fmt.Sprintf("无法在 %s 内生成空闲探测地址: %v", p.String(), err)
		return res
	}
	probeIP := ips[0]
	res.ProbeIP = probeIP

	if runtime.GOOS == "linux" && m.probeDialFn == nil {
		if err := bindDeprecatedProbeIP(probeIP, iface); err != nil {
			res.Message = fmt.Sprintf("在网卡 %s 临时绑定探测地址 %s 失败: %v", iface, probeIP, err)
			return res
		}
		defer func() {
			_ = m.netMgr.UnbindIP(probeIP, iface)
		}()
		// Brief wait for kernel route/neighbor readiness
		time.Sleep(200 * time.Millisecond)
	}

	dialFn := m.probeDialFn
	if dialFn == nil {
		dialFn = dialFromIPv6
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	target, err := dialFn(ctx, probeIP)
	if err != nil {
		res.Passed = false
		res.Message = fmt.Sprintf("未检测到完整的 %s 权限：随机地址 %s 无法完成公网 IPv6 通信（机房可能仅放行单条主 IPv6）。错误: %v", p.String(), probeIP, err)
		return res
	}

	res.Passed = true
	res.Mode = "prefix"
	res.Message = fmt.Sprintf("检测通过：随机测试地址 %s 已通过 %s 成功连通公网 IPv6 (%s)，确认拥有完整 %s 分发权限", probeIP, iface, target, p.String())
	return res
}

// ProbeStaticIPv6Pool checks whether a host without full /64 routed permission still has
// multiple discrete public IPv6 addresses (e.g. a few to a dozen static /128s).
// It always reserves 1 default IPv6 for the host itself and makes the remaining addresses
// available as a /128 WireGuard distribution pool.
func (m *Manager) ProbeStaticIPv6Pool(iface string, candidateIPs []string, attachedOnHost map[string]bool, reservedHint string, gateways map[string]string) model.WGPrefixProbe {
	now := time.Now().UTC()
	iface = strings.TrimSpace(iface)
	res := model.WGPrefixProbe{
		Interface: iface,
		CheckedAt: now,
	}
	if iface == "" {
		res.Message = "未指定绑定的物理网卡"
		return res
	}

	seen := make(map[string]struct{})
	valid := make([]string, 0, len(candidateIPs))
	for _, raw := range candidateIPs {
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
		if _, isGW := gateways[canon]; isGW {
			continue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		valid = append(valid, canon)
	}

	if len(valid) < 2 {
		if len(valid) == 1 {
			res.ReservedHostIPv6 = valid[0]
		}
		res.Message = fmt.Sprintf("未检测到完整子网权限，且本机仅发现 %d 条公网 IPv6（必须保留 1 条默认 IPv6 给宿主机自用），无法开放 WireGuard 分发", len(valid))
		return res
	}

	reserved := ""
	if hint := strings.TrimSpace(reservedHint); hint != "" {
		if a, err := netip.ParseAddr(hint); err == nil {
			canonHint := a.Unmap().String()
			if _, ok := seen[canonHint]; ok && (attachedOnHost == nil || attachedOnHost[canonHint]) {
				reserved = canonHint
			}
		}
	}
	// If no explicit hint, ask Linux kernel which IPv6 it actually uses as default outbound source
	// (`ip -6 route get`), because `ip addr` often lists newly-added extra IPv6s before the original primary IPv6.
	if reserved == "" && runtime.GOOS == "linux" && m.probeDialFn == nil {
		if defIP := detectDefaultOutboundIPv6(); defIP != "" {
			if _, ok := seen[defIP]; ok && (attachedOnHost == nil || attachedOnHost[defIP]) {
				reserved = defIP
			}
		}
	}
	if reserved == "" {
		reserved = valid[0]
		if attachedOnHost != nil && !attachedOnHost[reserved] {
			for _, ip := range valid {
				if attachedOnHost[ip] {
					reserved = ip
					break
				}
			}
		}
	}

	pool := make([]string, 0, len(valid)-1)
	var probeIP string
	for _, ip := range valid {
		if ip == reserved {
			continue
		}
		pool = append(pool, ip)
		if probeIP == "" && (attachedOnHost == nil || attachedOnHost[ip]) {
			probeIP = ip
		}
	}

	res.ReservedHostIPv6 = reserved
	res.StaticPoolIPs = pool
	res.ProbeIP = probeIP

	// Verify outbound connectivity from one currently-attached static IPv6 when available.
	if probeIP != "" && (m.probeDialFn != nil || runtime.GOOS == "linux") {
		dialFn := m.probeDialFn
		if dialFn == nil {
			dialFn = dialFromIPv6
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		target, err := dialFn(ctx, probeIP)
		if err != nil {
			res.Passed = false
			res.Message = fmt.Sprintf("检测到 %d 条独立 IPv6，但测试地址 %s 无法连通公网 IPv6: %v", len(valid), probeIP, err)
			return res
		}
		res.Passed = true
		res.Mode = "static_pool"
		res.Message = fmt.Sprintf("检测通过（独立 IPv6 池模式）：已保留默认主 IPv6 %s，可分发 %d 条独立 /128 IPv6（已验证 %s -> %s）", reserved, len(pool), probeIP, target)
		return res
	}

	res.Passed = true
	res.Mode = "static_pool"
	res.Message = fmt.Sprintf("检测通过（独立 IPv6 池模式）：已保留默认主 IPv6 %s，共 %d 条独立 /128 IPv6 可供分发", reserved, len(pool))
	return res
}

func detectDefaultOutboundIPv6() string {
	for _, dst := range []string{"2606:4700:4700::1111", "2001:4860:4860::8888"} {
		out, err := runCmd(3*time.Second, "ip", "-6", "route", "get", dst)
		if err != nil {
			continue
		}
		if src := parseRouteGetSrc(out); src != "" {
			return src
		}
	}
	return ""
}

func parseRouteGetSrc(out string) string {
	fields := strings.Fields(out)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "src" {
			if a, err := netip.ParseAddr(strings.TrimSpace(fields[i+1])); err == nil && a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() {
				return a.Unmap().String()
			}
		}
	}
	return ""
}

// ProbeSingleIPv6Egress checks whether a host with only 1 public IPv6 can still
// provide shared NAT66 IPv6 egress-only service via ULA + nftables masquerade.
func (m *Manager) ProbeSingleIPv6Egress(iface string, candidateIPs []string, gateways map[string]string) model.WGPrefixProbe {
	now := time.Now().UTC()
	iface = strings.TrimSpace(iface)
	res := model.WGPrefixProbe{
		Interface: iface,
		CheckedAt: now,
	}
	if iface == "" {
		res.Message = "未指定绑定的物理网卡"
		return res
	}

	var singleIP string
	for _, raw := range candidateIPs {
		s := strings.TrimSpace(raw)
		if idx := strings.IndexByte(s, '/'); idx > 0 {
			s = s[:idx]
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if !a.Is6() || !a.IsGlobalUnicast() || a.IsPrivate() {
			continue
		}
		canon := a.String()
		if _, isGW := gateways[canon]; isGW {
			continue
		}
		singleIP = canon
		break
	}
	if singleIP == "" {
		res.Message = "本机未检测到可用公网 IPv6"
		return res
	}
	res.ReservedHostIPv6 = singleIP
	res.ProbeIP = singleIP

	if m.probeDialFn != nil || runtime.GOOS == "linux" {
		dialFn := m.probeDialFn
		if dialFn == nil {
			dialFn = dialFromIPv6
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		target, err := dialFn(ctx, singleIP)
		if err != nil {
			res.Passed = false
			res.Message = fmt.Sprintf("本机单条 IPv6 (%s) 无法连通公网 IPv6: %v", singleIP, err)
			return res
		}
		res.Passed = true
		res.Mode = "nat6"
		res.Message = fmt.Sprintf("检测通过（单 IPv6 纯出口模式）：将通过 %s 提供共享 IPv6 出口（NAT66，已验证 -> %s）", singleIP, target)
		return res
	}

	res.Passed = true
	res.Mode = "nat6"
	res.Message = fmt.Sprintf("检测通过（单 IPv6 纯出口模式）：将通过 %s 提供共享 IPv6 出口（NAT66）", singleIP)
	return res
}

// DetectIPv4Egress detects whether the host has an IPv4 outbound interface and source IP
// capable of providing shared NAT44 IPv4 egress for WireGuard peers.
func DetectIPv4Egress(hostIfaces []model.SystemInterface) (available bool, iface string, outIP string) {
	if runtime.GOOS == "linux" {
		for _, dst := range []string{"1.1.1.1", "8.8.8.8"} {
			out, err := runCmd(3*time.Second, "ip", "-4", "route", "get", dst)
			if err != nil {
				continue
			}
			fields := strings.Fields(out)
			var dev, src string
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "dev" && dev == "" {
					dev = fields[i+1]
				}
				if fields[i] == "src" && src == "" {
					if a, err := netip.ParseAddr(strings.TrimSpace(fields[i+1])); err == nil && a.Unmap().Is4() {
						src = a.Unmap().String()
					}
				}
			}
			if dev != "" && src != "" {
				return true, dev, src
			}
		}
	}
	for _, nic := range hostIfaces {
		for _, raw := range nic.IPv4Addrs {
			s := strings.TrimSpace(strings.Split(raw, "/")[0])
			if a, err := netip.ParseAddr(s); err == nil && a.Unmap().Is4() && !a.IsLoopback() {
				return true, nic.Name, a.Unmap().String()
			}
		}
	}
	return false, "", ""
}

