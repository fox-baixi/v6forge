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
	res.Message = fmt.Sprintf("检测通过：随机测试地址 %s 已通过 %s 成功连通公网 IPv6 (%s)，确认拥有完整 %s 分发权限", probeIP, iface, target, p.String())
	return res
}
