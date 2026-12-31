package netmgr

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/fox-baixi/v6forge/internal/model"
)

// Manager handles Debian network interface inspection, IP binding, and AnyIP routing.
type Manager struct{}

func NewManager() *Manager {
	return &Manager{}
}

// ScanSystemInterfaces inspects all host interfaces, IPv4/IPv6 addresses, and routed IPv6 prefixes.
func (m *Manager) ScanSystemInterfaces() ([]model.SystemInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}

	routePrefixes := m.scanIPv6RoutePrefixes()
	var result []model.SystemInterface

	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		si := model.SystemInterface{
			Name:      iface.Name,
			Flags:     iface.Flags.String(),
			IPv4Addrs: []string{},
			IPv6Addrs: []string{},
			Prefixes:  []string{},
		}
		prefixSeen := make(map[string]struct{})

		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			ones, _ := ipNet.Mask.Size()
			cidr := fmt.Sprintf("%s/%d", addr.String(), ones)

			if addr.Is4() {
				if addr.IsLoopback() {
					continue
				}
				si.IPv4Addrs = append(si.IPv4Addrs, cidr)
			} else if addr.Is6() {
				if addr.IsLoopback() || addr.IsLinkLocalUnicast() {
					continue
				}
				si.IPv6Addrs = append(si.IPv6Addrs, cidr)
				if ones < 128 {
					p := netip.PrefixFrom(addr, ones).Masked().String()
					if _, dup := prefixSeen[p]; !dup {
						prefixSeen[p] = struct{}{}
						si.Prefixes = append(si.Prefixes, p)
					}
				}
			}
		}

		// Merge routed prefixes detected from `ip -6 route`
		for _, p := range routePrefixes[iface.Name] {
			if _, dup := prefixSeen[p]; !dup {
				prefixSeen[p] = struct{}{}
				si.Prefixes = append(si.Prefixes, p)
			}
		}

		// Keep non-loopback interfaces, plus loopback only if it has AnyIP prefixes
		if iface.Flags&net.FlagLoopback != 0 && len(si.Prefixes) == 0 {
			continue
		}
		result = append(result, si)
	}
	return result, nil
}

// scanIPv6RoutePrefixes parses `ip -6 route show` on Linux to find routed /64, /56, /48, local AnyIP prefixes.
func (m *Manager) scanIPv6RoutePrefixes() map[string][]string {
	outMap := make(map[string][]string)
	if runtime.GOOS != "linux" {
		return outMap
	}
	out, err := runCmd(5*time.Second, "ip", "-6", "route", "show")
	if err != nil {
		return outMap
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		// Formats:
		// "2001:db8:1:2::/64 dev eth0 proto kernel ..."
		// "local 2001:db8:1:2::/64 dev lo ..."
		cidrStr := fields[0]
		if cidrStr == "local" || cidrStr == "anycast" || cidrStr == "unicast" {
			cidrStr = fields[1]
		}
		if !strings.Contains(cidrStr, "/") {
			continue
		}
		p, err := netip.ParsePrefix(cidrStr)
		if err != nil || !p.Addr().Is6() || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLoopback() || p.Addr().IsMulticast() {
			continue
		}
		if p.Bits() == 0 || p.Bits() >= 128 {
			continue
		}
		devName := ""
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "dev" {
				devName = fields[i+1]
				break
			}
		}
		if devName != "" {
			outMap[devName] = append(outMap[devName], p.Masked().String())
		}
	}
	return outMap
}

// ScanGatewayIPs returns all non-link-local IPv4/IPv6 gateway addresses from the routing table.
func (m *Manager) ScanGatewayIPs() map[string]string {
	gateways := make(map[string]string)
	if runtime.GOOS != "linux" {
		return gateways
	}
	for _, family := range []string{"-4", "-6"} {
		out, err := runCmd(5*time.Second, "ip", family, "route", "show")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] != "via" {
					continue
				}
				raw := strings.SplitN(fields[i+1], "%", 2)[0]
				addr, err := netip.ParseAddr(raw)
				if err != nil {
					continue
				}
				addr = addr.Unmap()
				if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
					continue
				}
				gateways[addr.String()] = "系统路由网关"
			}
		}
	}
	return gateways
}

// ScanHostIPs returns all non-loopback, non-link-local IPv4/IPv6 addresses currently assigned to host interfaces.
func (m *Manager) ScanHostIPs() map[string]string {
	hostIPs := make(map[string]string)
	ifaces, err := net.Interfaces()
	if err != nil {
		return hostIPs
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
				continue
			}
			hostIPs[addr.String()] = fmt.Sprintf("本机网卡已有 IP (%s)", iface.Name)
		}
	}
	return hostIPs
}

// BindIP attaches an IPv4 (/32) or IPv6 (/128) address to the specified Linux interface.
func (m *Manager) BindIP(address, iface string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil {
		return fmt.Errorf("无效 IP 地址: %w", err)
	}
	if iface == "" {
		return fmt.Errorf("必须指定绑定网卡")
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	if addr.Is6() {
		_, err = runCmd(5*time.Second, "ip", "-6", "addr", "replace", addr.String()+"/128", "dev", iface, "nodad")
		if err != nil {
			// Fallback without nodad if kernel/iproute2 version rejects it
			_, err = runCmd(5*time.Second, "ip", "-6", "addr", "replace", addr.String()+"/128", "dev", iface)
		}
		return err
	}
	_, err = runCmd(5*time.Second, "ip", "-4", "addr", "replace", addr.String()+"/32", "dev", iface)
	return err
}

// UnbindIP removes a bound IP from the specified Linux interface.
func (m *Manager) UnbindIP(address, iface string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil {
		return fmt.Errorf("无效 IP 地址: %w", err)
	}
	if iface == "" || runtime.GOOS != "linux" {
		return nil
	}
	if addr.Is6() {
		_, err = runCmd(5*time.Second, "ip", "-6", "addr", "del", addr.String()+"/128", "dev", iface)
		return err
	}
	_, err = runCmd(5*time.Second, "ip", "-4", "addr", "del", addr.String()+"/32", "dev", iface)
	return err
}

// AddAnyIPRoute adds `ip -6 route replace local <cidr> dev lo` and enables ip_nonlocal_bind.
func (m *Manager) AddAnyIPRoute(cidr, iface string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil || !p.Addr().Is6() {
		return fmt.Errorf("AnyIP 仅支持有效的 IPv6 CIDR (如 2001:db8::/64)")
	}
	if iface == "" {
		iface = "lo"
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	_ = m.SetSysctl("net.ipv6.ip_nonlocal_bind", "1")
	_, err = runCmd(5*time.Second, "ip", "-6", "route", "replace", "local", p.Masked().String(), "dev", iface)
	return err
}

// DelAnyIPRoute removes an AnyIP local route.
func (m *Manager) DelAnyIPRoute(cidr, iface string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil || !p.Addr().Is6() {
		return fmt.Errorf("无效的 IPv6 CIDR")
	}
	if iface == "" {
		iface = "lo"
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	_, err = runCmd(5*time.Second, "ip", "-6", "route", "del", "local", p.Masked().String(), "dev", iface)
	return err
}

// EnsureKernelForwarding enables IPv4/IPv6 forwarding and IPv6 nonlocal bind on Linux.
func (m *Manager) EnsureKernelForwarding() error {
	if runtime.GOOS != "linux" {
		return nil
	}
	var errs []string
	if err := m.SetSysctl("net.ipv4.ip_forward", "1"); err != nil {
		errs = append(errs, err.Error())
	}
	if err := m.SetSysctl("net.ipv6.conf.all.forwarding", "1"); err != nil {
		errs = append(errs, err.Error())
	}
	if err := m.SetSysctl("net.ipv6.ip_nonlocal_bind", "1"); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return fmt.Errorf("sysctl warnings: %s", strings.Join(errs, "; "))
	}
	return nil
}

// SetSysctl writes a kernel sysctl parameter.
func (m *Manager) SetSysctl(key, val string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	if err := os.WriteFile(path, []byte(val+"\n"), 0o644); err == nil {
		return nil
	}
	_, err := runCmd(3*time.Second, "sysctl", "-w", fmt.Sprintf("%s=%s", key, val))
	return err
}

// ReadSysctlBool reads a boolean sysctl from /proc/sys.
func (m *Manager) ReadSysctlBool(key string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "1"
}

// RestoreBindings re-applies persisted AnyIP routes and addr-bound IPs on startup.
func (m *Manager) RestoreBindings(routes []model.AnyIPRoute, ips []model.ManagedIP) []string {
	var warnings []string
	if len(routes) > 0 || len(ips) > 0 {
		if err := m.EnsureKernelForwarding(); err != nil {
			warnings = append(warnings, err.Error())
		}
	}
	for _, r := range routes {
		if err := m.AddAnyIPRoute(r.CIDR, r.Interface); err != nil {
			warnings = append(warnings, fmt.Sprintf("restore anyip %s: %v", r.CIDR, err))
		}
	}
	for _, ip := range ips {
		if ip.BindMode == model.BindModeAddr && ip.Bound && ip.Interface != "" {
			if err := m.BindIP(ip.Address, ip.Interface); err != nil {
				warnings = append(warnings, fmt.Sprintf("restore ip %s: %v", ip.Address, err))
			}
		}
	}
	return warnings
}

// CleanupBindings removes all panel-managed addr IPs (never touching "existing" host IPs)
// and deletes all persisted AnyIP local routes. Intended for clean uninstallation.
func (m *Manager) CleanupBindings(routes []model.AnyIPRoute, ips []model.ManagedIP) (unboundIPs int, removedRoutes int, warnings []string) {
	for _, ip := range ips {
		if ip.BindMode != model.BindModeAddr || ip.Interface == "" {
			continue
		}
		if err := m.UnbindIP(ip.Address, ip.Interface); err != nil {
			warnings = append(warnings, fmt.Sprintf("unbind ip %s on %s: %v", ip.Address, ip.Interface, err))
		} else {
			unboundIPs++
		}
	}
	for _, r := range routes {
		if r.CIDR == "" {
			continue
		}
		if err := m.DelAnyIPRoute(r.CIDR, r.Interface); err != nil {
			warnings = append(warnings, fmt.Sprintf("del anyip %s on %s: %v", r.CIDR, r.Interface, err))
		} else {
			removedRoutes++
		}
	}
	return unboundIPs, removedRoutes, warnings
}

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s failed: %v (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
