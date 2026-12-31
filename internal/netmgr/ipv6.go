package netmgr

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
)

// GenerateRequest configures how IPs are generated from a CIDR prefix (e.g. /64).
type GenerateRequest struct {
	CIDR            string   `json:"cidr"`                       // e.g. "2001:db8:1:2::/64"
	Mode            string   `json:"mode"`                       // "sequential", "random", "custom"
	Count           int      `json:"count"`                      // Number of IPs for sequential/random (max 500)
	StartHex        string   `json:"start_hex,omitempty"`        // Optional starting host offset for sequential, e.g. "10" or "::10"
	CustomList      []string `json:"custom_list,omitempty"`      // Custom suffixes ("::10", "cafe::1") or full IPs
	Exclude         []string `json:"exclude,omitempty"`          // Individual IPs to skip (gateways, host primary IPs, existing pool IPs)
	ExcludePrefixes []string `json:"exclude_prefixes,omitempty"` // CIDR subnets to skip (e.g. WireGuard peer allocations)
}

// GenerateIPsFromCIDR generates IPv6 or IPv4 addresses belonging to the given CIDR.
func GenerateIPsFromCIDR(req GenerateRequest) ([]string, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(req.CIDR))
	if err != nil {
		return nil, fmt.Errorf("无效的网段 CIDR: %w", err)
	}
	prefix = prefix.Masked()
	addr := prefix.Addr()
	bits := prefix.Bits()

	excludeSet := buildExcludeSet(req.Exclude)
	excludePrefixes := buildExcludePrefixes(req.ExcludePrefixes)

	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "custom":
		return generateCustomIPs(prefix, req.CustomList)
	case "sequential", "seq", "":
		if req.Count <= 0 {
			req.Count = 1
		}
		if req.Count > 500 {
			return nil, errors.New("单次最多生成 500 个 IP")
		}
		return generateSequentialIPs(prefix, req.Count, req.StartHex, excludeSet, excludePrefixes)
	case "random", "rand":
		if req.Count <= 0 {
			req.Count = 1
		}
		if req.Count > 500 {
			return nil, errors.New("单次最多生成 500 个 IP")
		}
		if addr.Is4() && bits >= 31 {
			return nil, errors.New("IPv4 网段过小，无法随机生成")
		}
		if addr.Is6() && bits >= 127 {
			return nil, errors.New("IPv6 网段过小，无法随机生成")
		}
		return generateRandomIPs(prefix, req.Count, excludeSet, excludePrefixes)
	default:
		return nil, fmt.Errorf("不支持的生成模式: %s", req.Mode)
	}
}

func buildExcludeSet(list []string) map[netip.Addr]struct{} {
	set := make(map[netip.Addr]struct{}, len(list))
	for _, s := range list {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			set[a.Unmap()] = struct{}{}
		}
	}
	return set
}

func buildExcludePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func findContainingPrefix(ip netip.Addr, prefixes []netip.Prefix) (netip.Prefix, bool) {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

func prefixSize(p netip.Prefix) *big.Int {
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits <= 0 {
		return big.NewInt(1)
	}
	return new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
}

func generateSequentialIPs(prefix netip.Prefix, count int, startHex string, excludeSet map[netip.Addr]struct{}, excludePrefixes []netip.Prefix) ([]string, error) {
	is6 := prefix.Addr().Is6()
	baseInt := addrToBigInt(prefix.Addr())
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits <= 0 {
		if _, skip := excludeSet[prefix.Addr()]; skip {
			return nil, errors.New("该单主机网段的 IP 已被占用或受保护")
		}
		if _, hit := findContainingPrefix(prefix.Addr(), excludePrefixes); hit {
			return nil, errors.New("该单主机网段的 IP 已被 WireGuard 占用")
		}
		return []string{prefix.Addr().String()}, nil
	}

	maxHosts := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
	// Default start at ::2 / .2 to avoid network address (::0 / .0) and common gateway (::1 / .1).
	offset := big.NewInt(2)
	if hostBits == 1 {
		offset = big.NewInt(1)
	}

	startHex = strings.TrimSpace(startHex)
	if startHex != "" {
		if strings.Contains(startHex, ":") {
			// Accept suffix like "::100" or "1:2"
			s := startHex
			if !strings.HasPrefix(s, "::") {
				s = "::" + strings.TrimPrefix(s, ":")
			}
			parsed, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("无效的起始偏移 %q: %w", startHex, err)
			}
			offset = addrToBigInt(parsed)
		} else {
			clean := strings.TrimPrefix(strings.ToLower(startHex), "0x")
			parsed, ok := new(big.Int).SetString(clean, 16)
			if !ok {
				return nil, fmt.Errorf("无效的十六进制起始偏移: %s", startHex)
			}
			offset = parsed
		}
	}

	result := make([]string, 0, count)
	curOffset := new(big.Int).Set(offset)
	maxSteps := count + len(excludeSet) + len(excludePrefixes) + 1024
	for step := 0; len(result) < count && step < maxSteps; step++ {
		if curOffset.Cmp(maxHosts) >= 0 {
			break
		}
		ipInt := new(big.Int).Add(baseInt, curOffset)
		ip, err := bigIntToAddr(ipInt, is6)
		if err != nil {
			return nil, err
		}
		if !prefix.Contains(ip) {
			break
		}
		// If ip falls inside an excluded CIDR (e.g. a WireGuard /80 subnet), jump directly past that CIDR.
		if hitPrefix, hit := findContainingPrefix(ip, excludePrefixes); hit {
			afterPrefix := new(big.Int).Add(addrToBigInt(hitPrefix.Masked().Addr()), prefixSize(hitPrefix))
			nextOffset := new(big.Int).Sub(afterPrefix, baseInt)
			if nextOffset.Cmp(curOffset) <= 0 {
				curOffset = new(big.Int).Add(curOffset, big.NewInt(1))
			} else {
				curOffset = nextOffset
			}
			continue
		}
		curOffset = new(big.Int).Add(curOffset, big.NewInt(1))

		// Skip network address (all-zero host bits)
		if ip == prefix.Addr() {
			continue
		}
		// For IPv4, skip broadcast if prefix <= 30
		if !is6 && prefix.Bits() <= 30 && ip == broadcastV4(prefix) {
			continue
		}
		// Skip excluded IPs (gateways, host primary IPs, already-managed IPs)
		if _, skip := excludeSet[ip]; skip {
			continue
		}
		result = append(result, ip.String())
	}
	if len(result) == 0 {
		return nil, errors.New("起始偏移超出网段范围或可用 IP 均已被占用/受保护")
	}
	return result, nil
}

func generateRandomIPs(prefix netip.Prefix, count int, excludeSet map[netip.Addr]struct{}, excludePrefixes []netip.Prefix) ([]string, error) {
	is6 := prefix.Addr().Is6()
	baseBytes := prefix.Addr().AsSlice()
	totalBytes := len(baseBytes)
	prefixBits := prefix.Bits()
	firstHost, _ := bigIntToAddr(new(big.Int).Add(addrToBigInt(prefix.Addr()), big.NewInt(1)), is6)

	seen := make(map[string]struct{}, count)
	result := make([]string, 0, count)
	maxAttempts := count * 40

	for attempts := 0; len(result) < count && attempts < maxAttempts; attempts++ {
		buf := make([]byte, totalBytes)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		// Copy network bits from baseBytes, keep random host bits from buf.
		for bit := 0; bit < prefixBits; bit++ {
			byteIdx := bit / 8
			mask := byte(1 << (7 - (bit % 8)))
			if baseBytes[byteIdx]&mask != 0 {
				buf[byteIdx] |= mask
			} else {
				buf[byteIdx] &^= mask
			}
		}

		ip, ok := netip.AddrFromSlice(buf)
		if !ok {
			continue
		}
		// Skip network address (all-zero host bits) and ::1 / .1 (common gateway)
		if ip == prefix.Addr() || ip == firstHost {
			continue
		}
		// For IPv4, skip broadcast if prefix <= 30
		if !is6 && prefixBits <= 30 {
			bcast := broadcastV4(prefix)
			if ip == bcast {
				continue
			}
		}
		if _, skip := excludeSet[ip]; skip {
			continue
		}
		if _, hit := findContainingPrefix(ip, excludePrefixes); hit {
			continue
		}
		s := ip.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		result = append(result, s)
	}
	if len(result) == 0 {
		return nil, errors.New("网段内无可用 IP（其余均已被占用或受保护）")
	}
	return result, nil
}

func generateCustomIPs(prefix netip.Prefix, items []string) ([]string, error) {
	if len(items) == 0 {
		return nil, errors.New("请提供至少一个自定义 IP 或后缀")
	}
	if len(items) > 500 {
		return nil, errors.New("单次最多添加 500 个自定义 IP")
	}

	baseInt := addrToBigInt(prefix.Addr())
	seen := make(map[string]struct{}, len(items))
	result := make([]string, 0, len(items))

	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		var ip netip.Addr
		// 1) Try full IP address directly
		if parsed, err := netip.ParseAddr(item); err == nil {
			if prefix.Contains(parsed) {
				ip = parsed
			} else if prefix.Addr().Is6() && strings.HasPrefix(item, "::") {
				// Treat "::10" as host suffix added to prefix
				combined := new(big.Int).Or(baseInt, addrToBigInt(parsed))
				var convErr error
				ip, convErr = bigIntToAddr(combined, true)
				if convErr != nil {
					return nil, convErr
				}
			} else {
				return nil, fmt.Errorf("IP %s 不在网段 %s 范围内", item, prefix.String())
			}
		} else if prefix.Addr().Is6() {
			// 2) Try suffix like "10" or "cafe:1" -> "::10" or "::cafe:1"
			suffix := "::" + strings.TrimPrefix(item, ":")
			parsedSuffix, err := netip.ParseAddr(suffix)
			if err != nil {
				return nil, fmt.Errorf("无法解析自定义 IP/后缀 %q", item)
			}
			combined := new(big.Int).Or(baseInt, addrToBigInt(parsedSuffix))
			var convErr error
			ip, convErr = bigIntToAddr(combined, true)
			if convErr != nil {
				return nil, convErr
			}
		} else {
			return nil, fmt.Errorf("无法解析自定义 IP %q", item)
		}

		if !prefix.Contains(ip) {
			return nil, fmt.Errorf("生成的 IP %s 超出网段 %s 范围", ip.String(), prefix.String())
		}
		s := ip.String()
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			result = append(result, s)
		}
	}
	if len(result) == 0 {
		return nil, errors.New("未解析到有效的 IP 地址")
	}
	return result, nil
}

func addrToBigInt(addr netip.Addr) *big.Int {
	return new(big.Int).SetBytes(addr.AsSlice())
}

func bigIntToAddr(v *big.Int, is6 bool) (netip.Addr, error) {
	size := 4
	if is6 {
		size = 16
	}
	b := v.Bytes()
	if len(b) > size {
		return netip.Addr{}, errors.New("address overflow")
	}
	padded := make([]byte, size)
	copy(padded[size-len(b):], b)
	ip, ok := netip.AddrFromSlice(padded)
	if !ok {
		return netip.Addr{}, errors.New("invalid address bytes")
	}
	return ip, nil
}

func broadcastV4(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	u := binary.BigEndian.Uint32(b[:])
	hostMask := uint32(0xffffffff) >> uint(p.Bits())
	u |= hostMask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], u)
	return netip.AddrFrom4(out)
}
