package netmgr

import (
	"net/netip"
	"testing"
)

func TestGenerateSequentialIPv6(t *testing.T) {
	ips, err := GenerateIPsFromCIDR(GenerateRequest{
		CIDR:     "2001:db8:1:2::/64",
		Mode:     "sequential",
		Count:    3,
		StartHex: "10",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"2001:db8:1:2::10", "2001:db8:1:2::11", "2001:db8:1:2::12"}
	if len(ips) != len(want) {
		t.Fatalf("got %d ips, want %d", len(ips), len(want))
	}
	for i := range want {
		if ips[i] != want[i] {
			t.Errorf("ips[%d] = %s, want %s", i, ips[i], want[i])
		}
	}
}

func TestGenerateRandomIPv6(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:abcd:ef01::/64")
	ips, err := GenerateIPsFromCIDR(GenerateRequest{
		CIDR:  prefix.String(),
		Mode:  "random",
		Count: 20,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 20 {
		t.Fatalf("got %d ips, want 20", len(ips))
	}
	for _, s := range ips {
		addr, err := netip.ParseAddr(s)
		if err != nil || !prefix.Contains(addr) {
			t.Errorf("generated ip %s not in %s", s, prefix)
		}
	}
}

func TestGenerateCustomIPv6(t *testing.T) {
	ips, err := GenerateIPsFromCIDR(GenerateRequest{
		CIDR:       "2001:db8:1:2::/64",
		Mode:       "custom",
		CustomList: []string{"::10", "cafe:1", "2001:db8:1:2::99"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"2001:db8:1:2::10", "2001:db8:1:2::cafe:1", "2001:db8:1:2::99"}
	if len(ips) != len(want) {
		t.Fatalf("got %d ips, want %d", len(ips), len(want))
	}
	for i := range want {
		if ips[i] != want[i] {
			t.Errorf("ips[%d] = %s, want %s", i, ips[i], want[i])
		}
	}
}

func TestGenerateSequentialSkipsGatewayAndExcluded(t *testing.T) {
	ips, err := GenerateIPsFromCIDR(GenerateRequest{
		CIDR:    "2401:b60:e0da:3e::/64",
		Mode:    "sequential",
		Count:   3,
		Exclude: []string{"2401:b60:e0da:3e::2", "2401:b60:e0da:3e::4"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Default starts at ::2 (skipping ::0 and ::1), and skips excluded ::2 and ::4
	want := []string{
		"2401:b60:e0da:3e::3",
		"2401:b60:e0da:3e::5",
		"2401:b60:e0da:3e::6",
	}
	if len(ips) != len(want) {
		t.Fatalf("got %d ips (%v), want %d", len(ips), ips, len(want))
	}
	for i := range want {
		if ips[i] != want[i] {
			t.Errorf("ips[%d] = %s, want %s", i, ips[i], want[i])
		}
	}
}

func TestGenerateSkipsExcludedCIDRPrefixes(t *testing.T) {
	// Sequential starting inside an excluded /80 WireGuard subnet must jump past the whole /80 in O(1)
	wgSub := "2404:3881:108:202e:1::/80"
	ips, err := GenerateIPsFromCIDR(GenerateRequest{
		CIDR:            "2404:3881:108:202e::/64",
		Mode:            "sequential",
		Count:           3,
		StartHex:        "::1:0:0:5",
		ExcludePrefixes: []string{wgSub, "2404:3881:108:202e:2::1/128"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{
		"2404:3881:108:202e:2::",
		"2404:3881:108:202e:2::2",
		"2404:3881:108:202e:2::3",
	}
	if len(ips) != len(want) {
		t.Fatalf("got %v, want %v", ips, want)
	}
	wgPref := netip.MustParsePrefix(wgSub)
	for i := range want {
		if ips[i] != want[i] {
			t.Errorf("ips[%d] = %s, want %s", i, ips[i], want[i])
		}
		if wgPref.Contains(netip.MustParseAddr(ips[i])) {
			t.Errorf("generated IP %s overlaps WG subnet %s", ips[i], wgSub)
		}
	}

	// Random generation must also never pick an IP inside the excluded prefix
	halfExcluded := "2404:3881:108:202e::/65"
	randIPs, err := GenerateIPsFromCIDR(GenerateRequest{
		CIDR:            "2404:3881:108:202e::/64",
		Mode:            "random",
		Count:           25,
		ExcludePrefixes: []string{halfExcluded},
	})
	if err != nil {
		t.Fatalf("random generate error: %v", err)
	}
	halfPref := netip.MustParsePrefix(halfExcluded)
	for _, s := range randIPs {
		if halfPref.Contains(netip.MustParseAddr(s)) {
			t.Fatalf("random IP %s overlapped excluded prefix %s", s, halfExcluded)
		}
	}
}
