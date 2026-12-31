package engine

import (
	"strings"
	"testing"

	"github.com/fox-baixi/v6forge/internal/model"
)

func TestRealmBuildConfig(t *testing.T) {
	re := NewRealmEngine(t.TempDir())
	settings := model.Settings{
		RealmDNSMode:  "ipv6_then_ipv4",
		RealmLogLevel: "warn",
	}
	rules := []model.Rule{
		{
			ID:         "r1",
			Name:       "IPv6 Split to Domain",
			Enabled:    true,
			Engine:     model.EngineRealm,
			Protocol:   model.ProtoBoth,
			ListenIP:   "2001:db8:1:2::10",
			PortMode:   model.PortModeSingle,
			ListenPort: "8443",
			ThroughIP:  "2001:db8:1:2::20",
			RemoteHost: "example.com",
			RemotePort: "443",
		},
	}

	cfg, count, err := re.BuildConfig(settings, rules)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 endpoint, got %d", count)
	}
	for _, want := range []string{
		`listen = "[2001:db8:1:2::10]:8443"`,
		`remote = "example.com:443"`,
		`through = "2001:db8:1:2::20"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("expected config to contain %s\ngot:\n%s", want, cfg)
		}
	}
}

func TestNftablesBuildScriptFullPortIPv6(t *testing.T) {
	ne := NewNftablesEngine(t.TempDir())
	settings := model.Settings{
		PanelPort:      8090,
		SSHPort:        22,
		ProtectedPorts: []int{22, 8090},
	}
	rules := []model.Rule{
		{
			ID:         "n-primary",
			Name:       "Primary Full Port IPv6",
			Enabled:    true,
			Engine:     model.EngineNftables,
			Protocol:   model.ProtoBoth,
			ListenIP:   "2001:db8:1:2::1",
			PortMode:   model.PortModeAll,
			RemoteHost: "2001:db8:9:9::1",
		},
		{
			ID:         "n-sub",
			Name:       "Sub IP Full Port IPv6",
			Enabled:    true,
			Engine:     model.EngineNftables,
			Protocol:   model.ProtoBoth,
			ListenIP:   "2001:db8:1:2::10",
			PortMode:   model.PortModeAll,
			ThroughIP:  "2001:db8:1:2::99",
			RemoteHost: "2001:db8:9:9::1",
		},
		{
			ID:           "n-sub-excl",
			Name:         "Sub IP With Rule Exclude",
			Enabled:      true,
			Engine:       model.EngineNftables,
			Protocol:     model.ProtoTCP,
			ListenIP:     "2001:db8:1:2::11",
			PortMode:     model.PortModeAll,
			ExcludePorts: "443",
			RemoteHost:   "2001:db8:9:9::1",
		},
		{
			ID:         "n-wildcard",
			Name:       "Wildcard Full Port IPv6",
			Enabled:    true,
			Engine:     model.EngineNftables,
			Protocol:   model.ProtoTCP,
			ListenIP:   "::",
			PortMode:   model.PortModeAll,
			RemoteHost: "2001:db8:9:9::1",
		},
	}

	script, resolved, count, err := ne.BuildScript(settings, rules, "2001:db8:1:2::1")
	if err != nil {
		t.Fatalf("BuildScript failed: %v", err)
	}
	if count != 4 {
		t.Fatalf("expected 4 rules, got %d", count)
	}
	if resolved["n-sub"] != "2001:db8:9:9::1" {
		t.Fatalf("unexpected resolved ip: %s", resolved["n-sub"])
	}
	for _, want := range []string{
		"table inet v6forge",
		// Primary IP gets global protected ports (22, 8090)
		"ip6 daddr 2001:db8:1:2::1 tcp dport != { 22, 8090 } dnat ip6 to 2001:db8:9:9::1",
		// Non-primary sub-IP with no ExcludePorts forwards ALL ports (no 22/8090 exclusion)
		"ip6 daddr 2001:db8:1:2::10 meta l4proto tcp dnat ip6 to 2001:db8:9:9::1",
		"ip6 daddr 2001:db8:9:9::1 meta l4proto tcp snat ip6 to 2001:db8:1:2::99",
		// Non-primary sub-IP with explicit ExcludePorts excludes ONLY 443
		"ip6 daddr 2001:db8:1:2::11 tcp dport != { 443 } dnat ip6 to 2001:db8:9:9::1",
		// Wildcard listener gets global protected ports
		"tcp dport != { 22, 8090 } dnat ip6 to 2001:db8:9:9::1 comment \"rule:n-wildcard\"",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("expected script to contain %s\ngot:\n%s", want, script)
		}
	}
}

func TestResolveEngineAuto(t *testing.T) {
	if got := ResolveEngine(model.Rule{Engine: model.EngineAuto, PortMode: model.PortModeAll}); got != model.EngineNftables {
		t.Fatalf("PortModeAll should auto-select nftables, got %s", got)
	}
	if got := ResolveEngine(model.Rule{Engine: model.EngineAuto, PortMode: model.PortModeSingle, ListenPort: "8080"}); got != model.EngineRealm {
		t.Fatalf("PortModeSingle should auto-select realm, got %s", got)
	}
	if got := ResolveEngine(model.Rule{Engine: model.EngineAuto, PortMode: model.PortModeRange, ListenPort: "10000-20000"}); got != model.EngineNftables {
		t.Fatalf("Large PortModeRange should auto-select nftables, got %s", got)
	}
}
