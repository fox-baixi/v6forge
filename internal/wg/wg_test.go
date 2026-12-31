package wg

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/netmgr"
	"github.com/fox-baixi/v6forge/internal/store"
)

func TestKeyPairGenerationAndValidation(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if err := ValidatePublicKey(pub); err != nil {
		t.Fatalf("ValidatePublicKey failed: %v", err)
	}
	derived, err := PublicKeyFromPrivate(priv)
	if err != nil {
		t.Fatalf("PublicKeyFromPrivate failed: %v", err)
	}
	if derived != pub {
		t.Fatalf("derived public key mismatch: got %s, want %s", derived, pub)
	}
	if err := ValidatePublicKey("not-a-valid-key"); err == nil {
		t.Fatal("expected invalid public key to be rejected")
	}
	psk, err := GeneratePresharedKey()
	if err != nil || len(psk) < 40 {
		t.Fatalf("unexpected preshared key: %q err=%v", psk, err)
	}
}

func TestAllocatePeerRangeAvoidsConflicts(t *testing.T) {
	parent := "2401:b60:e0da:3e::/64"
	exclude := []string{"2401:b60:e0da:3e::1", "2401:b60:e0da:3e::2", "2401:b60:e0da:3e::1000"}
	existing := []model.WGPeer{
		{AssignedCIDR: "2401:b60:e0da:3e::1001/128"},
	}

	cidr, clientIP, err := AllocatePeerRange(parent, 128, exclude, existing)
	if err != nil {
		t.Fatalf("AllocatePeerRange /128 failed: %v", err)
	}
	if cidr != "2401:b60:e0da:3e::1002/128" || clientIP != "2401:b60:e0da:3e::1002" {
		t.Fatalf("unexpected /128 allocation: cidr=%s clientIP=%s", cidr, clientIP)
	}

	// Subnet allocation (/96) should skip subnet 0 (where ::1 / ::2 live) and allocate subnet 1
	subCIDR, subClientIP, err := AllocatePeerRange(parent, 96, exclude, existing)
	if err != nil {
		t.Fatalf("AllocatePeerRange /96 failed: %v", err)
	}
	if subCIDR != "2401:b60:e0da:3e:0:1::/96" || subClientIP != "2401:b60:e0da:3e:0:1:0:1" {
		t.Fatalf("unexpected /96 allocation: cidr=%s clientIP=%s", subCIDR, subClientIP)
	}

	// Subnet allocation (/80) should skip subnet 0 and allocate subnet 1
	sub80CIDR, sub80ClientIP, err := AllocatePeerRange(parent, 80, exclude, existing)
	if err != nil {
		t.Fatalf("AllocatePeerRange /80 failed: %v", err)
	}
	if sub80CIDR != "2401:b60:e0da:3e:1::/80" || sub80ClientIP != "2401:b60:e0da:3e:1::1" {
		t.Fatalf("unexpected /80 allocation: cidr=%s clientIP=%s", sub80CIDR, sub80ClientIP)
	}
}

func TestBuildClientConfigPriorityModes(t *testing.T) {
	_, serverPub, _ := GenerateKeyPair()
	peerPriv, peerPub, _ := GenerateKeyPair()
	cfg := model.WGConfig{
		ListenPort:      51820,
		Endpoint:        "82.47.32.98",
		ServerPublicKey: serverPub,
		MTU:             1420,
	}

	// 0. Auto mode: detects native IPv6 at tunnel up (native exists -> deprecated+metric 2048; no native -> preferred+metric 50)
	pAuto := model.WGPeer{
		Name:         "node-auto",
		AssignedCIDR: "2401:b60:e0da:3e::1000/128",
		ClientIP:     "2401:b60:e0da:3e::1000",
		Priority:     model.WGPriorityAuto,
		PrivateKey:   peerPriv,
		PublicKey:    peerPub,
	}
	confAuto, err := BuildClientConfig(cfg, pAuto, "")
	if err != nil {
		t.Fatalf("BuildClientConfig auto failed: %v", err)
	}
	for _, want := range []string{
		"AllowedIPs = ::/0",
		`grep -vq "dev %i"`,
		"preferred_lft 0",
		"metric 2048",
		"metric 50",
		"lookup 51820",
	} {
		if !strings.Contains(confAuto, want) {
			t.Fatalf("auto config missing %q:\n%s", want, confAuto)
		}
	}

	// 1. Deprecated mode: preferred_lft 0 + policy route + high-metric fallback default route + IPv6-only
	pDep := model.WGPeer{
		Name:         "node-dep",
		AssignedCIDR: "2401:b60:e0da:3e::1000/128",
		ClientIP:     "2401:b60:e0da:3e::1000",
		Priority:     model.WGPriorityDeprecated,
		PrivateKey:   peerPriv,
		PublicKey:    peerPub,
	}
	confDep, err := BuildClientConfig(cfg, pDep, "")
	if err != nil {
		t.Fatalf("BuildClientConfig deprecated failed: %v", err)
	}
	for _, want := range []string{
		"AllowedIPs = ::/0",
		"Table = off",
		"preferred_lft 0",
		"metric 2048",
		"lookup 51820",
		"Endpoint = 82.47.32.98:51820",
	} {
		if !strings.Contains(confDep, want) {
			t.Fatalf("deprecated config missing %q:\n%s", want, confDep)
		}
	}
	if strings.Contains(confDep, "0.0.0.0/0") {
		t.Fatalf("config must be IPv6-only, found IPv4 route:\n%s", confDep)
	}

	// 2. Preferred mode: low metric 50, NO preferred_lft 0
	pPref := pDep
	pPref.Priority = model.WGPriorityPreferred
	confPref, err := BuildClientConfig(cfg, pPref, "")
	if err != nil {
		t.Fatalf("BuildClientConfig preferred failed: %v", err)
	}
	if !strings.Contains(confPref, "metric 50") || strings.Contains(confPref, "preferred_lft 0") {
		t.Fatalf("unexpected preferred config:\n%s", confPref)
	}

	// 3. Inbound-only mode: preferred_lft 0 + policy route ONLY (no main default route metric)
	pIn := pDep
	pIn.Priority = model.WGPriorityInboundOnly
	confIn, err := BuildClientConfig(cfg, pIn, "")
	if err != nil {
		t.Fatalf("BuildClientConfig inbound_only failed: %v", err)
	}
	if !strings.Contains(confIn, "preferred_lft 0") || strings.Contains(confIn, "metric ") {
		t.Fatalf("unexpected inbound_only config:\n%s", confIn)
	}
}

func TestPrefixProbeAndThreeDayLivenessExpiry(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "state.json"), 8090, "admin", "StrongPass!123")
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	mgr := NewManager(st, netmgr.NewManager(), dir)

	// Simulate failed probe (ISP only allows primary IPv6)
	mgr.probeDialFn = func(ctx context.Context, srcIP string) (string, error) {
		return "", errors.New("network unreachable")
	}
	failed := mgr.ProbePrefixPermission("2401:b60:e0da:3e::/64", "ens18", []string{"2401:b60:e0da:3e::2"})
	if failed.Passed {
		t.Fatalf("expected failed probe, got passed: %+v", failed)
	}

	// Simulate passed probe (full /64 permission)
	mgr.probeDialFn = func(ctx context.Context, srcIP string) (string, error) {
		return "[2606:4700:4700::1111]:443", nil
	}
	passed := mgr.ProbePrefixPermission("2401:b60:e0da:3e::/64", "ens18", []string{"2401:b60:e0da:3e::2"})
	if !passed.Passed || passed.ProbeIP == "" || passed.ProbeIP == "2401:b60:e0da:3e::2" {
		t.Fatalf("expected passed probe with non-primary IP, got %+v", passed)
	}

	// Add two peers: one inactive for 4 days (should expire), one active 1 day ago (should stay active)
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	_, pub1, _ := GenerateKeyPair()
	_, pub2, _ := GenerateKeyPair()
	_, _ = st.AddWGPeer(model.WGPeer{
		Name:            "stale-node",
		Enabled:         true,
		Status:          "active",
		AssignedCIDR:    "2401:b60:e0da:3e::1000/128",
		ClientIP:        "2401:b60:e0da:3e::1000",
		PublicKey:       pub1,
		CreatedAt:       now.Add(-5 * 24 * time.Hour),
		LastHandshakeAt: now.Add(-4 * 24 * time.Hour),
	})
	_, _ = st.AddWGPeer(model.WGPeer{
		Name:            "healthy-node",
		Enabled:         true,
		Status:          "active",
		AssignedCIDR:    "2401:b60:e0da:3e::1001/128",
		ClientIP:        "2401:b60:e0da:3e::1001",
		PublicKey:       pub2,
		CreatedAt:       now.Add(-5 * 24 * time.Hour),
		LastHandshakeAt: now.Add(-24 * time.Hour),
	})

	expired := mgr.SyncLiveness(now)
	if expired != 1 {
		t.Fatalf("expected 1 expired peer, got %d", expired)
	}
	peers := st.WGConfig().Peers
	if peers[0].Status != "expired" || peers[0].Enabled {
		t.Fatalf("expected stale-node to be expired+disabled, got %+v", peers[0])
	}
	if peers[1].Status != "active" || !peers[1].Enabled {
		t.Fatalf("expected healthy-node to stay active, got %+v", peers[1])
	}
}

func TestNATDetectionAndFormatEndpoint(t *testing.T) {
	publicCases := []string{"82.47.32.98", "1.1.1.1", "203.0.113.10"}
	for _, s := range publicCases {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %s: %v", s, err)
		}
		if !IsPublicIPv4(addr) {
			t.Fatalf("expected %s to be public IPv4", s)
		}
		if IsPrivateOrNATIPv4(s) || IsPrivateOrNATIPv4(s+":51820") {
			t.Fatalf("expected %s not to be private/NAT IPv4", s)
		}
	}

	privateCases := []string{
		"10.0.0.5",
		"172.16.1.2",
		"172.31.255.1",
		"192.168.1.100",
		"100.64.0.1",
		"100.127.255.254",
		"127.0.0.1",
		"169.254.1.1",
	}
	for _, s := range privateCases {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %s: %v", s, err)
		}
		if IsPublicIPv4(addr) {
			t.Fatalf("expected %s NOT to be public IPv4", s)
		}
		if !IsPrivateOrNATIPv4(s) || !IsPrivateOrNATIPv4(s+":51820") {
			t.Fatalf("expected %s to be detected as private/NAT IPv4", s)
		}
	}

	// IPv6 and domains must not be misclassified as private/NAT IPv4
	for _, s := range []string{"2401:b60:e0da:3e::2", "[2401:b60:e0da:3e::2]:51820", "wg.example.com:51820"} {
		if IsPrivateOrNATIPv4(s) {
			t.Fatalf("expected %q not to be classified as private IPv4", s)
		}
	}

	endpointTests := []struct {
		raw  string
		port int
		want string
	}{
		{"", 51820, "<SERVER_IP>:51820"},
		{"82.47.32.98", 51820, "82.47.32.98:51820"},
		{"82.47.32.98:23456", 51820, "82.47.32.98:23456"},
		{"2401:b60:e0da:3e::2", 51820, "[2401:b60:e0da:3e::2]:51820"},
		{"[2401:b60:e0da:3e::2]", 51820, "[2401:b60:e0da:3e::2]:51820"},
		{"[2401:b60:e0da:3e::2]:23456", 51820, "[2401:b60:e0da:3e::2]:23456"},
		{"wg.example.com", 51820, "wg.example.com:51820"},
		{"wg.example.com:23456", 51820, "wg.example.com:23456"},
	}
	for _, tc := range endpointTests {
		if got := FormatEndpoint(tc.raw, tc.port); got != tc.want {
			t.Fatalf("FormatEndpoint(%q, %d) = %q, want %q", tc.raw, tc.port, got, tc.want)
		}
	}
}

func TestReverseModeAndIPv6OuterPinningAndScripts(t *testing.T) {
	srvPriv, srvPub, _ := GenerateKeyPair()
	peerPriv, peerPub, _ := GenerateKeyPair()
	psk, _ := GeneratePresharedKey()

	cfg := model.WGConfig{
		ListenPort:       51820,
		Endpoint:         "2401:b60:e0da:3e::2",
		ServerPrivateKey: srvPriv,
		ServerPublicKey:  srvPub,
		MTU:              1420,
	}

	// 1. Reverse mode: server config MUST emit Endpoint + PersistentKeepalive = 25;
	//    client config MUST emit ListenPort and omit Endpoint/PersistentKeepalive.
	revPeer := model.WGPeer{
		Name:         "reverse-peer",
		Enabled:      true,
		Status:       "active",
		AssignedCIDR: "2401:b60:e0da:3e::1000/128",
		ClientIP:     "2401:b60:e0da:3e::1000",
		Priority:     model.WGPriorityDeprecated,
		ConnectMode:  model.WGConnectReverse,
		PeerEndpoint: "1.2.3.4:51821",
		PeerPort:     51821,
		PrivateKey:   peerPriv,
		PublicKey:    peerPub,
		PresharedKey: psk,
	}
	cfg.Peers = []model.WGPeer{revPeer}

	srvConf := BuildServerWGConfig(cfg)
	for _, want := range []string{"Endpoint = 1.2.3.4:51821", "PersistentKeepalive = 25", "AllowedIPs = 2401:b60:e0da:3e::1000/128"} {
		if !strings.Contains(srvConf, want) {
			t.Fatalf("reverse server config missing %q:\n%s", want, srvConf)
		}
	}

	revClientConf, err := BuildClientConfig(cfg, revPeer, "")
	if err != nil {
		t.Fatalf("BuildClientConfig reverse failed: %v", err)
	}
	if !strings.Contains(revClientConf, "ListenPort = 51821") {
		t.Fatalf("reverse client config missing ListenPort:\n%s", revClientConf)
	}
	if strings.Contains(revClientConf, "Endpoint = ") || strings.Contains(revClientConf, "PersistentKeepalive") {
		t.Fatalf("reverse client config must not contain Endpoint or PersistentKeepalive:\n%s", revClientConf)
	}

	// 2. Forward mode over IPv6 endpoint MUST pin outer server /128 route to prevent routing loops
	fwdV6Peer := revPeer
	fwdV6Peer.ConnectMode = model.WGConnectForward
	fwdV6Peer.PeerEndpoint = ""
	fwdV6Conf, err := BuildClientConfig(cfg, fwdV6Peer, "")
	if err != nil {
		t.Fatalf("BuildClientConfig forward IPv6 failed: %v", err)
	}
	for _, want := range []string{
		"Endpoint = [2401:b60:e0da:3e::2]:51820",
		"ip -6 route replace 2401:b60:e0da:3e::2/128",
		"ip -6 route del 2401:b60:e0da:3e::2/128",
	} {
		if !strings.Contains(fwdV6Conf, want) {
			t.Fatalf("forward IPv6 client config missing %q:\n%s", want, fwdV6Conf)
		}
	}

	// 3. Uninstall command & scripts contain cleanup steps and pass `bash -n` syntax validation
	offCmd := OfflineClientUninstallCommand()
	for _, want := range []string{"wg-v6-uninstall", "wg-quick down wg-v6", "table 51820", "rm -f /etc/wireguard/wg-v6.*"} {
		if !strings.Contains(offCmd, want) {
			t.Fatalf("OfflineClientUninstallCommand missing %q: %s", want, offCmd)
		}
	}

	uninstallScript := BuildClientUninstallScript("https://panel.example.com", "secret-tok")
	for _, want := range []string{"wg-quick down", "table 51820", "/usr/local/bin/wg-v6-uninstall", "/api/wg/unenroll"} {
		if !strings.Contains(uninstallScript, want) {
			t.Fatalf("BuildClientUninstallScript missing %q", want)
		}
	}

	peerInstallScript, err := BuildPeerInstallScript(cfg, fwdV6Peer)
	if err != nil {
		t.Fatalf("BuildPeerInstallScript failed: %v", err)
	}
	if !strings.Contains(peerInstallScript, "/usr/local/bin/wg-v6-uninstall") || !strings.Contains(peerInstallScript, "sudo wg-v6-uninstall") {
		t.Fatalf("BuildPeerInstallScript missing wg-v6-uninstall helper")
	}

	negotiateScript := BuildEnrollBootstrapScript("https://panel.example.com", "secret-tok", "tokyo-node", model.WGPriorityDeprecated, 128, model.WGConnectAuto, 51820, "")
	for _, want := range []string{"/api/wg/enroll", "/api/wg/enroll/confirm", "/api/wg/enroll/reverse", "/usr/local/bin/wg-v6-uninstall", "sudo wg-v6-uninstall", "forward_ipv4", "forward_ipv6", "reverse_ipv4"} {
		if !strings.Contains(negotiateScript, want) {
			t.Fatalf("BuildEnrollBootstrapScript missing %q", want)
		}
	}

	// Validate generated bash scripts with `bash -n` when bash is available
	if bashPath, err := exec.LookPath("bash"); err == nil && bashPath != "" {
		for name, script := range map[string]string{
			"uninstall":    uninstallScript,
			"peer_install": peerInstallScript,
			"negotiate":    negotiateScript,
		} {
			cmd := exec.Command(bashPath, "-n")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("generated %s script has bash syntax error: %v\n%s", name, err, string(out))
			}
		}
	}
}

