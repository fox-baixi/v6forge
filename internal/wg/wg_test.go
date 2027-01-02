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
	parentPref := netip.MustParsePrefix(parent)
	exclude := []string{"2401:b60:e0da:3e::1", "2401:b60:e0da:3e::2", "2401:b60:e0da:3e::1000"}
	existing := []model.WGPeer{
		{AssignedCIDR: "2401:b60:e0da:3e::1001/128"},
	}
	occupied := []netip.Prefix{
		netip.MustParsePrefix("2401:b60:e0da:3e::1/128"),
		netip.MustParsePrefix("2401:b60:e0da:3e::2/128"),
		netip.MustParsePrefix("2401:b60:e0da:3e::1000/128"),
		netip.MustParsePrefix("2401:b60:e0da:3e::1001/128"),
	}
	checkFree := func(label, cidrStr, clientIPStr string, wantBits int) netip.Prefix {
		t.Helper()
		pref, err := netip.ParsePrefix(cidrStr)
		if err != nil {
			t.Fatalf("%s invalid cidr %q: %v", label, cidrStr, err)
		}
		if pref.Bits() != wantBits || !parentPref.Contains(pref.Addr()) {
			t.Fatalf("%s unexpected prefix: %s (want /%d inside %s)", label, cidrStr, wantBits, parent)
		}
		ip, err := netip.ParseAddr(clientIPStr)
		if err != nil || !pref.Contains(ip) {
			t.Fatalf("%s clientIP %q not inside %s", label, clientIPStr, cidrStr)
		}
		for _, occ := range occupied {
			if pref.Overlaps(occ) {
				t.Fatalf("%s prefix %s overlaps occupied %s", label, cidrStr, occ)
			}
		}
		return pref
	}

	cidr, clientIP, err := AllocatePeerRange(parent, 128, exclude, existing)
	if err != nil {
		t.Fatalf("AllocatePeerRange /128 failed: %v", err)
	}
	checkFree("/128", cidr, clientIP, 128)
	if cidr != clientIP+"/128" {
		t.Fatalf("unexpected /128 pair: cidr=%s clientIP=%s", cidr, clientIP)
	}

	// Subnet allocation (/96) should skip subnet 0 and allocate a random /96 subnet with ::1 client IP
	subCIDR, subClientIP, err := AllocatePeerRange(parent, 96, exclude, existing)
	if err != nil {
		t.Fatalf("AllocatePeerRange /96 failed: %v", err)
	}
	sub96 := checkFree("/96", subCIDR, subClientIP, 96)
	if sub96.Overlaps(netip.MustParsePrefix("2401:b60:e0da:3e:0:0::/96")) {
		t.Fatalf("/96 should skip subnet 0, got %s", subCIDR)
	}

	// Subnet allocation (/80) should skip subnet 0 and allocate random 2401:b60:e0da:3e:<x>::/80 -> ...:<x>::1
	seen80 := make(map[string]struct{})
	peers := append([]model.WGPeer(nil), existing...)
	for i := 0; i < 5; i++ {
		sub80CIDR, sub80ClientIP, err := AllocatePeerRange(parent, 80, exclude, peers)
		if err != nil {
			t.Fatalf("AllocatePeerRange /80 #%d failed: %v", i, err)
		}
		p80 := checkFree("/80", sub80CIDR, sub80ClientIP, 80)
		if p80.Overlaps(netip.MustParsePrefix("2401:b60:e0da:3e:0::/80")) {
			t.Fatalf("/80 should skip subnet 0, got %s", sub80CIDR)
		}
		if !strings.HasSuffix(sub80ClientIP, "::1") {
			t.Fatalf("/80 clientIP should end with ::1, got %s (cidr=%s)", sub80ClientIP, sub80CIDR)
		}
		if _, dup := seen80[sub80CIDR]; dup {
			t.Fatalf("duplicate /80 allocation: %s", sub80CIDR)
		}
		seen80[sub80CIDR] = struct{}{}
		peers = append(peers, model.WGPeer{AssignedCIDR: sub80CIDR})
	}
	// Verify allocations are not fixed sequential 1, 2, 3, 4, 5
	if _, has1 := seen80["2401:b60:e0da:3e:1::/80"]; has1 {
		if _, has2 := seen80["2401:b60:e0da:3e:2::/80"]; has2 {
			if _, has3 := seen80["2401:b60:e0da:3e:3::/80"]; has3 {
				t.Fatalf("expected random /80 subnets, got sequential 1..3: %v", seen80)
			}
		}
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

	negotiateScript := BuildEnrollBootstrapScript("https://panel.example.com", "secret-tok", "tokyo-node", model.WGPriorityDeprecated, 128, model.WGConnectAuto, 51820, 25.5, "")
	for _, want := range []string{"/api/wg/enroll", "/api/wg/enroll/confirm", "/api/wg/enroll/reverse", "/usr/local/bin/wg-v6-uninstall", "sudo wg-v6-uninstall", "forward_ipv4", "forward_ipv6", "reverse_ipv4", "REQ_TRAFFIC_LIMIT_GB=25.5", `"traffic_limit_gb":`} {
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

func TestTrafficQuotaAccumulationAndAutoDisable(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "state.json"), 8090, "admin", "Pass12345!")
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	mgr := NewManager(st, netmgr.NewManager(), t.TempDir())

	_, pubLimited, _ := GenerateKeyPair()
	_, pubUnlimited, _ := GenerateKeyPair()
	now := time.Now().UTC()

	limitBytes, err := GBToBytes(1) // 1 GiB
	if err != nil || limitBytes != 1024*1024*1024 {
		t.Fatalf("GBToBytes(1) = %d, %v", limitBytes, err)
	}
	if z, err := GBToBytes(0); err != nil || z != 0 {
		t.Fatalf("GBToBytes(0) = %d, %v", z, err)
	}

	_, err = st.UpdateWGConfig(func(c *model.WGConfig) error {
		c.Enabled = false
		c.StaleDays = 3
		c.Peers = []model.WGPeer{
			{
				ID:                "peer-limited",
				Name:              "limited-node",
				Enabled:           true,
				Status:            "active",
				AssignedCIDR:      "2401:b60:e0da:3e:a1::/80",
				ClientIP:          "2401:b60:e0da:3e:a1::1",
				PublicKey:         pubLimited,
				TrafficLimitBytes: limitBytes,
				CreatedAt:         now,
				LastHandshakeAt:   now,
			},
			{
				ID:                "peer-unlimited",
				Name:              "unlimited-node",
				Enabled:           true,
				Status:            "active",
				AssignedCIDR:      "2401:b60:e0da:3e:b2::/80",
				ClientIP:          "2401:b60:e0da:3e:b2::1",
				PublicKey:         pubUnlimited,
				TrafficLimitBytes: 0, // unlimited
				CreatedAt:         now,
				LastHandshakeAt:   now,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateWGConfig failed: %v", err)
	}

	// Step 1: 400 MiB RX + 200 MiB TX = 600 MiB (< 1 GiB) -> stays active, persisted
	revoked := mgr.syncLivenessWithLive(now, map[string]PeerLiveStats{
		pubLimited:   {LatestHandshake: now.Unix(), RxBytes: 400 << 20, TxBytes: 200 << 20, Online: true},
		pubUnlimited: {LatestHandshake: now.Unix(), RxBytes: 2 << 30, TxBytes: 1 << 30, Online: true},
	})
	if revoked != 0 {
		t.Fatalf("expected 0 revoked before hitting quota, got %d", revoked)
	}
	peers := st.WGConfig().Peers
	if peers[0].Status != "active" || !peers[0].Enabled {
		t.Fatalf("limited peer should still be active at 600 MiB, got status=%s enabled=%v", peers[0].Status, peers[0].Enabled)
	}
	if peers[0].TrafficUsedRx != 400<<20 || peers[0].TrafficUsedTx != 200<<20 {
		t.Fatalf("unexpected persisted traffic: rx=%d tx=%d", peers[0].TrafficUsedRx, peers[0].TrafficUsedTx)
	}

	// Step 2: Simulate WireGuard interface restart (kernel counters reset) + another 500 MiB total -> 1100 MiB >= 1 GiB -> auto-disabled!
	revoked = mgr.syncLivenessWithLive(now.Add(2*time.Minute), map[string]PeerLiveStats{
		pubLimited:   {LatestHandshake: now.Unix(), RxBytes: 300 << 20, TxBytes: 200 << 20, Online: true},
		pubUnlimited: {LatestHandshake: now.Unix(), RxBytes: 5 << 30, TxBytes: 5 << 30, Online: true},
	})
	if revoked != 1 {
		t.Fatalf("expected 1 revoked after exceeding quota across counter reset, got %d", revoked)
	}
	peers = st.WGConfig().Peers
	if peers[0].Status != "quota_exceeded" || peers[0].Enabled {
		t.Fatalf("expected limited peer quota_exceeded & disabled, got status=%s enabled=%v", peers[0].Status, peers[0].Enabled)
	}
	if peers[0].TrafficUsedRx != 700<<20 || peers[0].TrafficUsedTx != 400<<20 {
		t.Fatalf("expected cumulative 700MiB/400MiB across reset, got rx=%d tx=%d", peers[0].TrafficUsedRx, peers[0].TrafficUsedTx)
	}
	if peers[1].Status != "active" || !peers[1].Enabled {
		t.Fatalf("unlimited peer must remain active regardless of high traffic, got status=%s enabled=%v", peers[1].Status, peers[1].Enabled)
	}
}

func TestPackageManagerVersionParsers(t *testing.T) {
	aptOut := `nftables:
  Installed: 1.0.9-1build1
  Candidate: 1.0.9-1ubuntu0.1
  Version table:
     1.0.9-1ubuntu0.1 500
wireguard-tools:
  Installed: (none)
  Candidate: 1.0.20210914-1ubuntu4
ndppd:
  Installed: 0.2.5-6build1
  Candidate: 0.2.5-6build1
`
	aptParsed := parseAptCachePolicy(aptOut)
	if got := aptParsed["nftables"]; got.InstalledVersion != "1.0.9-1build1" || got.LatestVersion != "1.0.9-1ubuntu0.1" {
		t.Fatalf("unexpected nftables apt status: %+v", got)
	}
	if got := aptParsed["wireguard-tools"]; got.InstalledVersion != "" || got.LatestVersion != "1.0.20210914-1ubuntu4" {
		t.Fatalf("unexpected wg apt status: %+v", got)
	}
	if got := aptParsed["ndppd"]; got.InstalledVersion != "0.2.5-6build1" || got.LatestVersion != "0.2.5-6build1" {
		t.Fatalf("unexpected ndppd apt status: %+v", got)
	}

	dnfOut := `nftables.x86_64                  1:1.0.9-3.el9                  baseos
wireguard-tools.x86_64           1.0.20210914-2.el9             epel
`
	dnfParsed := parseDnfCheckUpdate(dnfOut, []string{"nftables", "wireguard-tools", "ndppd"})
	if dnfParsed["nftables"] != "1:1.0.9-3.el9" || dnfParsed["wireguard-tools"] != "1.0.20210914-2.el9" || dnfParsed["ndppd"] != "" {
		t.Fatalf("unexpected dnf check-update parse: %+v", dnfParsed)
	}

	apkInst := `nftables-1.0.9-r0 x86_64 {nftables} (GPL-2.0-only) [installed]
wireguard-tools-1.0.20210914-r4 x86_64 {wireguard-tools} (GPL-2.0-only) [installed]
`
	apkUp := `nftables-1.1.1-r0 x86_64 {nftables} (GPL-2.0-only) [upgradable from: nftables-1.0.9-r0]
`
	inst := parseApkInstalled(apkInst, []string{"nftables", "wireguard-tools"})
	if inst["nftables"] != "1.0.9-r0" || inst["wireguard-tools"] != "1.0.20210914-r4" {
		t.Fatalf("unexpected apk installed parse: %+v", inst)
	}
	up := parseApkUpgradable(apkUp, []string{"nftables", "wireguard-tools"})
	if up["nftables"] != "1.1.1-r0" || up["wireguard-tools"] != "" {
		t.Fatalf("unexpected apk upgradable parse: %+v", up)
	}
}

func TestProbeStaticIPv6PoolReservesDefaultHostIP(t *testing.T) {
	mgr := NewManager(nil, nil, t.TempDir())
	mgr.SetProbeDialFunc(func(ctx context.Context, srcIP string) (string, error) {
		return "[2606:4700:4700::1111]:443", nil
	})

	// Only 1 public IPv6 -> must fail because 1 default IPv6 must stay reserved for host.
	single := mgr.ProbeStaticIPv6Pool("eth0", []string{"2001:db8:1::10/64"}, map[string]bool{"2001:db8:1::10": true}, "", nil)
	if single.Passed {
		t.Fatalf("expected single IPv6 host to fail static pool probe, got %+v", single)
	}
	if single.ReservedHostIPv6 != "2001:db8:1::10" {
		t.Fatalf("expected reserved host IPv6 to be recorded, got %q", single.ReservedHostIPv6)
	}

	// Multiple static IPv6s (plus gateway and private ULA which must be ignored) -> passes in static_pool mode.
	multi := mgr.ProbeStaticIPv6Pool(
		"eth0",
		[]string{"2001:db8:1::1", "2001:db8:1::10/128", "2001:db8:1::11/128", "2001:db8:1::12/128", "fd00::1/64"},
		map[string]bool{"2001:db8:1::10": true, "2001:db8:1::11": true, "2001:db8:1::12": true},
		"",
		map[string]string{"2001:db8:1::1": "gateway"},
	)
	if !multi.Passed || multi.Mode != "static_pool" {
		t.Fatalf("expected static_pool pass, got %+v", multi)
	}
	if multi.ReservedHostIPv6 != "2001:db8:1::10" {
		t.Fatalf("expected first valid host IPv6 to be reserved, got %q", multi.ReservedHostIPv6)
	}
	if len(multi.StaticPoolIPs) != 2 {
		t.Fatalf("expected 2 distributable pool IPs, got %v", multi.StaticPoolIPs)
	}
}

func TestAllocatePeerFromPoolExcludesReservedAndForwarding(t *testing.T) {
	pool := []string{"2001:db8:1::11", "2001:db8:1::12", "2001:db8:1::13"}
	// ::11 is used by forwarding; ::12 is already assigned to a WG peer.
	excludes := []string{"2001:db8:1::10", "2001:db8:1::11"}
	existing := []model.WGPeer{
		{Name: "peer1", AssignedCIDR: "2001:db8:1::12/128"},
	}

	cidr, clientIP, err := AllocatePeerFromPool(pool, excludes, existing)
	if err != nil {
		t.Fatalf("expected allocation to succeed, got %v", err)
	}
	if cidr != "2001:db8:1::13/128" || clientIP != "2001:db8:1::13" {
		t.Fatalf("expected 2001:db8:1::13/128, got %s (%s)", cidr, clientIP)
	}

	// Now all pool IPs are taken -> must fail cleanly.
	existing = append(existing, model.WGPeer{Name: "peer2", AssignedCIDR: cidr})
	if _, _, err := AllocatePeerFromPool(pool, excludes, existing); err == nil {
		t.Fatalf("expected pool exhaustion error, got nil")
	}

	// Verify ip -6 route get src parsing matches real multi-IPv6 host output.
	gotSrc := parseRouteGetSrc("2606:4700:4700::1111 from :: via fe80::1 dev ens17 proto ra src 2a0e:97c0:3f4:1::a14 metric 1024 pref medium")
	if gotSrc != "2a0e:97c0:3f4:1::a14" {
		t.Fatalf("expected parsed src 2a0e:97c0:3f4:1::a14, got %q", gotSrc)
	}
}

func TestProbeSingleIPv6EgressAndNATAllocators(t *testing.T) {
	mgr := NewManager(nil, nil, t.TempDir())
	mgr.SetProbeDialFunc(func(ctx context.Context, srcIP string) (string, error) {
		return "[2606:4700:4700::1111]:443", nil
	})

	nat6Probe := mgr.ProbeSingleIPv6Egress("eth0", []string{"2001:db8:9::1/64"}, nil)
	if !nat6Probe.Passed || nat6Probe.Mode != "nat6" || nat6Probe.ReservedHostIPv6 != "2001:db8:9::1" {
		t.Fatalf("expected nat6 probe pass, got %+v", nat6Probe)
	}

	c4, ip4, err := AllocateNAT4IP(nil)
	if err != nil || c4 != "10.66.66.2/32" || ip4 != "10.66.66.2" {
		t.Fatalf("unexpected AllocateNAT4IP result: %s %s %v", c4, ip4, err)
	}
	c4b, _, err := AllocateNAT4IP([]model.WGPeer{{AssignedCIDR: c4}})
	if err != nil || c4b != "10.66.66.3/32" {
		t.Fatalf("expected next NAT4 IP 10.66.66.3/32, got %s %v", c4b, err)
	}

	c6, ip6, err := AllocateNAT6IP(nil)
	if err != nil || c6 != "fd52:5061:6e65:6c00::2/128" || ip6 != "fd52:5061:6e65:6c00::2" {
		t.Fatalf("unexpected AllocateNAT6IP result: %s %s %v", c6, ip6, err)
	}

	nft := BuildWGNATScript("wg-v6", "eth0", "eth0", true, true)
	for _, want := range []string{"table inet v6forge_wg_nat", "10.66.66.0/24", "fd52:5061:6e65:6c00::/64", "masquerade"} {
		if !strings.Contains(nft, want) {
			t.Fatalf("expected WG NAT nftables script to contain %q, got:\n%s", want, nft)
		}
	}

	cfg := model.WGConfig{
		ServerPublicKey: "SERVER_PUB_KEY",
		Endpoint:        "203.0.113.10",
		ListenPort:      51820,
		MTU:             1420,
	}
	v4Peer := model.WGPeer{
		Name:         "pure-v6-client",
		DistMode:     model.WGDistIPv4NAT,
		AssignedCIDR: c4,
		ClientIP:     ip4,
		Priority:     model.WGPriorityAuto,
	}
	conf, err := BuildClientConfig(cfg, v4Peer, "CLIENT_PRIV_KEY")
	if err != nil {
		t.Fatalf("BuildClientConfig ipv4_nat failed: %v", err)
	}
	for _, want := range []string{"Address = 10.66.66.2/32", "AllowedIPs = 0.0.0.0/0", "203.0.113.10/32", "table 51821", "table 51822"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("expected ipv4_nat client conf to contain %q, got:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "AllowedIPs = ::/0") {
		t.Fatalf("ipv4_nat client conf must NOT route IPv6:\n%s", conf)
	}
}

func TestMonthlyTrafficResetAndQuotaRestore(t *testing.T) {
	// Verify short-month clamping (resetDay=31 in Feb -> Feb 28).
	feb28 := LatestMonthlyResetTime(time.Date(2027, 2, 28, 10, 0, 0, 0, time.UTC), 31)
	if feb28.Month() != 2 || feb28.Day() != 28 {
		t.Fatalf("expected Feb 28 reset, got %v", feb28)
	}
	// Before reset day in current month -> previous month's reset day.
	prevJan := LatestMonthlyResetTime(time.Date(2027, 2, 10, 10, 0, 0, 0, time.UTC), 15)
	if prevJan.Month() != 1 || prevJan.Day() != 15 {
		t.Fatalf("expected Jan 15 reset, got %v", prevJan)
	}

	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "state.json"), 8090, "admin", "StrongPass!2026")
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	_, err = st.UpdateWGConfig(func(c *model.WGConfig) error {
		c.Enabled = false
		c.TrafficResetDay = 1
		c.Peers = []model.WGPeer{
			{
				ID:                "p-quota",
				Name:              "monthly-peer",
				Enabled:           false,
				Status:            "quota_exceeded",
				AssignedCIDR:      "2001:db8::2/128",
				PublicKey:         "PUB_MONTHLY",
				TrafficLimitBytes: 100 << 20,
				TrafficUsedRx:     60 << 20,
				TrafficUsedTx:     50 << 20,
				LastKernelRx:      60 << 20,
				LastKernelTx:      50 << 20,
				CreatedAt:         time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC),
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateWGConfig failed: %v", err)
	}

	mgr := NewManager(st, nil, dir)

	// Crossing Feb 1 -> must reset traffic to 0, sync kernel counters, and restore quota_exceeded peer to active!
	mgr.syncLivenessWithLive(time.Date(2027, 2, 1, 8, 0, 0, 0, time.UTC), map[string]PeerLiveStats{
		"PUB_MONTHLY": {RxBytes: 60 << 20, TxBytes: 50 << 20},
	})
	p := st.WGConfig().Peers[0]
	if !p.Enabled || p.Status != "active" {
		t.Fatalf("expected peer restored to active after monthly reset, got enabled=%v status=%s", p.Enabled, p.Status)
	}
	if p.TrafficUsedRx != 0 || p.TrafficUsedTx != 0 {
		t.Fatalf("expected traffic reset to 0, got rx=%d tx=%d", p.TrafficUsedRx, p.TrafficUsedTx)
	}

	// Subsequent sync in the same month must NOT reset again.
	mgr.syncLivenessWithLive(time.Date(2027, 2, 5, 8, 0, 0, 0, time.UTC), map[string]PeerLiveStats{
		"PUB_MONTHLY": {RxBytes: 70 << 20, TxBytes: 55 << 20},
	})
	p2 := st.WGConfig().Peers[0]
	if p2.TrafficUsedRx != 10<<20 || p2.TrafficUsedTx != 5<<20 {
		t.Fatalf("expected 10 MiB / 5 MiB delta in new cycle, got rx=%d tx=%d", p2.TrafficUsedRx, p2.TrafficUsedTx)
	}
}


