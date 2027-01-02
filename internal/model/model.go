package model

import "time"

// EngineType defines which forwarding backend handles a rule.
type EngineType string

const (
	EngineAuto     EngineType = "auto"
	EngineRealm    EngineType = "realm"
	EngineNftables EngineType = "nftables"
)

// PortMode defines how ports are matched and forwarded.
type PortMode string

const (
	PortModeSingle PortMode = "single" // e.g. 8080 -> 443
	PortModeList   PortMode = "list"   // e.g. 80,443,8443 -> same ports
	PortModeRange  PortMode = "range"  // e.g. 10000-10100 -> same ports
	PortModeAll    PortMode = "all"    // 1-65535 (excluding protected ports)
)

// Protocol defines L4 transport protocol.
type Protocol string

const (
	ProtoBoth Protocol = "tcp+udp"
	ProtoTCP  Protocol = "tcp"
	ProtoUDP  Protocol = "udp"
)

// BindMode defines how an IP/subnet is attached to Debian Linux.
type BindMode string

const (
	BindModeExisting BindMode = "existing" // Already present on interface
	BindModeAddr     BindMode = "addr"     // ip addr replace <ip>/<prefix> dev <iface>
	BindModeAnyIP    BindMode = "anyip"    // ip -6 route replace local <cidr> dev lo
)

// ManagedIP represents an IPv4 or IPv6 address managed by the panel.
type ManagedIP struct {
	ID        string    `json:"id"`
	Address   string    `json:"address"`             // Pure IP without CIDR, e.g. 2001:db8::10
	Family    string    `json:"family"`              // "ipv4" or "ipv6"
	Interface string    `json:"interface"`           // Network interface, e.g. eth0, ens3
	Subnet    string    `json:"subnet,omitempty"`    // Source CIDR if split from a prefix, e.g. 2001:db8::/64
	BindMode  BindMode  `json:"bind_mode"`           // existing, addr, anyip
	Bound     bool      `json:"bound"`               // Whether currently bound on OS
	Remark    string    `json:"remark,omitempty"`    // User label
	CreatedAt time.Time `json:"created_at"`
}

// AnyIPRoute represents a local routed IPv6 prefix configured via AnyIP.
type AnyIPRoute struct {
	ID        string    `json:"id"`
	CIDR      string    `json:"cidr"`      // e.g. 2001:db8:1:2::/64
	Interface string    `json:"interface"` // Usually "lo"
	Remark    string    `json:"remark,omitempty"`
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
}

// Rule represents a forwarding rule handled by either realm or nftables.
type Rule struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Enabled       bool       `json:"enabled"`
	Engine        EngineType `json:"engine"`                    // auto, realm, nftables
	ResolvedEngine EngineType `json:"resolved_engine,omitempty"` // actual engine used
	Protocol      Protocol   `json:"protocol"`                  // tcp+udp, tcp, udp

	// Listen side (entry)
	ListenIP   string   `json:"listen_ip"`             // Specific IPv4/IPv6, "0.0.0.0", or "::"
	PortMode   PortMode `json:"port_mode"`             // single, list, range, all
	ListenPort string   `json:"listen_port,omitempty"` // "8080", "80,443", "10000-10050", or "" for all

	// Egress side (source IP binding)
	ThroughIP  string `json:"through_ip,omitempty"` // Outbound source IP (realm through / nftables SNAT)
	OutIface   string `json:"out_iface,omitempty"`  // Optional outbound interface

	// Remote side (destination)
	RemoteHost     string `json:"remote_host"`               // Domain, IPv4, or IPv6
	RemotePort     string `json:"remote_port,omitempty"`     // For single mode; empty means keep original port
	ResolvedRemote string `json:"resolved_remote,omitempty"` // Cached resolved IP for nftables DDNS

	// Extra options
	DNSMode      string `json:"dns_mode,omitempty"` // realm DNS mode override
	ExcludePorts string `json:"exclude_ports,omitempty"`
	Remark       string `json:"remark,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Settings holds global panel and engine configuration.
type Settings struct {
	PanelPort         int      `json:"panel_port"`
	SSHPort           int      `json:"ssh_port"`
	ProtectedPorts    []int    `json:"protected_ports"`     // Always excluded from full-port nftables DNAT
	RealmBinaryPath   string   `json:"realm_binary_path"`   // Default /usr/local/bin/realm
	RealmDNSMode      string   `json:"realm_dns_mode"`      // ipv4_and_ipv6, ipv4_only, ipv6_only, etc.
	RealmLogLevel     string   `json:"realm_log_level"`     // off, error, warn, info, debug
	DDNSIntervalSec   int      `json:"ddns_interval_sec"`   // Interval to re-resolve domain targets for nftables
	AutoApplyOnBoot   bool     `json:"auto_apply_on_boot"`
	AdminUsername     string   `json:"admin_username"`
	AdminPasswordHash string   `json:"admin_password_hash"` // format: pbkdf2-sha256$<iter>$<salt>$<hex> (legacy sha256$ supported)
	SessionSecret     string   `json:"session_secret"`
}

// WGPriorityMode controls how the client server prioritizes the distributed IPv6 address.
type WGPriorityMode string

const (
	// WGPriorityAuto detects at tunnel up whether the remote host has native IPv6:
	// if native IPv6 exists -> deprecated (inbound + fallback only);
	// if no native IPv6 exists -> preferred (normal dual-stack outbound + inbound).
	WGPriorityAuto WGPriorityMode = "auto"
	// WGPriorityDeprecated marks the WG IPv6 address as deprecated (preferred_lft 0)
	// and uses a high-metric default route with source-based policy routing:
	// inbound & reply always work; outbound uses native IPv6 if present, or falls back to WG IPv6 if none.
	WGPriorityDeprecated WGPriorityMode = "deprecated"
	// WGPriorityPreferred prefers the WG IPv6 address for both inbound and outbound IPv6 traffic.
	WGPriorityPreferred WGPriorityMode = "preferred"
	// WGPriorityInboundOnly marks the WG IPv6 deprecated and installs only policy routing (no default route).
	WGPriorityInboundOnly WGPriorityMode = "inbound_only"
)

// WGPrefixProbe caches the result of testing host IPv6/IPv4 distribution capabilities:
// - Mode "prefix": full routed IPv6 prefix (e.g. /64), public IPv6 ingress+egress
// - Mode "static_pool": multiple discrete public IPv6s (1 reserved for host), public /128 ingress+egress
// - Mode "nat6": single public IPv6, shared NAT66 egress-only (ULA)
// - IPv4EgressAvailable: host has IPv4 outbound connectivity for shared NAT44 egress-only
type WGPrefixProbe struct {
	Prefix              string    `json:"prefix"`
	Interface           string    `json:"interface"`
	ProbeIP             string    `json:"probe_ip,omitempty"`
	Passed              bool      `json:"passed"`
	Mode                string    `json:"mode,omitempty"`                  // "prefix", "static_pool", "nat6", or ""
	ReservedHostIPv6    string    `json:"reserved_host_ipv6,omitempty"`    // Default host IPv6 reserved exclusively for host
	StaticPoolIPs       []string  `json:"static_pool_ips,omitempty"`       // Distributable discrete public IPv6s (/128)
	IPv4EgressAvailable bool      `json:"ipv4_egress_available,omitempty"` // Host can provide shared IPv4 NAT egress
	IPv4Interface       string    `json:"ipv4_interface,omitempty"`        // Host outbound IPv4 NIC
	IPv4OutIP           string    `json:"ipv4_out_ip,omitempty"`           // Host primary/outbound IPv4
	Message             string    `json:"message"`
	CheckedAt           time.Time `json:"checked_at,omitempty"`
}

// WGDistMode defines what network resource a WireGuard peer receives.
type WGDistMode string

const (
	WGDistAuto       WGDistMode = "auto"        // Auto: public IPv6 if available (unless peer lacks IPv4), else fill missing stack via NAT egress
	WGDistIPv6Public WGDistMode = "ipv6_public" // Public IPv6 (/64 or static pool)
	WGDistIPv6NAT    WGDistMode = "ipv6_nat"    // Shared IPv6 NAT66 egress-only (ULA)
	WGDistIPv4NAT    WGDistMode = "ipv4_nat"    // Shared IPv4 NAT44 egress-only (private /32)
)

// WGConnectMode defines who initiates the WireGuard UDP handshake.
type WGConnectMode string

const (
	// WGConnectAuto negotiates automatically: forward IPv4 -> forward IPv6 -> reverse IPv4.
	WGConnectAuto WGConnectMode = "auto"
	// WGConnectForward means the remote peer connects to this host's endpoint.
	WGConnectForward WGConnectMode = "forward"
	// WGConnectReverse means this host (e.g. outbound-only NAT IPv4) initiates to the remote peer's public IPv4:port.
	WGConnectReverse WGConnectMode = "reverse"
)

// WGPeer represents a remote server receiving a distributed IPv6 or NAT egress via WireGuard.
type WGPeer struct {
	ID                string         `json:"id"`
	Name              string         `json:"name"`
	Enabled           bool           `json:"enabled"`
	Status            string         `json:"status"` // "active", "disabled", "expired", "quota_exceeded"
	DistMode          WGDistMode     `json:"dist_mode,omitempty"` // ipv6_public (default if empty), ipv6_nat, ipv4_nat
	AssignedCIDR      string         `json:"assigned_cidr"`       // e.g. "2401:...::1001/128", "fd52:...::2/128", or "10.66.66.2/32"
	NAT4CIDR          string         `json:"nat4_cidr,omitempty"` // Optional extra private IPv4 /32 when peer gets public IPv6 + IPv4 NAT egress
	ClientIP          string         `json:"client_ip"`           // IP assigned on client wg interface
	Priority          WGPriorityMode `json:"priority"`            // auto, deprecated, preferred, inbound_only
	ConnectMode       WGConnectMode  `json:"connect_mode,omitempty"`   // auto, forward, reverse
	NegotiatedVia     string         `json:"negotiated_via,omitempty"` // forward_ipv4, forward_ipv6, reverse_ipv4
	PeerEndpoint      string         `json:"peer_endpoint,omitempty"`  // Remote peer's public IPv4:port for reverse mode
	PeerPort          int            `json:"peer_port,omitempty"`      // Remote peer's UDP listen port for reverse mode
	PublicKey         string         `json:"public_key"`
	PrivateKey        string         `json:"private_key,omitempty"` // Empty if client generated key locally during enroll
	PresharedKey      string         `json:"preshared_key,omitempty"`
	DownloadToken     string         `json:"download_token,omitempty"` // Secret token for one-line script fetch
	AutoEnrolled      bool           `json:"auto_enrolled,omitempty"`
	TrafficLimitBytes int64          `json:"traffic_limit_bytes,omitempty"` // 0 = unlimited; bidirectional (rx+tx) cap in bytes
	TrafficUsedRx     int64          `json:"traffic_used_rx,omitempty"`     // Persisted cumulative RX bytes
	TrafficUsedTx     int64          `json:"traffic_used_tx,omitempty"`     // Persisted cumulative TX bytes
	TrafficLastResetAt time.Time     `json:"traffic_last_reset_at,omitempty"` // Last monthly traffic reset timestamp
	LastKernelRx      int64          `json:"last_kernel_rx,omitempty"`      // Last observed wg dump RX counter
	LastKernelTx      int64          `json:"last_kernel_tx,omitempty"`      // Last observed wg dump TX counter
	CreatedAt         time.Time      `json:"created_at"`
	LastHandshakeAt   time.Time      `json:"last_handshake_at,omitempty"`
	ExpiredAt         time.Time      `json:"expired_at,omitempty"`
	Remark            string         `json:"remark,omitempty"`
}

// WGConfig holds host WireGuard IPv6 distribution settings and peers.
type WGConfig struct {
	Enabled                     bool           `json:"enabled"`
	Interface                   string         `json:"interface"`               // Default: "wg-v6"
	ListenPort                  int            `json:"listen_port"`             // Default: 51820
	ExternalPort                int            `json:"external_port,omitempty"` // Optional NAT-mapped external UDP port; probed alongside ListenPort
	Endpoint                    string         `json:"endpoint"`                // Public IPv4/domain:port reachable by remote servers
	PanelBaseURL                string         `json:"panel_base_url"`          // Base URL used in generated curl commands
	ParentCIDR                  string         `json:"parent_cidr"`             // Verified IPv6 prefix, e.g. 2401:b60:e0da:3e::/64
	ParentInterface             string         `json:"parent_interface"`        // Outbound host NIC, e.g. ens18
	ServerPrivateKey            string         `json:"server_private_key"`      // Redacted in API responses
	ServerPublicKey             string         `json:"server_public_key"`
	MTU                         int            `json:"mtu"`                     // Default: 1420
	StaleDays                   int            `json:"stale_days"`              // Default: 3 (0 disables auto-expiry)
	TrafficResetDay             int            `json:"traffic_reset_day,omitempty"` // Monthly traffic reset day (1-31); 0 disables automatic reset
	EnrollEnabled               bool           `json:"enroll_enabled"`          // Allow self-provisioning endpoint
	EnrollSecret                string         `json:"enroll_secret,omitempty"` // Secret token for /api/wg/enroll
	EnrollDefaultPrefix         int            `json:"enroll_default_prefix"`   // Default: 128 (/128 single IP)
	EnrollDefaultPriority       WGPriorityMode `json:"enroll_default_priority"` // Default: deprecated
	EnrollMaxPeers              int            `json:"enroll_max_peers"`        // Default: 50
	EnrollDefaultTrafficLimitGB float64        `json:"enroll_default_traffic_limit_gb,omitempty"` // Default: 0 (unlimited)
	PrefixProbe                 WGPrefixProbe  `json:"prefix_probe"`
	Peers                       []WGPeer       `json:"peers"`
}

// AppState is the persisted root state saved to JSON.
type AppState struct {
	Settings    Settings     `json:"settings"`
	ManagedIPs  []ManagedIP  `json:"managed_ips"`
	AnyIPRoutes []AnyIPRoute `json:"anyip_routes"`
	Rules       []Rule       `json:"rules"`
	WireGuard   WGConfig     `json:"wireguard"`
}

// SystemInterface describes a network interface discovered on the host.
type SystemInterface struct {
	Name      string   `json:"name"`
	Flags     string   `json:"flags"`
	IPv4Addrs []string `json:"ipv4_addrs"`
	IPv6Addrs []string `json:"ipv6_addrs"`
	Prefixes  []string `json:"prefixes"`
}

// EngineStatus reports runtime health of both forwarding engines.
type EngineStatus struct {
	RealmInstalled   bool   `json:"realm_installed"`
	RealmVersion     string `json:"realm_version"`
	RealmRunning     bool   `json:"realm_running"`
	RealmPID         int    `json:"realm_pid"`
	RealmRuleCount   int    `json:"realm_rule_count"`
	RealmLastError   string `json:"realm_last_error,omitempty"`
	NftAvailable     bool   `json:"nft_available"`
	NftVersion       string `json:"nft_version"`
	NftRuleCount     int    `json:"nft_rule_count"`
	NftLastError     string `json:"nft_last_error,omitempty"`
	IPv4Forward      bool   `json:"ipv4_forward"`
	IPv6Forward      bool   `json:"ipv6_forward"`
	IPv6NonLocalBind bool   `json:"ipv6_nonlocal_bind"`
	LastAppliedAt    string `json:"last_applied_at,omitempty"`
}
