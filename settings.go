package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

type HiddenService struct {
	Alias       string             `json:"alias"`
	IdentityDir string             `json:"identity_dir"`
	VirtualPort int                `json:"virtual_port"`
	Target      string             `json:"target"`
	HealthCheck *HealthCheckConfig `json:"health_check,omitempty"`
}

// HealthCheckConfig controls the agent-side liveness probe for one virtual
// port. All fields are optional; missing values use conservative defaults
// (enabled, TCP connect, 10s interval, 2s timeout, 2 failures / 1 success).
// Set Enabled=false to keep the legacy behavior of always advertising the port
// while the agent session is connected.
type HealthCheckConfig struct {
	Enabled         *bool  `json:"enabled,omitempty"`
	Type            string `json:"type,omitempty"` // "tcp" (default) or "http"
	Path            string `json:"path,omitempty"` // HTTP path, default "/"
	IntervalSeconds int    `json:"interval_seconds,omitempty"`
	TimeoutSeconds  int    `json:"timeout_seconds,omitempty"`
	Failures        int    `json:"failures,omitempty"`
	Successes       int    `json:"successes,omitempty"`
}

type Settings struct {
	Role    string `json:"role"`
	DBName  string `json:"db_name"`
	LogFile string `json:"log_file"`

	// ConfigPath is the file this configuration was loaded from. It is not part
	// of the JSON document.
	ConfigPath string `json:"-"`
	// Meter is shared by the client and agent parts of a combined process.
	Meter *TrafficMeter `json:"-"`

	TunnelListen            string   `json:"tunnel_listen"`
	ProxyListen             string   `json:"proxy_listen"`
	HealthListen            string   `json:"health_listen"`
	ExitProxy               string   `json:"exit_proxy"`
	ExitProxyFallbackDirect bool     `json:"exit_proxy_fallback_direct"`
	OnionProxy              string   `json:"onion_proxy"`
	I2PProxy                string   `json:"i2p_proxy"`
	TLSCertFile             string   `json:"tls_cert_file"`
	TLSKeyFile              string   `json:"tls_key_file"`
	DNServers               []string `json:"dns_servers"`
	HeartbeatTimeoutSeconds int      `json:"heartbeat_timeout_seconds"`
	AllowedAgents           []string `json:"allowed_agents"`

	// Node's own clearnet exit policy.
	NodeExitAllowPrivate bool `json:"node_exit_allow_private"`

	// Client exit sharing.
	ExitPolicy                 string   `json:"exit_policy"`
	ClientExitStrategy         string   `json:"client_exit_strategy"`
	ClientExitAllowPrivate     bool     `json:"client_exit_allow_private"`
	ClientExitAllowOnion       bool     `json:"client_exit_allow_onion"`
	ClientExitExcludeRequester *bool    `json:"client_exit_exclude_requester,omitempty"`
	ClientExitMaxStreams       int      `json:"client_exit_max_streams"`
	ClientExitAllowedKeys      []string `json:"client_exit_allowed_keys"`
	ClientExitDeniedKeys       []string `json:"client_exit_denied_keys"`
	ClientExitCooldownSeconds  int      `json:"client_exit_cooldown_seconds"`

	ServeExit             bool `json:"serve_exit"`
	ServeExitMaxStreams   int  `json:"serve_exit_max_streams"`
	ServeExitAllowPrivate bool `json:"serve_exit_allow_private"`
	ServeExitAllowOnion   bool `json:"serve_exit_allow_onion"`

	ControlListen    string `json:"control_listen"`
	ControlTokenFile string `json:"control_token_file"`

	NodeKeyFile        string   `json:"node_key_file"`
	PeerKeyFile        string   `json:"peer_key_file"`
	SeedNodes          []string `json:"seed_nodes"`
	AdvertiseAddr      string   `json:"advertise_addr"`
	AllowedNodes       []string `json:"allowed_nodes"`
	PeerDiscovery      bool     `json:"peer_discovery"`
	PeerRefreshSeconds int      `json:"peer_refresh_seconds"`
	PeerMax            int      `json:"peer_max"`
	PeerCacheFile      string   `json:"peer_cache_file"`
	PeerAllowPrivate   bool     `json:"peer_allow_private"`
	// PeerDenylist blocks nodes/peers by address (host:port). Denied addresses
	// are never dialed or re-added from discovery/cache.
	PeerDenylist []string `json:"peer_denylist"`

	NodeAddr        string            `json:"node_addr"`
	NodeAddrs       []string          `json:"node_addrs"`
	NodeStrategy    string            `json:"node_strategy"`
	NodeCAFiles     map[string]string `json:"node_ca_files"`
	TLSCAFile       string            `json:"tls_ca_file"`
	TLSSkipVerify   bool              `json:"tls_skip_verify"`
	NodeAuth        string            `json:"node_auth"`
	IdentityDir     string            `json:"identity_dir"`
	HiddenServices  []HiddenService   `json:"hidden_services"`
	HeartbeatSecond int               `json:"heartbeat_seconds"`
	ClientKeyFile   string            `json:"client_key_file"`
	Aliases         map[string]string `json:"aliases"`

	StatsEnabled         bool     `json:"stats_enabled"`
	StatsNickname        string   `json:"stats_nickname"`
	StatsURLs            []string `json:"stats_urls"`
	StatsIntervalSeconds int      `json:"stats_interval_seconds"`
	StatsProxy           string   `json:"stats_proxy"`

	// Anti-DoS limits. Zero means "use the default".
	MaxConnections              int `json:"max_connections"`
	MaxConnectionsPerIP         int `json:"max_connections_per_ip"`
	MaxStreamsPerSession        int `json:"max_streams_per_session"`
	MaxStreamsGlobal            int `json:"max_streams_global"`
	MaxServicesPerAgent         int `json:"max_services_per_agent"`
	MaxAgentSessions            int `json:"max_agent_sessions"`
	RequestHeaderTimeoutSeconds int `json:"request_header_timeout_seconds"`
	HandshakeTimeoutSeconds     int `json:"handshake_timeout_seconds"`
	VirtualPortTimeoutSeconds   int `json:"virtual_port_timeout_seconds"`
	E2EHandshakeTimeoutSeconds  int `json:"e2e_handshake_timeout_seconds"`
	StreamIdleTimeoutSeconds    int `json:"stream_idle_timeout_seconds"`
	PeerCallbackConcurrency     int `json:"peer_callback_concurrency"`
	MaxOnlineServices           int `json:"max_online_services"`
	ServiceTTLSeconds           int `json:"service_ttl_seconds"`
	MaxStoredServices           int `json:"max_stored_services"`
}

const (
	defaultMaxConnections              = 8192
	defaultMaxConnectionsPerIP         = 1024
	defaultMaxStreamsPerSession        = 128
	defaultMaxStreamsGlobal            = 16384
	defaultMaxServicesPerAgent         = 256
	defaultMaxAgentSessions            = 1024
	defaultRequestHeaderTimeoutSeconds = 10
	defaultHandshakeTimeoutSeconds     = 15
	defaultVirtualPortTimeoutSeconds   = 10
	defaultE2EHandshakeTimeoutSeconds  = 15
	defaultStreamIdleTimeoutSeconds    = 900
	defaultPeerCallbackConcurrency     = 16
	defaultMaxOnlineServices           = 100000
	defaultServiceTTLSeconds           = 86400
	defaultMaxStoredServices           = 200000
)

var defaultStatsURLs = []string{
	"https://surfaceproject.org/trafic",
	"http://surfai3ay34nlklg.surface/trafic",
}

var defaultSeedNodes = []string{
	"162.35.99.111:9253",
	"157.250.198.67:9253",
	"161.129.68.197:9253",
}

func defaultSettings() *Settings {
	return &Settings{
		Role:                    "node",
		DBName:                  "surface.db",
		LogFile:                 "surface.log",
		TunnelListen:            "0.0.0.0:9253",
		ProxyListen:             "127.0.0.1:9252",
		TLSCertFile:             "certs/node.crt",
		TLSKeyFile:              "certs/node.key",
		DNServers:               []string{"1.1.1.1:53", "8.8.8.8:53"},
		OnionProxy:              "socks5://127.0.0.1:9050",
		I2PProxy:                "http://127.0.0.1:4444",
		HeartbeatTimeoutSeconds: 45,
		IdentityDir:             "identity",
		HeartbeatSecond:         15,
		ClientKeyFile:           "keys/client.key",
		Aliases:                 map[string]string{},
		NodeAuth:                "pinned",
		NodeKeyFile:             "keys/node.key",
		PeerKeyFile:             "keys/peer.key",
		SeedNodes:               append([]string(nil), defaultSeedNodes...),
		PeerDiscovery:           true,
		PeerRefreshSeconds:      300,
		PeerMax:                 64,
		PeerCacheFile:           "keys/peers.json",
		PeerDenylist:            []string{},

		ExitPolicy:                "direct",
		ClientExitStrategy:        "round_robin",
		ClientExitMaxStreams:      32,
		ClientExitCooldownSeconds: 30,
		ServeExitMaxStreams:       16,
		ControlListen:             "127.0.0.1:9293",
		ControlTokenFile:          "keys/control.token",

		StatsEnabled:         true,
		StatsURLs:            append([]string(nil), defaultStatsURLs...),
		StatsIntervalSeconds: 60,

		MaxConnections:              defaultMaxConnections,
		MaxConnectionsPerIP:         defaultMaxConnectionsPerIP,
		MaxStreamsPerSession:        defaultMaxStreamsPerSession,
		MaxStreamsGlobal:            defaultMaxStreamsGlobal,
		MaxServicesPerAgent:         defaultMaxServicesPerAgent,
		MaxAgentSessions:            defaultMaxAgentSessions,
		RequestHeaderTimeoutSeconds: defaultRequestHeaderTimeoutSeconds,
		HandshakeTimeoutSeconds:     defaultHandshakeTimeoutSeconds,
		VirtualPortTimeoutSeconds:   defaultVirtualPortTimeoutSeconds,
		E2EHandshakeTimeoutSeconds:  defaultE2EHandshakeTimeoutSeconds,
		StreamIdleTimeoutSeconds:    defaultStreamIdleTimeoutSeconds,
		PeerCallbackConcurrency:     defaultPeerCallbackConcurrency,
		MaxOnlineServices:           defaultMaxOnlineServices,
		ServiceTTLSeconds:           defaultServiceTTLSeconds,
		MaxStoredServices:           defaultMaxStoredServices,
	}
}

func (s *Settings) applyDefaults() {
	d := defaultSettings()
	if s.Role == "" {
		s.Role = d.Role
	}
	if s.DBName == "" {
		s.DBName = d.DBName
	}
	if s.LogFile == "" {
		s.LogFile = d.LogFile
	}
	if s.TunnelListen == "" {
		s.TunnelListen = d.TunnelListen
	}
	if s.ProxyListen == "" {
		s.ProxyListen = d.ProxyListen
	}
	if s.TLSCertFile == "" {
		s.TLSCertFile = d.TLSCertFile
	}
	if s.TLSKeyFile == "" {
		s.TLSKeyFile = d.TLSKeyFile
	}
	if len(s.DNServers) == 0 {
		s.DNServers = d.DNServers
	}
	if s.OnionProxy == "" {
		s.OnionProxy = d.OnionProxy
	}
	if s.I2PProxy == "" {
		s.I2PProxy = d.I2PProxy
	}
	if s.HeartbeatTimeoutSeconds <= 0 {
		s.HeartbeatTimeoutSeconds = d.HeartbeatTimeoutSeconds
	}
	if s.IdentityDir == "" {
		s.IdentityDir = d.IdentityDir
	}
	if s.HeartbeatSecond <= 0 {
		s.HeartbeatSecond = d.HeartbeatSecond
	}
	if s.ClientKeyFile == "" {
		s.ClientKeyFile = d.ClientKeyFile
	}
	if s.Aliases == nil {
		s.Aliases = map[string]string{}
	}
	if s.NodeAuth == "" {
		s.NodeAuth = d.NodeAuth
	}
	if s.NodeKeyFile == "" {
		s.NodeKeyFile = d.NodeKeyFile
	}
	if s.PeerKeyFile == "" {
		s.PeerKeyFile = d.PeerKeyFile
	}
	if s.SeedNodes == nil {
		s.SeedNodes = append([]string(nil), d.SeedNodes...)
	}
	if s.PeerRefreshSeconds <= 0 {
		s.PeerRefreshSeconds = d.PeerRefreshSeconds
	}
	if s.PeerMax <= 0 {
		s.PeerMax = d.PeerMax
	}
	if s.PeerCacheFile == "" {
		s.PeerCacheFile = d.PeerCacheFile
	}
	if s.ExitPolicy == "" {
		s.ExitPolicy = d.ExitPolicy
	}
	if s.ClientExitStrategy == "" {
		s.ClientExitStrategy = d.ClientExitStrategy
	}
	if s.ClientExitMaxStreams <= 0 {
		s.ClientExitMaxStreams = d.ClientExitMaxStreams
	}
	if s.ClientExitCooldownSeconds <= 0 {
		s.ClientExitCooldownSeconds = d.ClientExitCooldownSeconds
	}
	if s.ServeExitMaxStreams <= 0 {
		s.ServeExitMaxStreams = d.ServeExitMaxStreams
	}
	if s.ControlListen == "" {
		s.ControlListen = d.ControlListen
	}
	if s.ControlTokenFile == "" {
		s.ControlTokenFile = d.ControlTokenFile
	}
	if s.MaxConnections <= 0 {
		s.MaxConnections = d.MaxConnections
	}
	if s.MaxConnectionsPerIP <= 0 {
		s.MaxConnectionsPerIP = d.MaxConnectionsPerIP
	}
	if s.MaxStreamsPerSession <= 0 {
		s.MaxStreamsPerSession = d.MaxStreamsPerSession
	}
	if s.MaxStreamsGlobal <= 0 {
		s.MaxStreamsGlobal = d.MaxStreamsGlobal
	}
	if s.MaxServicesPerAgent <= 0 {
		s.MaxServicesPerAgent = d.MaxServicesPerAgent
	}
	if s.MaxAgentSessions <= 0 {
		s.MaxAgentSessions = d.MaxAgentSessions
	}
	if s.RequestHeaderTimeoutSeconds <= 0 {
		s.RequestHeaderTimeoutSeconds = d.RequestHeaderTimeoutSeconds
	}
	if s.HandshakeTimeoutSeconds <= 0 {
		s.HandshakeTimeoutSeconds = d.HandshakeTimeoutSeconds
	}
	if s.VirtualPortTimeoutSeconds <= 0 {
		s.VirtualPortTimeoutSeconds = d.VirtualPortTimeoutSeconds
	}
	if s.E2EHandshakeTimeoutSeconds <= 0 {
		s.E2EHandshakeTimeoutSeconds = d.E2EHandshakeTimeoutSeconds
	}
	if s.StreamIdleTimeoutSeconds <= 0 {
		s.StreamIdleTimeoutSeconds = d.StreamIdleTimeoutSeconds
	}
	if s.PeerCallbackConcurrency <= 0 {
		s.PeerCallbackConcurrency = d.PeerCallbackConcurrency
	}
	if s.MaxOnlineServices <= 0 {
		s.MaxOnlineServices = d.MaxOnlineServices
	}
	if s.ServiceTTLSeconds <= 0 {
		s.ServiceTTLSeconds = d.ServiceTTLSeconds
	}
	if s.MaxStoredServices <= 0 {
		s.MaxStoredServices = d.MaxStoredServices
	}
	if s.StatsURLs == nil {
		s.StatsURLs = append([]string(nil), d.StatsURLs...)
	}
	if s.StatsIntervalSeconds <= 0 {
		s.StatsIntervalSeconds = d.StatsIntervalSeconds
	}
}

func LoadSettings(path string) (*Settings, error) {
	if path == "" {
		return nil, errors.New("config path is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := defaultSettings()
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, err
	}
	s.ConfigPath = path
	s.applyDefaults()
	if err := s.validate(); err != nil {
		return nil, err
	}
	return s, nil
}

// effectiveNodeAddrs returns the list of node addresses to connect to.
// NodeAddrs takes precedence over NodeAddr for backwards compatibility.
func (s *Settings) effectiveNodeAddrs() []string {
	if len(s.NodeAddrs) > 0 {
		out := make([]string, 0, len(s.NodeAddrs))
		for _, addr := range s.NodeAddrs {
			addr = strings.TrimSpace(addr)
			if addr != "" {
				out = append(out, addr)
			}
		}
		return out
	}
	if s.NodeAddr != "" {
		return []string{s.NodeAddr}
	}
	if len(s.SeedNodes) > 0 {
		return s.effectiveSeedNodes()
	}
	return nil
}

// peerDenied reports whether addr is in peer_denylist.
func (s *Settings) peerDenied(addr string) bool {
	if s == nil || len(s.PeerDenylist) == 0 {
		return false
	}
	norm := normalizePeerAddrLoose(strings.TrimSpace(addr))
	if norm == "" {
		return false
	}
	for _, raw := range s.PeerDenylist {
		if normalizePeerAddrLoose(strings.TrimSpace(raw)) == norm {
			return true
		}
	}
	return false
}

// effectiveNodeStrategy returns the normalized strategy name.
func (s *Settings) effectiveNodeStrategy() string {
	switch strings.ToLower(strings.TrimSpace(s.NodeStrategy)) {
	case "latency":
		return "latency"
	case "random":
		return "random"
	case "", "round_robin":
		return "round_robin"
	default:
		return "round_robin"
	}
}

// effectiveNodeAuth returns the node authentication mode.
// "none" means the node is treated as an untrusted relay (TLS encryption only).
func (s *Settings) effectiveNodeAuth() string {
	if strings.ToLower(strings.TrimSpace(s.NodeAuth)) == "none" {
		return "none"
	}
	return "pinned"
}

// effectiveExitPolicy returns the clearnet exit policy for a node.
func (s *Settings) effectiveExitPolicy() string {
	switch strings.ToLower(strings.TrimSpace(s.ExitPolicy)) {
	case "prefer_clients", "prefer-clients", "clients":
		return "prefer_clients"
	case "only_clients", "only-clients", "clients_only":
		return "only_clients"
	default:
		return "direct"
	}
}

// effectiveClientExitStrategy returns the selection strategy for exit peers.
func (s *Settings) effectiveClientExitStrategy() string {
	switch strings.ToLower(strings.TrimSpace(s.ClientExitStrategy)) {
	case "random":
		return "random"
	default:
		return "round_robin"
	}
}

// effectiveClientExitExcludeRequester defaults to true so a client is never
// used as its own exit.
func (s *Settings) effectiveClientExitExcludeRequester() bool {
	if s.ClientExitExcludeRequester == nil {
		return true
	}
	return *s.ClientExitExcludeRequester
}

// validate checks for configuration errors.
func (s *Settings) validate() error {
	strategy := strings.ToLower(strings.TrimSpace(s.NodeStrategy))
	switch strategy {
	case "", "round_robin", "latency", "random":
		// ok
	default:
		return fmt.Errorf("unknown node_strategy %q (use round_robin, latency, or random)", s.NodeStrategy)
	}
	switch strings.ToLower(strings.TrimSpace(s.NodeAuth)) {
	case "", "pinned", "none":
		// ok
	default:
		return fmt.Errorf("unknown node_auth %q (use pinned or none)", s.NodeAuth)
	}
	switch strings.ToLower(strings.TrimSpace(s.ExitPolicy)) {
	case "", "direct", "prefer_clients", "prefer-clients", "clients", "only_clients", "only-clients", "clients_only":
		// ok
	default:
		return fmt.Errorf("unknown exit_policy %q (use direct, prefer_clients or only_clients)", s.ExitPolicy)
	}
	switch strings.ToLower(strings.TrimSpace(s.ClientExitStrategy)) {
	case "", "round_robin", "random":
		// ok
	default:
		return fmt.Errorf("unknown client_exit_strategy %q (use round_robin or random)", s.ClientExitStrategy)
	}
	if s.ClientExitMaxStreams != 0 && (s.ClientExitMaxStreams < 1 || s.ClientExitMaxStreams > 256) {
		return fmt.Errorf("client_exit_max_streams must be between 1 and 256")
	}
	if s.ServeExitMaxStreams != 0 && (s.ServeExitMaxStreams < 1 || s.ServeExitMaxStreams > 256) {
		return fmt.Errorf("serve_exit_max_streams must be between 1 and 256")
	}
	if s.ClientExitCooldownSeconds != 0 && s.ClientExitCooldownSeconds < 1 {
		return fmt.Errorf("client_exit_cooldown_seconds must be at least 1")
	}
	for _, key := range s.ClientExitAllowedKeys {
		if _, err := ParsePublicKey(key); err != nil {
			return fmt.Errorf("client_exit_allowed_keys: %w", err)
		}
	}
	for _, key := range s.ClientExitDeniedKeys {
		if _, err := ParsePublicKey(key); err != nil {
			return fmt.Errorf("client_exit_denied_keys: %w", err)
		}
	}
	if _, err := parseOnionProxy(s.OnionProxy); err != nil {
		return err
	}
	if _, err := parseI2PProxy(s.I2PProxy); err != nil {
		return err
	}
	if s.PeerDiscovery {
		for _, addr := range s.SeedNodes {
			if _, err := normalizeSeedAddr(addr); err != nil {
				return fmt.Errorf("seed_nodes: %w", err)
			}
		}
		if s.AdvertiseAddr != "" {
			if _, err := normalizePeerAddr(s.AdvertiseAddr, s.PeerAllowPrivate); err != nil {
				return fmt.Errorf("advertise_addr: %w", err)
			}
		}
		for _, key := range s.AllowedNodes {
			if _, err := ParsePublicKey(key); err != nil {
				return fmt.Errorf("allowed_nodes: %w", err)
			}
		}
		if s.PeerRefreshSeconds < 30 {
			return fmt.Errorf("peer_refresh_seconds must be at least 30")
		}
		if s.PeerMax < 1 || s.PeerMax > 1024 {
			return fmt.Errorf("peer_max must be between 1 and 1024")
		}
	}
	if s.MaxConnections < 0 || s.MaxConnections > 65535 {
		return fmt.Errorf("max_connections must be between 0 and 65535")
	}
	if s.MaxConnectionsPerIP < 0 || s.MaxConnectionsPerIP > 65535 {
		return fmt.Errorf("max_connections_per_ip must be between 0 and 65535")
	}
	if s.MaxStreamsPerSession < 0 || s.MaxStreamsPerSession > 4096 {
		return fmt.Errorf("max_streams_per_session must be between 0 and 4096")
	}
	if s.MaxStreamsGlobal < 0 || s.MaxStreamsGlobal > 65535 {
		return fmt.Errorf("max_streams_global must be between 0 and 65535")
	}
	if s.MaxServicesPerAgent < 0 || s.MaxServicesPerAgent > 4096 {
		return fmt.Errorf("max_services_per_agent must be between 0 and 4096")
	}
	if s.MaxAgentSessions < 0 || s.MaxAgentSessions > 65535 {
		return fmt.Errorf("max_agent_sessions must be between 0 and 65535")
	}
	for name, value := range map[string]int{
		"request_header_timeout_seconds": s.RequestHeaderTimeoutSeconds,
		"handshake_timeout_seconds":      s.HandshakeTimeoutSeconds,
		"virtual_port_timeout_seconds":   s.VirtualPortTimeoutSeconds,
		"e2e_handshake_timeout_seconds":  s.E2EHandshakeTimeoutSeconds,
		"stream_idle_timeout_seconds":    s.StreamIdleTimeoutSeconds,
	} {
		if value < 0 || value > 24*3600 {
			return fmt.Errorf("%s must be between 0 and 86400", name)
		}
	}
	if s.PeerCallbackConcurrency < 0 || s.PeerCallbackConcurrency > 256 {
		return fmt.Errorf("peer_callback_concurrency must be between 0 and 256")
	}
	if s.MaxOnlineServices < 0 || s.MaxOnlineServices > 10_000_000 {
		return fmt.Errorf("max_online_services must be between 0 and 10000000")
	}
	if s.ServiceTTLSeconds < 0 || s.ServiceTTLSeconds > 365*24*3600 {
		return fmt.Errorf("service_ttl_seconds must be between 0 and 31536000")
	}
	if s.MaxStoredServices < 0 || s.MaxStoredServices > 100_000_000 {
		return fmt.Errorf("max_stored_services must be between 0 and 100000000")
	}
	return nil
}

func (s *Settings) effectiveSeedNodes() []string {
	out := make([]string, 0, len(s.SeedNodes))
	for _, addr := range s.SeedNodes {
		addr = strings.TrimSpace(addr)
		if addr != "" {
			out = append(out, addr)
		}
	}
	return out
}
