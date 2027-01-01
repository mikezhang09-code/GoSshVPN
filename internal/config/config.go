// Package config loads the sshvpn JSON configuration file.
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
)

// Config is the whole sshvpn configuration.
type Config struct {
	Profile  string       `json:"profile"`
	SSH      SSHConfig    `json:"ssh"`
	SOCKS5   ListenConfig `json:"socks5"`
	HTTP     ListenConfig `json:"http"`
	DNS      DNSConfig    `json:"dns"`
	Tun      TunConfig    `json:"tun"`
	Split    SplitConfig  `json:"split"`
	UDP      UDPConfig    `json:"udp"`
	LogLevel string       `json:"log_level"`
	PIDFile  string       `json:"pid_file"`
}

// DefaultProbeAddr is the address the tunnel health probe dials through
// each tunnel's SOCKS listener (ssh.probe_addr when unset).
const DefaultProbeAddr = "1.1.1.1:443"

// SSHConfig describes the remote SSH endpoint and the tunnel pool.
type SSHConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	User                string `json:"user"`
	KeyFile             string `json:"key_file"`
	PoolSize            int    `json:"pool_size"`
	ServerAliveInterval int    `json:"server_alive_interval"`
	ServerAliveCountMax int    `json:"server_alive_count_max"`
	// ProbeAddr is the address the health probe dials through each
	// tunnel (host:port). Empty means DefaultProbeAddr.
	ProbeAddr string `json:"probe_addr"`
	// StrictHostKeyChecking selects the ssh host-key policy:
	// "accept-new" (default) trusts a host key on first sight and
	// then pins it; "yes" is strict — the key must already be in
	// ~/.ssh/known_hosts (pre-seeded) or the tunnel fails to start.
	StrictHostKeyChecking string `json:"strict_host_key_checking"`
	// Engine selects how the tunnel pool talks SSH: "openssh"
	// (default) spawns one `ssh -D` child per tunnel; "native" uses
	// the built-in client (internal/sshnative), whose larger channel
	// windows lift the single-download cap on long links. Native
	// needs an unencrypted key and does not read ~/.ssh/config, the
	// agent or certificates.
	Engine string `json:"engine,omitempty"`
	// JumpHost, when set, is an SSH jump host (OpenSSH's ProxyJump):
	// every SSH connection to Host goes through an SSH connection to
	// the jump host, which opens a plain TCP channel to Host:Port.
	// Authentication and the host-key check stay end to end with
	// Host. JumpPort defaults to 22, JumpUser to User and JumpKeyFile
	// to KeyFile (see Jump).
	JumpHost    string `json:"jump_host,omitempty"`
	JumpPort    int    `json:"jump_port,omitempty"`
	JumpUser    string `json:"jump_user,omitempty"`
	JumpKeyFile string `json:"jump_key_file,omitempty"`
}

// JumpEndpoint is a resolved jump host: defaults filled in.
type JumpEndpoint struct {
	Host    string
	Port    int
	User    string
	KeyFile string
}

// Jump returns the jump host with its defaults filled in, and false
// when the connection is direct.
func (s SSHConfig) Jump() (JumpEndpoint, bool) {
	if s.JumpHost == "" {
		return JumpEndpoint{}, false
	}
	j := JumpEndpoint{Host: s.JumpHost, Port: s.JumpPort, User: s.JumpUser, KeyFile: s.JumpKeyFile}
	if j.Port <= 0 {
		j.Port = 22
	}
	if j.User == "" {
		j.User = s.User
	}
	if j.KeyFile == "" {
		j.KeyFile = s.KeyFile
	}
	return j, true
}

// FirstHop is the endpoint this machine itself connects to: the jump
// host when one is set, otherwise Host:Port. TUN mode's exception
// routes and kill switch must let exactly this endpoint through.
func (s SSHConfig) FirstHop() (host string, port int) {
	if j, ok := s.Jump(); ok {
		return j.Host, j.Port
	}
	port = s.Port
	if port <= 0 {
		port = 22
	}
	return s.Host, port
}

// ValidateJump rejects a jump host that is the target itself.
func (s SSHConfig) ValidateJump() error {
	j, ok := s.Jump()
	if !ok {
		return nil
	}
	if j.Port < 1 || j.Port > 65535 {
		return fmt.Errorf("jump port %d is out of range", j.Port)
	}
	// These end up as ssh arguments: nothing that reads as an option
	// or splits into two words.
	for _, f := range []struct{ name, v string }{{"jump host", j.Host}, {"jump user", j.User}} {
		if strings.HasPrefix(f.v, "-") || strings.ContainsAny(f.v, " \t\r\n@") {
			return fmt.Errorf("%s %q is not valid", f.name, f.v)
		}
	}
	port := s.Port
	if port <= 0 {
		port = 22
	}
	if strings.EqualFold(j.Host, s.Host) && j.Port == port {
		return fmt.Errorf("the jump host %s:%d is the VPS itself", j.Host, j.Port)
	}
	return nil
}

// SSH engines (SSHConfig.Engine).
const (
	EngineOpenSSH = "openssh"
	EngineNative  = "native"
)

// DefaultEngine is the engine an unset ssh.engine means: "openssh"
// on Linux, "native" on Windows, where the built-in client avoids
// depending on ssh.exe and its console handling.
func DefaultEngine() string {
	if runtime.GOOS == "windows" {
		return EngineNative
	}
	return EngineOpenSSH
}

// EngineOrDefault returns the effective SSH engine: DefaultEngine()
// when unset.
func (s SSHConfig) EngineOrDefault() string {
	if s.Engine == "" {
		return DefaultEngine()
	}
	return s.Engine
}

// ValidEngine reports whether e is an accepted ssh.engine value
// (empty means the default).
func ValidEngine(e string) bool {
	return e == "" || e == EngineOpenSSH || e == EngineNative
}

// ProbeAddrOrDefault returns the health-probe address, defaulting to
// DefaultProbeAddr when unset. Hand-built configs (tests) may leave
// ProbeAddr empty; Load fills it in, so this is the defensive path.
func (s SSHConfig) ProbeAddrOrDefault() string {
	if s.ProbeAddr == "" {
		return DefaultProbeAddr
	}
	return s.ProbeAddr
}

// StrictHostKeyCheckingMode returns the effective ssh host-key policy:
// "accept-new" when unset, otherwise the configured value. Load
// validates the value, so anything else here comes from a hand-built
// config and is passed through verbatim.
func (s SSHConfig) StrictHostKeyCheckingMode() string {
	if s.StrictHostKeyChecking == "" {
		return "accept-new"
	}
	return s.StrictHostKeyChecking
}

// ListenConfig is a single listen address.
type ListenConfig struct {
	Listen string `json:"listen"`
	// MaxConns caps simultaneous connections (0 = unlimited).
	MaxConns int `json:"max_conns"`
	// RelayIdleTimeoutSeconds bounds how long a relayed connection
	// may stay silent before it is closed (0 = disabled: a stalled
	// relay is left alone, as before).
	RelayIdleTimeoutSeconds int `json:"relay_idle_timeout_seconds"`
}

// DNSConfig describes the local DNS-over-TCP service.
type DNSConfig struct {
	Listen    string   `json:"listen"`
	Upstreams []string `json:"upstreams"`
	CacheSize int      `json:"cache_size"`
}

// TunConfig describes TUN full-VPN mode. It accepts either a JSON boolean
// ("tun": true enables it with defaults) or an object with details.
// Routing uses the main table (default via the TUN device, with explicit
// exception routes via the normal gateway); there is no fwmark/table
// policy routing.
type TunConfig struct {
	Enabled    bool   `json:"enabled"`
	Interface  string `json:"interface"`
	Address    string `json:"address"`
	MTU        int    `json:"mtu"`
	KillSwitch bool   `json:"kill_switch"`
	// BlockIPv6 blackholes IPv6 output when the kill switch is off.
	// The tunnel is IPv4-only, so without this IPv6 traffic bypasses
	// it entirely. Nil means unset; Load defaults it to true. Set it
	// explicitly to false only if IPv6 is routed elsewhere on purpose.
	BlockIPv6 *bool `json:"block_ipv6"`
	// AllowInterfaces lists interfaces the kill switch and the IPv6
	// block let through. Meant for overlay VPNs such as Tailscale:
	// they encrypt and re-send their packets over the default route,
	// which is the tunnel, so their own traffic is not a leak, and
	// dropping it breaks the overlay (and MagicDNS, hence all DNS).
	// Nil means unset: DefaultAllowInterfaces. An empty list allows
	// none.
	AllowInterfaces []string `json:"allow_interfaces"`
	// ManageDNS points systemd-resolved at the TUN device while TUN
	// mode is up (see internal/sysdns), on hosts that resolve through
	// it. Nil means unset: on. Set false to leave system DNS alone.
	ManageDNS *bool `json:"manage_dns"`
}

// ManageDNSEnabled reports whether TUN mode manages system DNS.
// Default true: unset means manage.
func (t TunConfig) ManageDNSEnabled() bool {
	if t.ManageDNS == nil {
		return true
	}
	return *t.ManageDNS
}

// DefaultAllowInterfaces is the kill-switch allow list when
// tun.allow_interfaces is unset. Matching is by name, so it is inert on
// machines without Tailscale.
var DefaultAllowInterfaces = []string{"tailscale0"}

// AllowedInterfaces returns the kill-switch interface allow list, with
// the default applied when unset. The result is a fresh slice.
func (t TunConfig) AllowedInterfaces() []string {
	if t.AllowInterfaces == nil {
		return append([]string(nil), DefaultAllowInterfaces...)
	}
	return append([]string{}, t.AllowInterfaces...)
}

// BlockIPv6Enabled reports whether IPv6 should be blackholed when the
// kill switch is off. Default true: unset means block.
func (t TunConfig) BlockIPv6Enabled() bool {
	if t.BlockIPv6 == nil {
		return true
	}
	return *t.BlockIPv6
}

// UnmarshalJSON accepts a bare boolean or a full object.
func (t *TunConfig) UnmarshalJSON(data []byte) error {
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		t.Enabled = b
		return nil
	}
	type plain TunConfig
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*t = TunConfig(p)
	return nil
}

// SplitConfig describes split tunneling: destinations in Direct (inline
// CIDRs) or DirectFile (one CIDR per line) bypass the tunnel.
type SplitConfig struct {
	Direct     []string `json:"direct"`
	DirectFile string   `json:"direct_file"`
}

// UDPConfig describes the optional full-UDP relay via badvpn-udpgw.
type UDPConfig struct {
	Relay     bool   `json:"relay"`
	UdpgwAddr string `json:"udpgw_addr"`
}

// SanitizeProfile maps a profile name to a safe filename fragment:
// letters, digits, "-" and "_" pass through, anything else becomes
// "-". The result is capped at 64 characters and never empty, so a
// hostile or accidental profile ("../../etc") cannot escape the
// intended filename.
func SanitizeProfile(profile string) string {
	var b strings.Builder
	for _, r := range profile {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
		if b.Len() >= 64 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "default"
	}
	return s
}

// DefaultPIDFile returns the pidfile name for a profile when the
// config does not set pid_file explicitly: the default profile
// keeps the historical "sshvpn.pid", any other profile gets its own
// file so two instances cannot mistake each other's pidfile (or
// kill each other's process on `down`). An explicitly configured
// pid_file is always honoured as-is.
func DefaultPIDFile(profile string) string {
	if profile == "" {
		return "sshvpn.pid"
	}
	return "sshvpn-" + SanitizeProfile(profile) + ".pid"
}

// IsLoopbackListen reports whether a listen address binds only the
// loopback interface. An empty host (":1080", i.e. all interfaces), a
// wildcard, a non-loopback IP, or an unparseable address all report
// false — they are not loopback-only, so a warning is the safe
// outcome. "localhost" counts as loopback.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ListenWarning names one service listening on a non-loopback address.
type ListenWarning struct {
	Service string
	Addr    string
}

// NonLoopbackListens returns one entry per configured listen address
// (socks5, http, dns) that is not loopback-only. Binding a proxy to a
// non-loopback address exposes it to the local network, so callers
// warn for each entry at startup.
func (c *Config) NonLoopbackListens() []ListenWarning {
	var out []ListenWarning
	for _, e := range []struct {
		service, addr string
	}{
		{"socks5", c.SOCKS5.Listen},
		{"http", c.HTTP.Listen},
		{"dns", c.DNS.Listen},
	} {
		if e.addr != "" && !IsLoopbackListen(e.addr) {
			out = append(out, ListenWarning{Service: e.service, Addr: e.addr})
		}
	}
	return out
}

// Load reads and validates a JSON config file, applying defaults.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if c.SSH.Port == 0 {
		c.SSH.Port = 22
	}
	if c.SSH.User == "" {
		c.SSH.User = "root"
	}
	if c.SSH.PoolSize <= 0 {
		c.SSH.PoolSize = 2
	}
	if c.SSH.PoolSize > 4 {
		c.SSH.PoolSize = 4
	}
	if c.SSH.ServerAliveInterval <= 0 {
		// Swift Sprint 0 found 5s x 2 too aggressive: keepalive
		// replies queued behind bulk upload data killed workers
		// after 10-15s, so the default became 10s x 3. We use the
		// same default; override it in the config if needed.
		c.SSH.ServerAliveInterval = 10
	}
	if c.SSH.ServerAliveCountMax <= 0 {
		c.SSH.ServerAliveCountMax = 3
	}
	if c.SSH.ProbeAddr == "" {
		c.SSH.ProbeAddr = DefaultProbeAddr
	}
	switch c.SSH.StrictHostKeyChecking {
	case "", "accept-new", "yes":
		if c.SSH.StrictHostKeyChecking == "" {
			c.SSH.StrictHostKeyChecking = "accept-new"
		}
	default:
		return nil, fmt.Errorf("ssh.strict_host_key_checking must be \"accept-new\" or \"yes\", got %q", c.SSH.StrictHostKeyChecking)
	}
	if !ValidEngine(c.SSH.Engine) {
		return nil, fmt.Errorf("ssh.engine must be \"openssh\" or \"native\", got %q", c.SSH.Engine)
	}
	if c.SOCKS5.MaxConns < 0 {
		c.SOCKS5.MaxConns = 0
	}
	if c.SOCKS5.RelayIdleTimeoutSeconds < 0 {
		c.SOCKS5.RelayIdleTimeoutSeconds = 0
	}
	if c.HTTP.MaxConns < 0 {
		c.HTTP.MaxConns = 0
	}
	if c.HTTP.RelayIdleTimeoutSeconds < 0 {
		c.HTTP.RelayIdleTimeoutSeconds = 0
	}
	if c.SOCKS5.Listen == "" {
		c.SOCKS5.Listen = "127.0.0.1:1080"
	}
	if c.HTTP.Listen == "" {
		c.HTTP.Listen = "127.0.0.1:8080"
	}
	if c.DNS.Listen == "" {
		c.DNS.Listen = "127.0.0.1:53"
	}
	if len(c.DNS.Upstreams) == 0 {
		c.DNS.Upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if c.DNS.CacheSize <= 0 {
		c.DNS.CacheSize = 1024
	}
	if c.Tun.Interface == "" {
		c.Tun.Interface = "tun0"
	}
	if c.Tun.Address == "" {
		c.Tun.Address = "10.8.0.1/24"
	}
	if c.Tun.MTU <= 0 {
		c.Tun.MTU = 1500
	}
	if c.Tun.BlockIPv6 == nil {
		// Default true: an IPv4-only tunnel must not silently let
		// IPv6 traffic bypass it when the kill switch is off.
		v := true
		c.Tun.BlockIPv6 = &v
	}
	if c.UDP.UdpgwAddr == "" {
		c.UDP.UdpgwAddr = "127.0.0.1:7300"
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.PIDFile == "" {
		c.PIDFile = DefaultPIDFile(c.Profile)
	}
	if c.SSH.Host == "" {
		return nil, fmt.Errorf("ssh.host is required")
	}
	if c.SSH.KeyFile == "" {
		return nil, fmt.Errorf("ssh.key_file is required")
	}
	if err := c.SSH.ValidateJump(); err != nil {
		return nil, fmt.Errorf("ssh.jump_host: %w", err)
	}
	return &c, nil
}
