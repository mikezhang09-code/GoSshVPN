// Package config loads the sshvpn JSON configuration file.
package config

import (
	"encoding/json"
	"fmt"
	"os"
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

// SSHConfig describes the remote SSH endpoint and the tunnel pool.
type SSHConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	User                string `json:"user"`
	KeyFile             string `json:"key_file"`
	PoolSize            int    `json:"pool_size"`
	ServerAliveInterval int    `json:"server_alive_interval"`
	ServerAliveCountMax int    `json:"server_alive_count_max"`
}

// ListenConfig is a single listen address.
type ListenConfig struct {
	Listen string `json:"listen"`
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
	return &c, nil
}
