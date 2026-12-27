package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// loadJSON writes cfg to a temp file and Loads it.
func loadJSON(t *testing.T, cfg string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%s): %v", cfg, err)
	}
	return c
}

func TestLoadAppliesDefaults(t *testing.T) {
	c := loadJSON(t, `{"ssh": {"host": "203.0.113.1", "key_file": "/nonexistent/key"}}`)
	if c.SSH.Port != 22 {
		t.Errorf("SSH.Port = %d, want 22", c.SSH.Port)
	}
	if c.SSH.User != "root" {
		t.Errorf("SSH.User = %q, want root", c.SSH.User)
	}
	if c.SSH.PoolSize != 2 {
		t.Errorf("SSH.PoolSize = %d, want 2", c.SSH.PoolSize)
	}
	if c.SSH.ServerAliveInterval != 10 {
		t.Errorf("SSH.ServerAliveInterval = %d, want 10", c.SSH.ServerAliveInterval)
	}
	if c.SSH.ServerAliveCountMax != 3 {
		t.Errorf("SSH.ServerAliveCountMax = %d, want 3", c.SSH.ServerAliveCountMax)
	}
	if c.SOCKS5.Listen != "127.0.0.1:1080" {
		t.Errorf("SOCKS5.Listen = %q, want 127.0.0.1:1080", c.SOCKS5.Listen)
	}
	if c.HTTP.Listen != "127.0.0.1:8080" {
		t.Errorf("HTTP.Listen = %q, want 127.0.0.1:8080", c.HTTP.Listen)
	}
	if c.DNS.Listen != "127.0.0.1:53" {
		t.Errorf("DNS.Listen = %q, want 127.0.0.1:53", c.DNS.Listen)
	}
	if len(c.DNS.Upstreams) != 2 || c.DNS.Upstreams[0] != "1.1.1.1:53" || c.DNS.Upstreams[1] != "8.8.8.8:53" {
		t.Errorf("DNS.Upstreams = %v, want [1.1.1.1:53 8.8.8.8:53]", c.DNS.Upstreams)
	}
	if c.DNS.CacheSize != 1024 {
		t.Errorf("DNS.CacheSize = %d, want 1024", c.DNS.CacheSize)
	}
	if c.Tun.Interface != "tun0" {
		t.Errorf("Tun.Interface = %q, want tun0", c.Tun.Interface)
	}
	if c.Tun.Address != "10.8.0.1/24" {
		t.Errorf("Tun.Address = %q, want 10.8.0.1/24", c.Tun.Address)
	}
	if c.Tun.MTU != 1500 {
		t.Errorf("Tun.MTU = %d, want 1500", c.Tun.MTU)
	}
	if c.Tun.BlockIPv6 == nil || !*c.Tun.BlockIPv6 {
		t.Errorf("Tun.BlockIPv6 = %v, want pointer to true", c.Tun.BlockIPv6)
	}
	if c.UDP.UdpgwAddr != "127.0.0.1:7300" {
		t.Errorf("UDP.UdpgwAddr = %q, want 127.0.0.1:7300", c.UDP.UdpgwAddr)
	}
	if c.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want info", c.LogLevel)
	}
	if c.PIDFile != "sshvpn.pid" {
		t.Errorf("PIDFile = %q, want sshvpn.pid", c.PIDFile)
	}
}

func TestLoadPreservesExplicitValues(t *testing.T) {
	c := loadJSON(t, `{
		"profile": "seoul",
		"log_level": "debug",
		"pid_file": "/tmp/custom.pid",
		"ssh": {"host": "203.0.113.1", "port": 2222, "user": "mike", "key_file": "/home/mike/.ssh/id",
			"pool_size": 4, "server_alive_interval": 30, "server_alive_count_max": 5},
		"socks5": {"listen": "127.0.0.1:1081"},
		"http": {"listen": "127.0.0.1:8081"},
		"dns": {"listen": "127.0.0.1:5353", "upstreams": ["9.9.9.9:53"], "cache_size": 512},
		"tun": {"enabled": true, "interface": "tun1", "address": "10.9.0.1/24", "mtu": 1400, "kill_switch": true, "block_ipv6": false},
		"split": {"direct": ["10.0.0.0/8"], "direct_file": "/etc/split.txt"},
		"udp": {"relay": true, "udpgw_addr": "127.0.0.1:7301"}
	}`)
	if c.SSH.Port != 2222 || c.SSH.User != "mike" || c.SSH.PoolSize != 4 ||
		c.SSH.ServerAliveInterval != 30 || c.SSH.ServerAliveCountMax != 5 {
		t.Errorf("SSH explicit values not preserved: %+v", c.SSH)
	}
	if c.SOCKS5.Listen != "127.0.0.1:1081" || c.HTTP.Listen != "127.0.0.1:8081" {
		t.Errorf("listen values not preserved: socks5=%q http=%q", c.SOCKS5.Listen, c.HTTP.Listen)
	}
	if c.DNS.Listen != "127.0.0.1:5353" || len(c.DNS.Upstreams) != 1 || c.DNS.Upstreams[0] != "9.9.9.9:53" || c.DNS.CacheSize != 512 {
		t.Errorf("DNS explicit values not preserved: %+v", c.DNS)
	}
	if !c.Tun.Enabled || c.Tun.Interface != "tun1" || c.Tun.Address != "10.9.0.1/24" ||
		c.Tun.MTU != 1400 || !c.Tun.KillSwitch || c.Tun.BlockIPv6Enabled() {
		t.Errorf("Tun explicit values not preserved: %+v (block=%v)", c.Tun, c.Tun.BlockIPv6Enabled())
	}
	if len(c.Split.Direct) != 1 || c.Split.Direct[0] != "10.0.0.0/8" || c.Split.DirectFile != "/etc/split.txt" {
		t.Errorf("Split explicit values not preserved: %+v", c.Split)
	}
	if !c.UDP.Relay || c.UDP.UdpgwAddr != "127.0.0.1:7301" {
		t.Errorf("UDP explicit values not preserved: %+v", c.UDP)
	}
	if c.LogLevel != "debug" || c.PIDFile != "/tmp/custom.pid" || c.Profile != "seoul" {
		t.Errorf("top-level values not preserved: log=%q pid=%q profile=%q", c.LogLevel, c.PIDFile, c.Profile)
	}
}

func TestLoadPoolSizeClamping(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{0, 2},   // unset defaults to 2
		{-1, 2},  // negative defaults to 2
		{1, 1},   // kept
		{4, 4},   // max kept
		{5, 4},   // clamped to the 4-connection cap
		{100, 4}, // clamped
	}
	for _, tc := range cases {
		c := loadJSON(t, `{"ssh": {"host": "203.0.113.1", "key_file": "/k", "pool_size": `+strconv.Itoa(tc.in)+`}}`)
		if c.SSH.PoolSize != tc.want {
			t.Errorf("pool_size %d -> %d, want %d", tc.in, c.SSH.PoolSize, tc.want)
		}
	}
}

func TestLoadValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
		want string
	}{
		{"missing host", `{"ssh": {"key_file": "/k"}}`, "ssh.host is required"},
		{"missing key_file", `{"ssh": {"host": "203.0.113.1"}}`, "ssh.key_file is required"},
		{"missing ssh entirely", `{}`, "ssh.host is required"},
		{"empty host", `{"ssh": {"host": "", "key_file": "/k"}}`, "ssh.host is required"},
		{"empty key_file", `{"ssh": {"host": "203.0.113.1", "key_file": ""}}`, "ssh.key_file is required"},
		{"malformed json", `{"ssh": `, "parse config"},
		{"json array", `[]`, "parse config"},
		{"wrong ssh type", `{"ssh": "nope"}`, "parse config"},
		{"empty file", ``, "parse config"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil {
				t.Fatalf("Load(%q) succeeded, want error containing %q", tc.cfg, tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load error = %q, want it to contain %q", err, tc.want)
			}
		})
	}

	// A missing file surfaces the OS error, not a validation error.
	if _, err := Load(filepath.Join(t.TempDir(), "does-not-exist.json")); err == nil {
		t.Errorf("Load(missing file) succeeded, want error")
	}
}

func TestTunUnmarshalJSON(t *testing.T) {
	cases := []struct {
		name    string
		tun     string
		wantErr bool
		enabled bool
		iface   string
	}{
		{"boolean true", `"tun": true`, false, true, "tun0"},
		{"boolean false", `"tun": false`, false, false, "tun0"},
		{"object enabled", `"tun": {"enabled": true, "interface": "tun9"}`, false, true, "tun9"},
		{"object disabled", `"tun": {"enabled": false}`, false, false, "tun0"},
		{"empty object", `"tun": {}`, false, false, "tun0"},
		{"null is disabled, not an error", `"tun": null`, false, false, "tun0"},
		{"string is an error", `"tun": "yes"`, true, false, ""},
		{"number is an error", `"tun": 1`, true, false, ""},
		{"object with wrong field type", `"tun": {"enabled": true, "mtu": "big"}`, true, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			cfg := `{"ssh": {"host": "203.0.113.1", "key_file": "/k"}, ` + tc.tun + `}`
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(path)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Load(%s) succeeded, want error", tc.tun)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load(%s): %v", tc.tun, err)
			}
			if c.Tun.Enabled != tc.enabled {
				t.Errorf("Tun.Enabled = %v, want %v", c.Tun.Enabled, tc.enabled)
			}
			if c.Tun.Interface != tc.iface {
				t.Errorf("Tun.Interface = %q, want %q", c.Tun.Interface, tc.iface)
			}
		})
	}
}

func TestTunBooleanTrueKeepsDefaults(t *testing.T) {
	// "tun": true must not wipe the other defaults (the boolean form
	// only sets Enabled; Load then fills Interface/Address/MTU).
	c := loadJSON(t, `{"ssh": {"host": "203.0.113.1", "key_file": "/k"}, "tun": true}`)
	if !c.Tun.Enabled || c.Tun.Interface != "tun0" || c.Tun.Address != "10.8.0.1/24" || c.Tun.MTU != 1500 {
		t.Errorf("tun:true gave %+v, want enabled with defaults", c.Tun)
	}
	// A bare boolean false leaves the tunnel off but the defaults
	// still populated, so a later enable cannot see zeroes.
	c = loadJSON(t, `{"ssh": {"host": "203.0.113.1", "key_file": "/k"}, "tun": false}`)
	if c.Tun.Enabled || c.Tun.Interface != "tun0" || c.Tun.MTU != 1500 {
		t.Errorf("tun:false gave %+v, want disabled with defaults", c.Tun)
	}
}

func TestTunAllowInterfaces(t *testing.T) {
	cases := []struct {
		name, tun string
		want      []string
	}{
		{"unset defaults to tailscale0", `"tun": {"enabled": true}`, []string{"tailscale0"}},
		{"boolean form defaults too", `"tun": true`, []string{"tailscale0"}},
		{"explicit list", `"tun": {"enabled": true, "allow_interfaces": ["tailscale0", "wg1"]}`, []string{"tailscale0", "wg1"}},
		{"empty list allows none", `"tun": {"enabled": true, "allow_interfaces": []}`, []string{}},
	}
	for _, tc := range cases {
		path := filepath.Join(t.TempDir(), "config.json")
		cfg := `{"ssh": {"host": "203.0.113.1", "key_file": "/k"}, ` + tc.tun + `}`
		if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatalf("%s: Load: %v", tc.name, err)
		}
		got := c.Tun.AllowedInterfaces()
		if strings.Join(got, ",") != strings.Join(tc.want, ",") || got == nil {
			t.Errorf("%s: AllowedInterfaces() = %#v, want %#v", tc.name, got, tc.want)
		}
	}
	// The default is copied, so callers cannot mutate it.
	var tc TunConfig
	tc.AllowedInterfaces()[0] = "changed"
	if DefaultAllowInterfaces[0] != "tailscale0" {
		t.Fatal("AllowedInterfaces returned the shared default slice")
	}
}

func TestTunManageDNS(t *testing.T) {
	for _, tc := range []struct {
		tun  string
		want bool
	}{
		{`"tun": {"enabled": true}`, true},
		{`"tun": true`, true},
		{`"tun": {"enabled": true, "manage_dns": false}`, false},
		{`"tun": {"enabled": true, "manage_dns": true}`, true},
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		cfg := `{"ssh": {"host": "203.0.113.1", "key_file": "/k"}, ` + tc.tun + `}`
		if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatalf("%s: Load: %v", tc.tun, err)
		}
		if got := c.Tun.ManageDNSEnabled(); got != tc.want {
			t.Errorf("%s: ManageDNSEnabled = %v, want %v", tc.tun, got, tc.want)
		}
	}
}
