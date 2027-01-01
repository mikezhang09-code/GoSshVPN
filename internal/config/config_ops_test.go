// Tests for the Sprint D D1 ops options: ssh.probe_addr,
// ssh.strict_host_key_checking, max_conns / relay_idle_timeout_seconds
// on the listen sections, and the non-loopback listen warning.
package config

import (
	"os"
	"path/filepath"
	"testing"
)

func loadTestConfig(t *testing.T, cfgJSON string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func TestProbeAddrDefaultAndExplicit(t *testing.T) {
	// Unset: the health probe keeps dialing 1.1.1.1:443.
	c := loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"}}`)
	if c.SSH.ProbeAddr != DefaultProbeAddr {
		t.Errorf("ProbeAddr = %q, want %q", c.SSH.ProbeAddr, DefaultProbeAddr)
	}
	if got := c.SSH.ProbeAddrOrDefault(); got != "1.1.1.1:443" {
		t.Errorf("ProbeAddrOrDefault() = %q, want %q", got, "1.1.1.1:443")
	}
	// Explicit: honoured as-is.
	c = loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent", "probe_addr": "8.8.8.8:443"}}`)
	if c.SSH.ProbeAddr != "8.8.8.8:443" {
		t.Errorf("ProbeAddr = %q, want %q", c.SSH.ProbeAddr, "8.8.8.8:443")
	}
	if got := c.SSH.ProbeAddrOrDefault(); got != "8.8.8.8:443" {
		t.Errorf("ProbeAddrOrDefault() = %q, want %q", got, "8.8.8.8:443")
	}
	// A hand-built (unloaded) config also falls back to the default
	// instead of probing an empty address.
	if got := (SSHConfig{}).ProbeAddrOrDefault(); got != DefaultProbeAddr {
		t.Errorf("zero SSHConfig ProbeAddrOrDefault() = %q, want %q", got, DefaultProbeAddr)
	}
}

func TestStrictHostKeyCheckingDefaultAndModes(t *testing.T) {
	// Unset: accept-new, the historical behaviour.
	c := loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"}}`)
	if c.SSH.StrictHostKeyChecking != "accept-new" {
		t.Errorf("StrictHostKeyChecking = %q, want %q", c.SSH.StrictHostKeyChecking, "accept-new")
	}
	// Explicit accept-new stays.
	c = loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent", "strict_host_key_checking": "accept-new"}}`)
	if c.SSH.StrictHostKeyChecking != "accept-new" {
		t.Errorf("StrictHostKeyChecking = %q, want %q", c.SSH.StrictHostKeyChecking, "accept-new")
	}
	// Strict mode: yes.
	c = loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent", "strict_host_key_checking": "yes"}}`)
	if c.SSH.StrictHostKeyChecking != "yes" {
		t.Errorf("StrictHostKeyChecking = %q, want %q", c.SSH.StrictHostKeyChecking, "yes")
	}
	if got := c.SSH.StrictHostKeyCheckingMode(); got != "yes" {
		t.Errorf("StrictHostKeyCheckingMode() = %q, want %q", got, "yes")
	}
	// A hand-built config with the field unset also means accept-new.
	if got := (SSHConfig{}).StrictHostKeyCheckingMode(); got != "accept-new" {
		t.Errorf("zero SSHConfig StrictHostKeyCheckingMode() = %q, want %q", got, "accept-new")
	}
}

func TestStrictHostKeyCheckingInvalidRejected(t *testing.T) {
	for _, bad := range []string{"no", "ask", "off", "strict", "YES"} {
		path := filepath.Join(t.TempDir(), "config.json")
		cfgJSON := `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent", "strict_host_key_checking": "` + bad + `"}}`
		if err := os.WriteFile(path, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("Load with strict_host_key_checking=%q succeeded, want an error", bad)
		}
	}
}

func TestListenLimitsDefaultsAndExplicit(t *testing.T) {
	// Unset: 0 = unlimited connections, relay idle timeout disabled —
	// the pre-D1 behaviour.
	c := loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"}}`)
	if c.SOCKS5.MaxConns != 0 || c.SOCKS5.RelayIdleTimeoutSeconds != 0 {
		t.Errorf("socks5 limits = %+v, want zero values", c.SOCKS5)
	}
	if c.HTTP.MaxConns != 0 || c.HTTP.RelayIdleTimeoutSeconds != 0 {
		t.Errorf("http limits = %+v, want zero values", c.HTTP)
	}
	// Explicit values are honoured per section, independently.
	c = loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"},
		"socks5": {"listen": "127.0.0.1:1080", "max_conns": 32, "relay_idle_timeout_seconds": 300},
		"http": {"listen": "127.0.0.1:8080", "max_conns": 16, "relay_idle_timeout_seconds": 120}}`)
	if c.SOCKS5.MaxConns != 32 || c.SOCKS5.RelayIdleTimeoutSeconds != 300 {
		t.Errorf("socks5 limits = %+v, want max_conns=32 idle=300", c.SOCKS5)
	}
	if c.HTTP.MaxConns != 16 || c.HTTP.RelayIdleTimeoutSeconds != 120 {
		t.Errorf("http limits = %+v, want max_conns=16 idle=120", c.HTTP)
	}
	// Negative values clamp to 0 (disabled) instead of meaning
	// anything surprising.
	c = loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"},
		"socks5": {"max_conns": -5, "relay_idle_timeout_seconds": -60},
		"http": {"max_conns": -1, "relay_idle_timeout_seconds": -1}}`)
	if c.SOCKS5.MaxConns != 0 || c.SOCKS5.RelayIdleTimeoutSeconds != 0 {
		t.Errorf("socks5 limits = %+v, want clamped to zero", c.SOCKS5)
	}
	if c.HTTP.MaxConns != 0 || c.HTTP.RelayIdleTimeoutSeconds != 0 {
		t.Errorf("http limits = %+v, want clamped to zero", c.HTTP)
	}
}

func TestIsLoopbackListen(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:1080", true},
		{"127.0.0.2:1080", true},
		{"[::1]:1080", true},
		{"localhost:1080", true},
		{"LOCALHOST:1080", true},
		{"0.0.0.0:1080", false},
		{"[::]:1080", false},
		{":1080", false}, // empty host: all interfaces
		{"192.168.1.1:1080", false},
		{"10.0.0.5:8080", false},
		{"example.com:1080", false}, // a hostname is not verifiably loopback
		{"not-an-addr", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsLoopbackListen(tc.addr); got != tc.want {
			t.Errorf("IsLoopbackListen(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestNonLoopbackListens(t *testing.T) {
	c := loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"},
		"socks5": {"listen": "0.0.0.0:1080"},
		"http": {"listen": "127.0.0.1:8080"},
		"dns": {"listen": "192.168.1.1:53"}}`)
	got := c.NonLoopbackListens()
	if len(got) != 2 {
		t.Fatalf("NonLoopbackListens() = %v, want 2 entries", got)
	}
	if got[0] != (ListenWarning{Service: "socks5", Addr: "0.0.0.0:1080"}) {
		t.Errorf("got[0] = %+v, want socks5 0.0.0.0:1080", got[0])
	}
	if got[1] != (ListenWarning{Service: "dns", Addr: "192.168.1.1:53"}) {
		t.Errorf("got[1] = %+v, want dns 192.168.1.1:53", got[1])
	}

	// All loopback: no warnings.
	c = loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"}}`)
	if got := c.NonLoopbackListens(); len(got) != 0 {
		t.Errorf("NonLoopbackListens() = %v, want none", got)
	}

	// An empty-host listen (":1080") warns: it binds all interfaces.
	c = loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"},
		"socks5": {"listen": ":1080"}}`)
	got = c.NonLoopbackListens()
	if len(got) != 1 || got[0].Service != "socks5" {
		t.Errorf("NonLoopbackListens() = %v, want one socks5 entry", got)
	}
}

func TestSSHEngine(t *testing.T) {
	c := loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"}}`)
	if c.SSH.Engine != "" || c.SSH.EngineOrDefault() != DefaultEngine() {
		t.Errorf("unset engine = %q / %q", c.SSH.Engine, c.SSH.EngineOrDefault())
	}
	c = loadTestConfig(t, `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent", "engine": "native"}}`)
	if c.SSH.EngineOrDefault() != EngineNative {
		t.Errorf("engine = %q, want native", c.SSH.EngineOrDefault())
	}
	for _, bad := range []string{"Native", "dropbear", "go"} {
		path := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(path, []byte(`{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent", "engine": "`+bad+`"}}`), 0o600)
		if _, err := Load(path); err == nil {
			t.Errorf("engine %q accepted", bad)
		}
	}
}
