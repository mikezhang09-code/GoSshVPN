package profiles

import (
	"os"
	"path/filepath"
	"testing"

	"sshvpn/internal/config"
)

func TestStoreCRUD(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if list, active := s.List(); len(list) != 0 || active != "" {
		t.Fatalf("expected empty store, got %d active=%q", len(list), active)
	}

	if err := s.Upsert(Profile{Name: "seoul", Host: "158.247.219.151", KeyFile: "/root/.ssh/id_ed25519"}); err != nil {
		t.Fatalf("Upsert seoul: %v", err)
	}
	if err := s.Upsert(Profile{Name: "tokyo", Host: "149.28.28.12", Port: 2222, User: "ubuntu", KeyFile: "/root/.ssh/tokyo", Mode: "tun"}); err != nil {
		t.Fatalf("Upsert tokyo: %v", err)
	}

	// Re-open from disk to verify persistence.
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	list, active := s2.List()
	if len(list) != 2 || active != "seoul" {
		t.Fatalf("got len=%d active=%q, want len=2 active=seoul", len(list), active)
	}
	if err := s2.SetActive("tokyo"); err != nil {
		t.Fatalf("SetActive: %v", err)
	}
	if s2.Active() != "tokyo" {
		t.Fatalf("active = %q, want tokyo", s2.Active())
	}

	p, ok := s2.Get("tokyo")
	if !ok || p.Port != 2222 || p.Mode != "tun" {
		t.Fatalf("unexpected tokyo profile: %+v ok=%v", p, ok)
	}
	cfg := p.ToConfig("")
	if !cfg.Tun.Enabled || cfg.SSH.Port != 2222 || cfg.SSH.Host != "149.28.28.12" {
		t.Fatalf("unexpected config conversion: %+v", cfg)
	}

	if err := s2.Remove("tokyo"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if s2.Active() != "seoul" {
		t.Fatalf("after removing active, expected fallback to seoul, got %q", s2.Active())
	}
}

func TestToConfigPreservesBaseTunables(t *testing.T) {
	block := false
	base := &config.Config{
		SSH: config.SSHConfig{
			Host: "1.2.3.4", Port: 22, User: "root", KeyFile: "/root/.ssh/id",
			ProbeAddr: "9.9.9.9:443", ServerAliveInterval: 20, ServerAliveCountMax: 5,
			StrictHostKeyChecking: "yes",
		},
		SOCKS5:   config.ListenConfig{Listen: "127.0.0.1:11080", MaxConns: 32, RelayIdleTimeoutSeconds: 60},
		HTTP:     config.ListenConfig{Listen: "127.0.0.1:18080", MaxConns: 16},
		DNS:      config.DNSConfig{Listen: "127.0.0.1:153", Upstreams: []string{"9.9.9.9:53"}, CacheSize: 512},
		Tun:      config.TunConfig{Interface: "tun9", Address: "10.9.0.1/24", MTU: 1400, BlockIPv6: &block},
		UDP:      config.UDPConfig{UdpgwAddr: "127.0.0.1:7301"},
		LogLevel: "debug",
	}
	p := Profile{Name: "custom", Host: "5.6.7.8", KeyFile: "/root/.ssh/other", Mode: "tun", KillSwitch: true, Base: base}
	cfg := p.ToConfig("")
	// Endpoint/mode fields come from the profile...
	if cfg.SSH.Host != "5.6.7.8" || cfg.SSH.KeyFile != "/root/.ssh/other" || !cfg.Tun.Enabled || !cfg.Tun.KillSwitch {
		t.Fatalf("profile overrides lost: %+v", cfg)
	}
	// ...tunables survive from Base.
	if cfg.SSH.ProbeAddr != "9.9.9.9:443" || cfg.SSH.ServerAliveInterval != 20 || cfg.SSH.StrictHostKeyChecking != "yes" {
		t.Fatalf("SSH tunables lost: %+v", cfg.SSH)
	}
	if cfg.SOCKS5.Listen != "127.0.0.1:11080" || cfg.SOCKS5.MaxConns != 32 || cfg.SOCKS5.RelayIdleTimeoutSeconds != 60 {
		t.Fatalf("SOCKS5 tunables lost: %+v", cfg.SOCKS5)
	}
	if cfg.HTTP.Listen != "127.0.0.1:18080" || cfg.HTTP.MaxConns != 16 {
		t.Fatalf("HTTP tunables lost: %+v", cfg.HTTP)
	}
	if cfg.DNS.Listen != "127.0.0.1:153" || len(cfg.DNS.Upstreams) != 1 || cfg.DNS.Upstreams[0] != "9.9.9.9:53" || cfg.DNS.CacheSize != 512 {
		t.Fatalf("DNS tunables lost: %+v", cfg.DNS)
	}
	if cfg.Tun.Interface != "tun9" || cfg.Tun.Address != "10.9.0.1/24" || cfg.Tun.MTU != 1400 || cfg.Tun.BlockIPv6Enabled() {
		t.Fatalf("TUN tunables lost: %+v", cfg.Tun)
	}
	if cfg.UDP.UdpgwAddr != "127.0.0.1:7301" || cfg.LogLevel != "debug" {
		t.Fatalf("UDP/log tunables lost: %+v %+v", cfg.UDP, cfg.LogLevel)
	}
	// Mutating the result must not alias the stored Base.
	cfg.DNS.Upstreams[0] = "8.8.8.8:53"
	if base.DNS.Upstreams[0] != "9.9.9.9:53" {
		t.Fatalf("ToConfig aliased Base upstreams")
	}
}

func TestImportLegacyConfigPreservesTunables(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	legacy := `{"profile":"seoul","ssh":{"host":"158.247.219.151","user":"root","key_file":"/root/.ssh/id_ed25519","probe_addr":"9.9.9.9:443"},"socks5":{"listen":"127.0.0.1:11080"},"dns":{"upstreams":["9.9.9.9:53"]}}`
	if err := os.WriteFile(cfgPath, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	s, err := Open(filepath.Join(dir, "profiles.json"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.ImportLegacyConfig(cfgPath); err != nil {
		t.Fatalf("ImportLegacyConfig: %v", err)
	}
	p, ok := s.Get("seoul")
	if !ok {
		t.Fatalf("seoul profile missing after import")
	}
	cfg := p.ToConfig("")
	if cfg.SSH.ProbeAddr != "9.9.9.9:443" {
		t.Fatalf("probe addr = %q, want 9.9.9.9:443", cfg.SSH.ProbeAddr)
	}
	if cfg.SOCKS5.Listen != "127.0.0.1:11080" {
		t.Fatalf("socks5 listen = %q, want 127.0.0.1:11080", cfg.SOCKS5.Listen)
	}
	if len(cfg.DNS.Upstreams) != 1 || cfg.DNS.Upstreams[0] != "9.9.9.9:53" {
		t.Fatalf("dns upstreams = %v, want [9.9.9.9:53]", cfg.DNS.Upstreams)
	}
}
