package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeProfile(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"seoul", "seoul"},
		{"seoul-tun", "seoul-tun"},
		{"tokyo_dev", "tokyo_dev"},
		{"a/b", "a-b"},
		{"../etc", "etc"},
		{"../../etc/passwd", "etc-passwd"},
		{"a b", "a-b"},
		{"", "default"},
		{"---", "default"},
		{"a.b", "a-b"},
		{"UPPER lower 9", "UPPER-lower-9"},
		{strings.Repeat("a", 100), strings.Repeat("a", 64)},
	}
	for _, tc := range cases {
		if got := SanitizeProfile(tc.in); got != tc.want {
			t.Errorf("SanitizeProfile(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDefaultPIDFile(t *testing.T) {
	cases := []struct {
		profile string
		want    string
	}{
		{"", "sshvpn.pid"},
		{"seoul", "sshvpn-seoul.pid"},
		{"seoul-tun", "sshvpn-seoul-tun.pid"},
		{"a/b", "sshvpn-a-b.pid"},
		{"../etc", "sshvpn-etc.pid"},
	}
	for _, tc := range cases {
		if got := DefaultPIDFile(tc.profile); got != tc.want {
			t.Errorf("DefaultPIDFile(%q) = %q, want %q", tc.profile, got, tc.want)
		}
	}
}

func TestLoadPIDFilePerProfile(t *testing.T) {
	// No pid_file in config: the default is derived from the profile.
	cfgJSON := `{"profile": "seoul", "ssh": {"host": "203.0.113.1", "key_file": "/nonexistent/key"}}`
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PIDFile != "sshvpn-seoul.pid" {
		t.Fatalf("PIDFile = %q, want %q", cfg.PIDFile, "sshvpn-seoul.pid")
	}

	// No profile either: the historical default is kept.
	cfgJSON = `{"ssh": {"host": "203.0.113.1", "key_file": "/nonexistent/key"}}`
	path2 := filepath.Join(t.TempDir(), "config2.json")
	if err := os.WriteFile(path2, []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path2)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PIDFile != "sshvpn.pid" {
		t.Fatalf("PIDFile = %q, want %q", cfg.PIDFile, "sshvpn.pid")
	}

	// An explicit pid_file is always honoured, whatever the profile.
	cfgJSON = `{"profile": "seoul", "pid_file": "/root/sshvpn/custom.pid", "ssh": {"host": "203.0.113.1", "key_file": "/nonexistent/key"}}`
	path3 := filepath.Join(t.TempDir(), "config3.json")
	if err := os.WriteFile(path3, []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path3)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PIDFile != "/root/sshvpn/custom.pid" {
		t.Fatalf("PIDFile = %q, want %q", cfg.PIDFile, "/root/sshvpn/custom.pid")
	}
}
