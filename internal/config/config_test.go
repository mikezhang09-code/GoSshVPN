package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTunBlockIPv6Default(t *testing.T) {
	cases := []struct {
		name string
		tun  string
		want bool
	}{
		{"unset defaults true", `"tun": true`, true},
		{"object without block_ipv6 defaults true", `"tun": {"enabled": true}`, true},
		{"explicit false stays false", `"tun": {"enabled": true, "block_ipv6": false}`, false},
		{"explicit true stays true", `"tun": {"enabled": true, "block_ipv6": true}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.json")
			cfg := `{"ssh": {"host": "1.2.3.4", "key_file": "/nonexistent"}, ` + tc.tun + `}`
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := c.Tun.BlockIPv6Enabled(); got != tc.want {
				t.Errorf("BlockIPv6Enabled() = %v, want %v", got, tc.want)
			}
		})
	}

	// The helper itself also defaults true on a zero TunConfig, so
	// callers that build one by hand (tests, defaults) get the
	// fail-closed behaviour without going through Load.
	if got := (TunConfig{}).BlockIPv6Enabled(); !got {
		t.Errorf("zero TunConfig BlockIPv6Enabled() = %v, want true", got)
	}
}
