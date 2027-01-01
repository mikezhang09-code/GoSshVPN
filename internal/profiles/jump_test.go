package profiles

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sshvpn/internal/config"
)

func TestJumpToConfigAndStore(t *testing.T) {
	p := Profile{Name: "demo", Host: "100.64.0.9", KeyFile: "/k", User: "alice",
		JumpHost: "203.0.113.5", JumpUser: "bob", JumpKeyFile: "/jk"}
	cfg := p.ToConfig("")
	if cfg.SSH.JumpHost != "203.0.113.5" || cfg.SSH.JumpUser != "bob" || cfg.SSH.JumpKeyFile != "/jk" || cfg.SSH.JumpPort != 0 {
		t.Fatalf("ToConfig: %+v", cfg.SSH)
	}
	// A Base config's jump fields are replaced by the profile's, and the
	// clone does not alias the stored Base.
	base := p.ToConfig("")
	base.SSH.JumpHost = "198.51.100.1"
	p.Base = base
	if got := p.ToConfig("").SSH.JumpHost; got != "203.0.113.5" {
		t.Fatalf("Base overrode the profile's jump host: %s", got)
	}
	if p.Base.SSH.JumpHost != "198.51.100.1" {
		t.Fatal("ToConfig changed the stored Base")
	}
	p.Base = nil

	s, err := Open(filepath.Join(t.TempDir(), "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(p); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get("demo")
	if got.JumpHost != "203.0.113.5" || got.JumpUser != "bob" || got.JumpKeyFile != "/jk" {
		t.Fatalf("stored: %+v", got)
	}
	// Defaults are not written into the jump fields.
	if got.JumpPort != 0 {
		t.Fatalf("jump port stored as %d", got.JumpPort)
	}
	// Without a jump host the other jump fields are dropped.
	got.JumpHost = ""
	if err := s.Upsert(got); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.Get("demo"); got.JumpUser != "" || got.JumpKeyFile != "" {
		t.Fatalf("stale jump fields: %+v", got)
	}
	// A jump to the VPS itself is refused.
	loop := Profile{Name: "loop", Host: "203.0.113.5", KeyFile: "/k", JumpHost: "203.0.113.5"}
	if err := s.Upsert(loop); err == nil {
		t.Fatal("a jump loop was saved")
	}
	b, _ := json.Marshal(Profile{Name: "plain", Host: "h", KeyFile: "/k"})
	if strings.Contains(string(b), "jump") {
		t.Fatalf("non-jump profile JSON has jump fields: %s", b)
	}
}

// Legacy config.json jump settings become profile fields.
func TestJumpLegacyImport(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	c := config.Config{SSH: config.SSHConfig{Host: "10.1.1.1", KeyFile: "/k", JumpHost: "203.0.113.5", JumpPort: 2200}}
	b, _ := json.Marshal(c)
	if err := writeFile(cfgPath, b); err != nil {
		t.Fatal(err)
	}
	s, _ := Open(filepath.Join(dir, "profiles.json"))
	if err := s.ImportLegacyConfig(cfgPath); err != nil {
		t.Fatal(err)
	}
	list, _ := s.List()
	if len(list) != 1 || list[0].JumpHost != "203.0.113.5" || list[0].JumpPort != 2200 {
		t.Fatalf("imported: %+v", list)
	}
}

func writeFile(path string, b []byte) error { return os.WriteFile(path, b, 0o600) }
