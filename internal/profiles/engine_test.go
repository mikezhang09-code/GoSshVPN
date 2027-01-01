package profiles

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"sshvpn/internal/config"
)

// The engine is per profile: unset means the platform default
// (OpenSSH on Linux, native on Windows), SetEngine keeps every other
// field, the default is stored as unset, and ToConfig carries the
// profile's engine over Base, including over an engine Base carries.
func TestEngineRoundTrip(t *testing.T) {
	def := config.DefaultEngine()
	other := config.EngineNative
	if def == config.EngineNative {
		other = config.EngineOpenSSH
	}
	path := filepath.Join(t.TempDir(), "profiles.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	base := &config.Config{SSH: config.SSHConfig{Engine: def, ProbeAddr: "192.0.2.9:443"}}
	if err := s.Upsert(Profile{Name: "a1", Host: "192.0.2.1", KeyFile: "/k", Notes: "keep me", Base: base}); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Get("a1")
	if p.Engine != "" || p.ToConfig("").SSH.EngineOrDefault() != def {
		t.Fatalf("new profile engine = %q", p.Engine)
	}
	if err := s.SetEngine("a1", other); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(path)
	p, _ = s2.Get("a1")
	cfg := p.ToConfig("")
	if p.Engine != other || cfg.SSH.Engine != other || p.Notes != "keep me" || cfg.SSH.ProbeAddr != "192.0.2.9:443" {
		t.Fatalf("after SetEngine(%s): engine=%q cfg=%q notes=%q probe=%q", other, p.Engine, cfg.SSH.Engine, p.Notes, cfg.SSH.ProbeAddr)
	}
	if err := s2.SetEngine("a1", def); err != nil {
		t.Fatal(err)
	}
	p, _ = s2.Get("a1")
	if p.Engine != "" {
		t.Fatalf("%s stored as %q, want unset", def, p.Engine)
	}
	if got := p.ToConfig("").SSH.EngineOrDefault(); got != def {
		t.Fatalf("after SetEngine(%s): effective engine %q", def, got)
	}
	data, _ := os.ReadFile(path)
	var raw struct {
		Profiles []map[string]json.RawMessage `json:"profiles"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || len(raw.Profiles) != 1 {
		t.Fatalf("profiles.json: %v", err)
	}
	if _, ok := raw.Profiles[0]["engine"]; ok {
		t.Fatalf("%s stored on the profile: %s", def, raw.Profiles[0]["engine"])
	}
	if err := s2.SetEngine("a1", "dropbear"); err == nil {
		t.Fatal("SetEngine accepted an unknown engine")
	}
	if err := s2.SetEngine("nope", config.EngineNative); err == nil {
		t.Fatal("SetEngine on a missing profile: want error")
	}
	if err := s2.Upsert(Profile{Name: "a2", Host: "192.0.2.2", KeyFile: "/k", Engine: "bogus"}); err == nil {
		t.Fatal("Upsert accepted an unknown engine")
	}
}

// An engine carried in an imported Base config must not come back
// after SetEngine picks the default (stored as unset).
func TestSetEngineOverridesBase(t *testing.T) {
	def := config.DefaultEngine()
	other := config.EngineNative
	if def == config.EngineNative {
		other = config.EngineOpenSSH
	}
	s, err := Open(filepath.Join(t.TempDir(), "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	base := &config.Config{SSH: config.SSHConfig{Engine: other}}
	if err := s.Upsert(Profile{Name: "b1", Host: "192.0.2.1", KeyFile: "/k", Base: base}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEngine("b1", def); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Get("b1")
	if got := p.ToConfig("").SSH.EngineOrDefault(); got != def {
		t.Fatalf("after SetEngine(%s) over a Base engine %s: effective engine %q", def, other, got)
	}
}
