package profiles

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"sshvpn/internal/config"
)

// The engine is per profile: unset means OpenSSH, SetEngine keeps every
// other field, "openssh" is stored as unset, and ToConfig carries it
// over Base.
func TestEngineRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	base := &config.Config{SSH: config.SSHConfig{Engine: config.EngineOpenSSH, ProbeAddr: "192.0.2.9:443"}}
	if err := s.Upsert(Profile{Name: "a1", Host: "192.0.2.1", KeyFile: "/k", Notes: "keep me", Base: base}); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Get("a1")
	if p.Engine != "" || p.ToConfig("").SSH.EngineOrDefault() != config.EngineOpenSSH {
		t.Fatalf("new profile engine = %q", p.Engine)
	}
	if err := s.SetEngine("a1", config.EngineNative); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(path)
	p, _ = s2.Get("a1")
	cfg := p.ToConfig("")
	if p.Engine != config.EngineNative || cfg.SSH.Engine != config.EngineNative || p.Notes != "keep me" || cfg.SSH.ProbeAddr != "192.0.2.9:443" {
		t.Fatalf("after SetEngine(native): engine=%q cfg=%q notes=%q probe=%q", p.Engine, cfg.SSH.Engine, p.Notes, cfg.SSH.ProbeAddr)
	}
	if err := s2.SetEngine("a1", config.EngineOpenSSH); err != nil {
		t.Fatal(err)
	}
	p, _ = s2.Get("a1")
	if p.Engine != "" {
		t.Fatalf("openssh stored as %q, want unset", p.Engine)
	}
	data, _ := os.ReadFile(path)
	var raw struct {
		Profiles []map[string]json.RawMessage `json:"profiles"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || len(raw.Profiles) != 1 {
		t.Fatalf("profiles.json: %v", err)
	}
	if _, ok := raw.Profiles[0]["engine"]; ok {
		t.Fatalf("openssh stored on the profile: %s", raw.Profiles[0]["engine"])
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
