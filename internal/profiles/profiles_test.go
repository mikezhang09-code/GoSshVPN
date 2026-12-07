package profiles

import (
	"path/filepath"
	"testing"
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
