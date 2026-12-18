package profiles

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A profile with SSHOnly set ("Use as VPN" off) is for the SSH terminal
// and file transfer only; profiles saved before the field existed stay
// VPN profiles.
func TestSSHOnlyDefaultsAndRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	old := `{"active":"a1","profiles":[{"name":"a1","host":"192.0.2.1","port":22,"user":"root","key_file":"/k","mode":"tun"}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	p, _ := s.Get("a1")
	if p.SSHOnly || p.VPNRefusal() != "" || p.ModeLabel() != "tun" {
		t.Fatalf("old profile: SSHOnly=%v refusal=%q label=%q, want a VPN profile", p.SSHOnly, p.VPNRefusal(), p.ModeLabel())
	}

	if err := s.UpdateRTT("a1", 42); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSSHOnly("a1", true); err != nil {
		t.Fatalf("SetSSHOnly: %v", err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	p, _ = s2.Get("a1")
	if !p.SSHOnly || p.ModeLabel() != "ssh-only" {
		t.Fatalf("after SetSSHOnly(true): SSHOnly=%v label=%q", p.SSHOnly, p.ModeLabel())
	}
	if p.Mode != "tun" || p.LastRTTMs != 42 {
		t.Fatalf("SetSSHOnly lost other fields: mode=%q rtt=%d", p.Mode, p.LastRTTMs)
	}
	if r := p.VPNRefusal(); !strings.Contains(r, "a1") || !strings.Contains(r, SSHOnlyLabel) {
		t.Fatalf("VPNRefusal = %q", r)
	}

	if err := s2.SetSSHOnly("a1", false); err != nil {
		t.Fatal(err)
	}
	if p, _ = s2.Get("a1"); p.SSHOnly {
		t.Fatalf("SetSSHOnly(false) did not clear the flag")
	}
	if err := s2.SetSSHOnly("missing", true); err == nil {
		t.Fatalf("SetSSHOnly on a missing profile: want error")
	}
}
