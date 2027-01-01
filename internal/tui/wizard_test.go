//go:build !windows

package tui

import (
	"testing"

	"sshvpn/internal/config"
	"sshvpn/internal/profiles"
)

// Editing keeps every field the wizard does not ask about.
func TestBuildProfileEditKeepsOtherFields(t *testing.T) {
	base := &config.Config{LogLevel: "debug"}
	orig := profiles.Profile{
		Name: "seoul", Host: "158.247.219.151", Port: 22, User: "root", KeyFile: "/k",
		PoolSize: 3, Mode: "tun", KillSwitch: true, UDPRelay: true, SplitFile: "/etc/cn.txt",
		SplitCIDRs: []string{"10.0.0.0/8"}, Notes: "main", LastRTTMs: 41, LastTested: "t", Base: base,
	}
	ans := answersFor(&orig)
	if ans.Name != "seoul" || ans.Mode != "tun" || ans.PoolSize != 3 || ans.SSHOnly {
		t.Fatalf("answersFor = %+v", ans)
	}

	// Change only the mode and pool: endpoint unchanged, so RTT stays.
	ans.Mode, ans.PoolSize = "proxy", 2
	p := buildProfile(&orig, ans)
	if p.Mode != "proxy" || p.PoolSize != 2 || p.LastRTTMs != 41 {
		t.Fatalf("mode/pool edit: %+v", p)
	}
	if p.Base != base || p.Notes != "main" || p.SplitFile != "/etc/cn.txt" || len(p.SplitCIDRs) != 1 || !p.UDPRelay {
		t.Fatalf("edit lost untouched fields: %+v", p)
	}

	// A new host drops the stale latency.
	ans.Host = "203.0.113.9"
	if p = buildProfile(&orig, ans); p.Host != "203.0.113.9" || p.LastRTTMs != 0 || p.LastTested != "" {
		t.Fatalf("host edit: %+v", p)
	}

	// SSH-only keeps the stored mode/pool for when it is turned back on.
	ans = answersFor(&orig)
	ans.SSHOnly = true
	if p = buildProfile(&orig, ans); !p.SSHOnly || p.Mode != "tun" || p.PoolSize != 3 {
		t.Fatalf("ssh-only edit: %+v", p)
	}
}

func TestBuildProfileAdd(t *testing.T) {
	ans := answersFor(nil)
	if ans.Port != 22 || ans.User != "root" || ans.KeyFile != "gen" || ans.Mode != "proxy" || ans.PoolSize != 2 {
		t.Fatalf("add defaults = %+v", ans)
	}
	ans.Name, ans.Host, ans.KeyFile, ans.Mode = "tokyo", "149.28.28.12", "/k", "tun"
	p := buildProfile(nil, ans)
	if p.Name != "tokyo" || p.Mode != "tun" || !p.KillSwitch || p.PoolSize != 2 || p.SSHOnly {
		t.Fatalf("add: %+v", p)
	}
	ans.SSHOnly = true
	if p = buildProfile(nil, ans); !p.SSHOnly || p.Mode != "proxy" || p.KillSwitch {
		t.Fatalf("add ssh-only: %+v", p)
	}
}

func TestWizardParsers(t *testing.T) {
	for _, s := range []string{"0", "65536", "x", ""} {
		if _, err := parsePort(s); err == nil {
			t.Fatalf("parsePort(%q) accepted", s)
		}
	}
	if n, err := parsePort(" 2222 "); err != nil || n != 2222 {
		t.Fatalf("parsePort(2222) = %d, %v", n, err)
	}
	if _, err := parsePool("5"); err == nil {
		t.Fatalf("parsePool(5) accepted")
	}
	if m, err := parseMode("TUN"); err != nil || m != "tun" {
		t.Fatalf("parseMode(TUN) = %q, %v", m, err)
	}
	if _, err := parseMode("vpn"); err == nil {
		t.Fatalf("parseMode(vpn) accepted")
	}
	if v, err := parseYesNo("No"); err != nil || v {
		t.Fatalf("parseYesNo(No) = %v, %v", v, err)
	}
}
