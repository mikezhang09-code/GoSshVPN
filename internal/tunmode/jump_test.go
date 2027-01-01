//go:build linux

package tunmode

import (
	"testing"

	"sshvpn/internal/config"
)

// With a jump host the kill switch lets through the jump host, the
// endpoint this machine actually connects to, not the VPS behind it.
func TestKillSwitchAllowsFirstHop(t *testing.T) {
	cfg := &config.Config{SSH: config.SSHConfig{Host: "203.0.113.10", Port: 22}}
	if p := ksParams(cfg, "tun0", nil); p.SSHHost != "203.0.113.10" || p.SSHPort != 22 {
		t.Fatalf("direct: %+v", p)
	}
	cfg.SSH.Host = "100.64.0.9"
	cfg.SSH.JumpHost, cfg.SSH.JumpPort = "198.51.100.7", 2200
	if p := ksParams(cfg, "tun0", nil); p.SSHHost != "198.51.100.7" || p.SSHPort != 2200 {
		t.Fatalf("jump: %+v", p)
	}
}
