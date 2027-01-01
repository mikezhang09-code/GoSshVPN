package main

import (
	"os"
	"strings"
	"testing"

	"sshvpn/internal/profiles"
)

func TestBuildSSHArgsInteractive(t *testing.T) {
	p := profiles.Profile{Name: "seoul", Host: "158.247.219.151", Port: 22, User: "root", KeyFile: "/root/.ssh/id_ed25519"}
	args, preview := buildSSHArgs(p, nil)
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-F " + os.DevNull, "-p 22", "-i /root/.ssh/id_ed25519",
		"StrictHostKeyChecking=accept-new", "IdentitiesOnly=yes",
		"ServerAliveInterval=", "ServerAliveCountMax=",
		"-t", "root@158.247.219.151",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args %q missing %q", joined, want)
		}
	}
	if strings.Contains(joined, "-T") {
		t.Errorf("interactive args must not contain -T: %q", joined)
	}
	// Preview is the short copyable form: no -p 22, no -F, key + target.
	if preview != "ssh -i /root/.ssh/id_ed25519 root@158.247.219.151" {
		t.Errorf("preview = %q", preview)
	}
}

func TestBuildSSHArgsRemoteCommand(t *testing.T) {
	p := profiles.Profile{Name: "oracle-tokyo", Host: "168.138.193.187", Port: 2222, User: "ubuntu", KeyFile: "/root/.ssh/sshvpn_oracle-tokyo"}
	args, preview := buildSSHArgs(p, []string{"uptime"})
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-p 2222") {
		t.Errorf("args %q missing -p 2222", joined)
	}
	if strings.Contains(joined, " -t ") || strings.HasSuffix(joined, " -t") {
		t.Errorf("remote-command args must not contain -t: %q", joined)
	}
	if !strings.HasSuffix(joined, "ubuntu@168.138.193.187 uptime") {
		t.Errorf("args %q must end with destination + command", joined)
	}
	if preview != "ssh -p 2222 -i /root/.ssh/sshvpn_oracle-tokyo ubuntu@168.138.193.187 uptime" {
		t.Errorf("preview = %q", preview)
	}
}

func TestBuildSSHArgsNoKey(t *testing.T) {
	p := profiles.Profile{Name: "nokey", Host: "10.0.0.1", User: "ubuntu"}
	args, preview := buildSSHArgs(p, nil)
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "-i ") {
		t.Errorf("args without a key must not contain -i: %q", joined)
	}
	if preview != "ssh ubuntu@10.0.0.1" {
		t.Errorf("preview = %q", preview)
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote("uptime"); got != "uptime" {
		t.Errorf("shellQuote(uptime) = %q", got)
	}
	if got := shellQuote("a b"); got != "'a b'" {
		t.Errorf("shellQuote(a b) = %q", got)
	}
	if got := shellQuote(""); got != "''" {
		t.Errorf("shellQuote() = %q", got)
	}
}
