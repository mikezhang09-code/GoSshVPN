package sshargs

import (
	"strings"
	"testing"

	"sshvpn/internal/profiles"
)

func TestJumpInOpenSSHCommands(t *testing.T) {
	plain := profiles.Profile{Name: "p", Host: "100.64.0.9", User: "alice", KeyFile: "/k"}
	jump := plain
	jump.JumpHost, jump.JumpKeyFile = "203.0.113.5", "/jk"

	for _, tc := range []struct {
		name        string
		plain, jump []string
	}{
		{"SFTP", SFTP(plain), SFTP(jump)},
		{"Interactive", first(Interactive(plain, nil)), first(Interactive(jump, nil))},
		{"Interactive+command", first(Interactive(plain, []string{"echo", "OK"})), first(Interactive(jump, []string{"echo", "OK"}))},
	} {
		if strings.Contains(strings.Join(tc.plain, " "), "ProxyCommand") {
			t.Errorf("%s: non-jump args have a ProxyCommand", tc.name)
		}
		if len(tc.jump) != len(tc.plain)+2 {
			t.Errorf("%s: jump adds %d args, want 2", tc.name, len(tc.jump)-len(tc.plain))
		}
		joined := strings.Join(tc.jump, " ")
		if !strings.Contains(joined, "-o ProxyCommand=") || !strings.Contains(joined, "-i /jk") ||
			!strings.Contains(joined, "203.0.113.5") || !strings.Contains(joined, "alice@100.64.0.9") {
			t.Errorf("%s: jump args %q", tc.name, joined)
		}
		// -F /dev/null (or NUL) and the rest of the hardening stay.
		if !strings.Contains(joined, "-F ") || !strings.Contains(joined, "IdentitiesOnly=yes") {
			t.Errorf("%s: hardening lost: %q", tc.name, joined)
		}
	}
	_, preview := Interactive(jump, nil)
	if !strings.Contains(preview, "ProxyCommand=") || !strings.HasSuffix(preview, "alice@100.64.0.9") {
		t.Errorf("preview %q", preview)
	}
	if _, p := Interactive(plain, nil); strings.Contains(p, "ProxyCommand") {
		t.Errorf("plain preview %q", p)
	}
}

func first(a []string, _ string) []string { return a }
