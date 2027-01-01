package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJumpDefaultsAndFirstHop(t *testing.T) {
	s := SSHConfig{Host: "10.0.0.5", Port: 2222, User: "alice", KeyFile: "/k"}
	if _, ok := s.Jump(); ok {
		t.Fatal("Jump without a jump host")
	}
	if h, p := s.FirstHop(); h != "10.0.0.5" || p != 2222 {
		t.Fatalf("direct first hop = %s:%d", h, p)
	}
	s.JumpHost = "203.0.113.5"
	j, ok := s.Jump()
	if !ok || j != (JumpEndpoint{Host: "203.0.113.5", Port: 22, User: "alice", KeyFile: "/k"}) {
		t.Fatalf("defaults: %+v %v", j, ok)
	}
	s.JumpPort, s.JumpUser, s.JumpKeyFile = 2200, "bob", "/jk"
	if j, _ = s.Jump(); j != (JumpEndpoint{Host: "203.0.113.5", Port: 2200, User: "bob", KeyFile: "/jk"}) {
		t.Fatalf("explicit: %+v", j)
	}
	if h, p := s.FirstHop(); h != "203.0.113.5" || p != 2200 {
		t.Fatalf("jump first hop = %s:%d", h, p)
	}
}

func TestValidateJump(t *testing.T) {
	base := SSHConfig{Host: "10.0.0.5", User: "alice", KeyFile: "/k"}
	for _, tc := range []struct {
		jump, user string
		port       int
		ok         bool
	}{
		{"", "", 0, true},
		{"203.0.113.5", "", 0, true},
		{"10.0.0.5", "", 0, false},   // the VPS itself
		{"10.0.0.5", "", 2222, true}, // same host, other port
		{"-oProxyCommand=x", "", 0, false},
		{"a b", "", 0, false},
		{"203.0.113.5", "-l", 0, false},
		{"203.0.113.5", "u@h", 0, false},
		{"203.0.113.5", "", 70000, false},
	} {
		s := base
		s.JumpHost, s.JumpUser, s.JumpPort = tc.jump, tc.user, tc.port
		if err := s.ValidateJump(); (err == nil) != tc.ok {
			t.Errorf("jump %q user %q port %d: err = %v, want ok %v", tc.jump, tc.user, tc.port, err, tc.ok)
		}
	}
}

// Existing configs without a jump host serialize exactly as before.
func TestJumpFieldsOmitted(t *testing.T) {
	b, _ := json.Marshal(SSHConfig{Host: "h"})
	if strings.Contains(string(b), "jump") {
		t.Fatalf("jump fields in %s", b)
	}
}
