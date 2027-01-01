package sshnative

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// jumpConfig connects to target through jump: the jump host logs in
// with an ed25519 key, the target with an RSA key, so the two keys are
// distinct, and both host keys land in one known_hosts file.
func jumpConfig(t *testing.T, jump, target *testServer) Config {
	cfg := target.config(t, "rsa")
	hop := jump.config(t, "ed25519")
	hop.KnownHostsFile = cfg.KnownHostsFile
	cfg.Jump = &hop
	return cfg
}

func TestSSHDJump(t *testing.T) {
	jump, target := startSSHD(t), startSSHD(t)
	cfg := jumpConfig(t, jump, target)
	c := dial(t, cfg)
	if c.jump == nil {
		t.Fatal("no jump connection")
	}
	roundTrip(t, c, echoServer(t), 4<<20)

	// Both hosts were pinned under their own host:port.
	kh, _ := os.ReadFile(cfg.KnownHostsFile)
	for _, port := range []int{jump.port, target.port} {
		if !strings.Contains(string(kh), "[127.0.0.1]:"+strconv.Itoa(port)) {
			t.Errorf("known_hosts has no entry for port %d:\n%s", port, kh)
		}
	}

	// Closing the connection closes the jump connection.
	jc := c.jump
	c.Close()
	select {
	case <-jc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the jump connection outlived the connection")
	}
}

func TestSSHDJumpHostEnds(t *testing.T) {
	jump, target := startSSHD(t), startSSHD(t)
	c := dial(t, jumpConfig(t, jump, target))
	c.jump.Close()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection outlived its jump connection")
	}
}

func TestSSHDJumpFailures(t *testing.T) {
	jump, target := startSSHD(t), startSSHD(t)

	// The jump host refuses the key: a JumpError that is still an AuthError.
	cfg := jumpConfig(t, jump, target)
	bad := *cfg.Jump
	bad.Signer = newBogusSigner(t)
	cfg.Jump = &bad
	_, err := Dial(context.Background(), cfg)
	var je *JumpError
	var ae *AuthError
	if !errors.As(err, &je) || !errors.As(err, &ae) || je.Addr != "127.0.0.1:"+strconv.Itoa(jump.port) {
		t.Fatalf("jump auth failure: %v", err)
	}

	// The target refuses the key: an AuthError, not a JumpError.
	cfg = jumpConfig(t, jump, target)
	cfg.Signer = newBogusSigner(t)
	_, err = Dial(context.Background(), cfg)
	if errors.As(err, &je) || !errors.As(err, &ae) {
		t.Fatalf("target auth failure: %v", err)
	}

	// The jump host does not allow forwarding: a JumpError with an OpenError.
	noFwd := startSSHD(t, "DisableForwarding yes")
	_, err = Dial(context.Background(), jumpConfig(t, noFwd, target))
	var oe *OpenError
	if !errors.As(err, &je) || !errors.As(err, &oe) {
		t.Fatalf("forwarding refused: %v", err)
	}
}

// newBogusSigner is a key no test server accepts.
func newBogusSigner(t *testing.T) Signer {
	other := startSSHDKeysOnly(t)
	return other.signer(t, "ed25519")
}

// startSSHDKeysOnly makes a server's keys without keeping it for dialing.
func startSSHDKeysOnly(t *testing.T) *testServer { return startSSHD(t) }
