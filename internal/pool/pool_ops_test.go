// Tests for the Sprint D D1 pool options: ssh.probe_addr and
// ssh.strict_host_key_checking (arg construction + a live launch
// against the fake ssh).
package pool

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"sshvpn/internal/config"
)

func TestSSHArgsHostKeyCheckingModes(t *testing.T) {
	tun := &tunnel{id: 0, socksAddr: "127.0.0.1:22000"}
	cases := []struct {
		name string
		mode string
		want string
	}{
		{"unset defaults to accept-new", "", "StrictHostKeyChecking=accept-new"},
		{"explicit accept-new", "accept-new", "StrictHostKeyChecking=accept-new"},
		{"strict yes", "yes", "StrictHostKeyChecking=yes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testSSHConfig()
			cfg.StrictHostKeyChecking = tc.mode
			p := New(cfg, testLogger())
			args := p.sshArgs(tun)
			found := false
			for i, a := range args {
				if a == "-o" && i+1 < len(args) && args[i+1] == tc.want {
					found = true
				}
				if a == "-o" && i+1 < len(args) && strings.HasPrefix(args[i+1], "StrictHostKeyChecking=") && args[i+1] != tc.want {
					t.Errorf("sshArgs contains %q, want only %q", args[i+1], tc.want)
				}
			}
			if !found {
				t.Errorf("sshArgs = %v, want -o %q", args, tc.want)
			}
			// The rest of the invocation is unchanged: no user
			// config file, key and host-key policy explicit,
			// known_hosts left at its default.
			joined := strings.Join(args, " ")
			for _, want := range []string{"-F " + os.DevNull, "-N", "-D 127.0.0.1:22000",
				"-o BatchMode=yes", "-o IdentitiesOnly=yes", "-o ExitOnForwardFailure=yes",
				"-i /nonexistent/key", "-p 22", "root@203.0.113.10"} {
				if !strings.Contains(joined, want) {
					t.Errorf("sshArgs = %v, missing %q", args, want)
				}
			}
			if strings.Contains(joined, "UserKnownHostsFile") {
				t.Errorf("sshArgs = %v, must not override known_hosts", args)
			}
		})
	}
}

// recordingSocks is a minimal SOCKS5 listener that answers CONNECT
// with success and records the requested target. The health probe
// only needs the handshake to succeed, so no relaying happens.
func startRecordingSocks(t *testing.T) (net.Listener, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen recording socks: %v", err)
	}
	targets := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Greeting: VER, NMETHODS, METHODS.
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, hdr[1])); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				// Request: VER, CMD, RSV, ATYP, ADDR, PORT.
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					b := make([]byte, 4)
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					host = net.IP(b).String()
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(c, l); err != nil {
						return
					}
					b := make([]byte, l[0])
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					host = string(b)
				case 0x04:
					b := make([]byte, 16)
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					host = net.IP(b).String()
				default:
					return
				}
				portBytes := make([]byte, 2)
				if _, err := io.ReadFull(c, portBytes); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBytes)
				targets <- net.JoinHostPort(host, strconv.Itoa(int(port)))
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				// Hold the connection until the prober closes it.
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln, targets
}

func TestProbeUsesConfiguredAddr(t *testing.T) {
	ln, targets := startRecordingSocks(t)
	tun := &tunnel{id: 0, socksAddr: ln.Addr().String()}

	// Explicit probe address: the probe must dial exactly that.
	cfg := testSSHConfig()
	cfg.ProbeAddr = "203.0.113.99:8443"
	p := New(cfg, testLogger())
	ok, class := p.probe(tun)
	if !ok {
		t.Fatalf("probe = false (class %q), want true", class)
	}
	select {
	case got := <-targets:
		if got != "203.0.113.99:8443" {
			t.Errorf("probe dialed %q, want %q", got, "203.0.113.99:8443")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recording SOCKS listener saw no CONNECT")
	}

	// Unset probe address: the historical 1.1.1.1:443.
	p2 := New(testSSHConfig(), testLogger())
	ok, class = p2.probe(tun)
	if !ok {
		t.Fatalf("default probe = false (class %q), want true", class)
	}
	select {
	case got := <-targets:
		if got != config.DefaultProbeAddr {
			t.Errorf("default probe dialed %q, want %q", got, config.DefaultProbeAddr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recording SOCKS listener saw no CONNECT for the default probe")
	}
}

// waitForArgsFile polls argsFile until it holds at least one line.
func waitForArgsFile(t *testing.T, argsFile string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(argsFile); err == nil && len(b) > 0 {
			return string(b)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for fake ssh argv in %s", argsFile)
	return ""
}

func TestLaunchStrictHostKeyChecking(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "listen")
	argsFile := filepath.Join(t.TempDir(), "ssh-args")
	t.Setenv("GO_TEST_FAKE_SSH_ARGSFILE", argsFile)
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

	cfg := testSSHConfig()
	cfg.StrictHostKeyChecking = "yes"
	p := New(cfg, testLogger())
	port, err := freePort()
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	tun := &tunnel{id: 0, socksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	p.tunnels = []*tunnel{tun}
	waitCh, err := p.launch(tun)
	if err != nil {
		t.Fatalf("launch err = %v, want success", err)
	}
	argv := waitForArgsFile(t, argsFile, 5*time.Second)
	if !strings.Contains(argv, "StrictHostKeyChecking=yes") {
		t.Errorf("fake ssh argv = %q, want StrictHostKeyChecking=yes", argv)
	}
	if strings.Contains(argv, "accept-new") {
		t.Errorf("fake ssh argv = %q, must not contain accept-new in strict mode", argv)
	}
	p.Stop()
	select {
	case <-waitCh:
	case <-time.After(5 * time.Second):
		t.Fatal("waitCh did not deliver the child exit error")
	}
	pids := readPIDs(t, pidFile)
	if len(pids) == 0 {
		t.Fatal("fake ssh never started (no pid recorded)")
	}
	assertProcessGone(t, pids[0], 5*time.Second)
}

func TestLaunchDefaultHostKeyChecking(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "listen")
	argsFile := filepath.Join(t.TempDir(), "ssh-args")
	t.Setenv("GO_TEST_FAKE_SSH_ARGSFILE", argsFile)
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

	// StrictHostKeyChecking unset: the launch must still pass
	// accept-new, the historical behaviour.
	p := New(testSSHConfig(), testLogger())
	port, err := freePort()
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	tun := &tunnel{id: 0, socksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	p.tunnels = []*tunnel{tun}
	waitCh, err := p.launch(tun)
	if err != nil {
		t.Fatalf("launch err = %v, want success", err)
	}
	argv := waitForArgsFile(t, argsFile, 5*time.Second)
	if !strings.Contains(argv, "StrictHostKeyChecking=accept-new") {
		t.Errorf("fake ssh argv = %q, want StrictHostKeyChecking=accept-new", argv)
	}
	p.Stop()
	select {
	case <-waitCh:
	case <-time.After(5 * time.Second):
		t.Fatal("waitCh did not deliver the child exit error")
	}
	pids := readPIDs(t, pidFile)
	if len(pids) == 0 {
		t.Fatal("fake ssh never started (no pid recorded)")
	}
	assertProcessGone(t, pids[0], 5*time.Second)
}

// A jump host adds exactly one -o ProxyCommand=..., just before the
// destination; without one the arguments are unchanged.
func TestSSHArgsJump(t *testing.T) {
	tun := &tunnel{id: 0, socksAddr: "127.0.0.1:22000"}
	plain := New(testSSHConfig(), testLogger()).sshArgs(tun)
	for _, a := range plain {
		if strings.Contains(a, "ProxyCommand") {
			t.Fatalf("non-jump args have a ProxyCommand: %v", plain)
		}
	}
	cfg := testSSHConfig()
	cfg.JumpHost, cfg.JumpUser, cfg.JumpKeyFile = "198.51.100.7", "hop", "/jump/key"
	args := New(cfg, testLogger()).sshArgs(tun)
	if len(args) != len(plain)+2 {
		t.Fatalf("jump args = %v, want the plain ones plus -o ProxyCommand", args)
	}
	for i := range plain[:len(plain)-1] {
		if args[i] != plain[i] {
			t.Fatalf("arg %d changed: %q -> %q", i, plain[i], args[i])
		}
	}
	pc := args[len(args)-2]
	if args[len(args)-3] != "-o" || !strings.HasPrefix(pc, "ProxyCommand=") || args[len(args)-1] != plain[len(plain)-1] {
		t.Fatalf("jump args tail = %v", args[len(args)-3:])
	}
	for _, want := range []string{"-i /jump/key", "-l hop", "-W '[%h]:%p'", "-- 198.51.100.7", "StrictHostKeyChecking=accept-new", "BatchMode=yes"} {
		if runtime.GOOS != "windows" && !strings.Contains(pc, want) {
			t.Errorf("ProxyCommand %q misses %q", pc, want)
		}
	}
}
