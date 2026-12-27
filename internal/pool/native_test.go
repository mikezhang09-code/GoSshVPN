package pool

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/sshnative"
)

// These tests run the pool's native engine against a throwaway OpenSSH
// sshd on loopback (SSHVPN_TEST_SSHD overrides the binary; without one
// they skip). HOME points at a temp dir so known_hosts writes stay there.

type nativeServer struct {
	dir  string
	port int
	key  string // authorized user key
}

func nativeKeygen(t *testing.T, path string) {
	t.Helper()
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", path).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v: %s", err, out)
	}
}

func startNativeSSHD(t *testing.T) *nativeServer {
	t.Helper()
	sshd := os.Getenv("SSHVPN_TEST_SSHD")
	if sshd == "" {
		sshd = "/usr/sbin/sshd"
	}
	if _, err := os.Stat(sshd); err != nil {
		t.Skip("no sshd (set SSHVPN_TEST_SSHD)")
	}
	dir := t.TempDir()
	s := &nativeServer{dir: dir, key: filepath.Join(dir, "user")}
	nativeKeygen(t, filepath.Join(dir, "host"))
	nativeKeygen(t, s.key)
	pub, _ := os.ReadFile(s.key + ".pub")
	os.WriteFile(filepath.Join(dir, "authorized_keys"), pub, 0o600)
	for attempt := 0; attempt < 5; attempt++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s.port = l.Addr().(*net.TCPAddr).Port
		l.Close()
		conf := filepath.Join(dir, "sshd_config")
		os.WriteFile(conf, []byte(strings.Join([]string{
			"Port " + strconv.Itoa(s.port), "ListenAddress 127.0.0.1",
			"HostKey " + filepath.Join(dir, "host"),
			"AuthorizedKeysFile " + filepath.Join(dir, "authorized_keys"),
			"PidFile " + filepath.Join(dir, "sshd.pid"),
			"UsePAM no", "StrictModes no", "PasswordAuthentication no",
			"KbdInteractiveAuthentication no", "AllowTcpForwarding yes", "LogLevel ERROR",
		}, "\n")+"\n"), 0o600)
		var logBuf bytes.Buffer
		cmd := exec.Command(sshd, "-D", "-e", "-f", conf)
		cmd.Stderr = &logBuf
		if err := cmd.Start(); err != nil {
			t.Skipf("start sshd: %v", err)
		}
		exited := make(chan struct{})
		go func() { cmd.Wait(); close(exited) }()
		up := false
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			select {
			case <-exited:
				deadline = time.Now()
				continue
			default:
			}
			if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(s.port)); err == nil {
				c.Close()
				up = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if up {
			t.Cleanup(func() {
				cmd.Process.Kill()
				<-exited
				if t.Failed() {
					t.Logf("sshd log:\n%s", logBuf.String())
				}
			})
			return s
		}
		cmd.Process.Kill()
		<-exited
		if !strings.Contains(logBuf.String(), "Address already in use") {
			t.Skipf("sshd did not start: %s", logBuf.String())
		}
	}
	t.Skip("sshd could not get a port")
	return nil
}

// nativeEcho is a TCP echo server; it also serves as the probe target.
func nativeEcho(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String()
}

func nativeUser(t *testing.T) string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	out, err := exec.Command("id", "-un").Output()
	if err != nil {
		t.Skip(err)
	}
	return strings.TrimSpace(string(out))
}

func (s *nativeServer) cfg(t *testing.T, probe string) config.SSHConfig {
	t.Setenv("HOME", t.TempDir())
	return config.SSHConfig{
		Host: "127.0.0.1", Port: s.port, User: nativeUser(t), KeyFile: s.key,
		PoolSize: 2, ServerAliveInterval: 10, ServerAliveCountMax: 3,
		ProbeAddr: probe, StrictHostKeyChecking: "accept-new",
		Engine: config.EngineNative,
	}
}

func startNativePool(t *testing.T, cfg config.SSHConfig) *Pool {
	t.Helper()
	p := New(cfg, testLogger())
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
	return p
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func echoThrough(t *testing.T, p *Pool, addr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := p.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()
	msg := []byte("hello through the native pool")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo got %q, %v", got, err)
	}
}

func TestNativePoolDialAndHealth(t *testing.T) {
	s := startNativeSSHD(t)
	echo := nativeEcho(t)
	p := startNativePool(t, s.cfg(t, echo))
	waitFor(t, "both tunnels healthy", 10*time.Second, func() bool { return p.HealthyCount() == 2 })
	for _, st := range p.Snapshot() {
		if st.Engine != config.EngineNative || st.SocksAddr != "" || st.RTTMs <= 0 {
			t.Fatalf("snapshot %+v", st)
		}
	}
	echoThrough(t, p, echo)
	// In-flight accounting: an open connection counts, a closed one not.
	c, err := p.DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	total := func() (n int32) {
		for _, st := range p.Snapshot() {
			n += st.Inflight
		}
		return n
	}
	if total() != 1 {
		t.Fatalf("inflight %d with one open connection", total())
	}
	c.Close()
	if total() != 0 {
		t.Fatalf("inflight %d after close", total())
	}
	// The known_hosts entry went to $HOME, not the real one.
	data, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".ssh", "known_hosts"))
	if err != nil || !strings.Contains(string(data), "[127.0.0.1]:"+strconv.Itoa(s.port)) {
		t.Fatalf("known_hosts %q, %v", data, err)
	}
}

func TestNativePoolReconnects(t *testing.T) {
	s := startNativeSSHD(t)
	echo := nativeEcho(t)
	p := startNativePool(t, s.cfg(t, echo))
	waitFor(t, "both tunnels healthy", 10*time.Second, func() bool { return p.HealthyCount() == 2 })
	tn := p.tunnels[0]
	gen := tn.loadGen()
	tn.mu.Lock()
	old := tn.client
	tn.mu.Unlock()
	old.Close() // the connection drops
	waitFor(t, "relaunch", 10*time.Second, func() bool { return tn.loadGen() > gen })
	waitFor(t, "healthy again", 10*time.Second, func() bool { return atomic.LoadInt32(&tn.healthy) == 1 })
	if p.Disconnects() != 1 {
		t.Fatalf("disconnects = %d", p.Disconnects())
	}
	tn.mu.Lock()
	fresh := tn.client
	tn.mu.Unlock()
	if fresh == old {
		t.Fatal("client not replaced")
	}
	echoThrough(t, p, echo)
}

func TestNativePoolRefusedTargetKeepsHealth(t *testing.T) {
	s := startNativeSSHD(t)
	echo := nativeEcho(t)
	p := startNativePool(t, s.cfg(t, echo))
	waitFor(t, "both tunnels healthy", 10*time.Second, func() bool { return p.HealthyCount() == 2 })
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	l.Close()
	_, err := p.DialContext(context.Background(), "tcp", closed)
	var oe *sshnative.OpenError
	if !errors.As(err, &oe) {
		t.Fatalf("dial to closed port: %v", err)
	}
	if ClassifyDialError(err, "") != FailRemote {
		t.Fatalf("refused channel classified %s", ClassifyDialError(err, ""))
	}
	if p.HealthyCount() != 2 {
		t.Fatalf("a refused target marked tunnels unhealthy (%d healthy)", p.HealthyCount())
	}
}

func TestNativePoolWrongKey(t *testing.T) {
	s := startNativeSSHD(t)
	cfg := s.cfg(t, nativeEcho(t))
	other := filepath.Join(t.TempDir(), "other")
	nativeKeygen(t, other)
	cfg.KeyFile = other
	cfg.PoolSize = 1
	p := New(cfg, testLogger())
	tn := &tunnel{id: 0}
	p.tunnels = []*tunnel{tn}
	_, err := p.launch(tn)
	var ae *sshnative.AuthError
	if !errors.As(err, &ae) {
		t.Fatalf("launch with the wrong key: %v", err)
	}
	if c := p.classifyFailure(err, ""); c != FailRemote {
		t.Fatalf("auth failure classified %s", c)
	}
}

func TestNativePoolStopDuringConnect(t *testing.T) {
	// A server that accepts and then says nothing: the SSH handshake
	// hangs until Stop cancels it.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var conns []net.Conn
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns = append(conns, c)
		}
	}()
	key := filepath.Join(t.TempDir(), "k")
	nativeKeygen(t, key)
	t.Setenv("HOME", t.TempDir())
	p := New(config.SSHConfig{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "x", KeyFile: key,
		PoolSize: 2, ServerAliveInterval: 10, ServerAliveCountMax: 3, Engine: config.EngineNative}, testLogger())
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	p.Stop()
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Stop took %v during a hung connect", d)
	}
}

func TestNativeEngineLeavesNoSocksPort(t *testing.T) {
	cfg := testSSHConfig()
	cfg.Engine = config.EngineNative
	cfg.KeyFile = filepath.Join(t.TempDir(), "missing")
	cfg.PoolSize = 1
	p := New(cfg, testLogger())
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	if p.tunnels[0].socksAddr != "" {
		t.Fatalf("native tunnel got a SOCKS port %q", p.tunnels[0].socksAddr)
	}
}
