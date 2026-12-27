package sshnative

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// writerConn is a net.Conn that only writes, for packet tests.
type writerConn struct{ w io.Writer }

func (c writerConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c writerConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c writerConn) Close() error                     { return nil }
func (c writerConn) LocalAddr() net.Addr              { return nil }
func (c writerConn) RemoteAddr() net.Addr             { return nil }
func (c writerConn) SetDeadline(time.Time) error      { return nil }
func (c writerConn) SetReadDeadline(time.Time) error  { return nil }
func (c writerConn) SetWriteDeadline(time.Time) error { return nil }

func newBufReader(r io.Reader) *bufio.Reader { return bufio.NewReader(r) }

// These tests run the client against a real OpenSSH sshd started as the
// current user on a loopback port. Set SSHVPN_TEST_SSHD to the sshd
// binary if it is not in a standard place; without one they skip.

func findSSHD(t *testing.T) string {
	if p := os.Getenv("SSHVPN_TEST_SSHD"); p != "" {
		return p
	}
	for _, p := range []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("no sshd found (set SSHVPN_TEST_SSHD)")
	return ""
}

type testServer struct {
	dir      string
	port     int
	hostPubs map[string]string // key type -> base64 blob
	userKeys map[string]string // "ed25519"/"ecdsa"/"rsa" -> private key path
}

func keygen(t *testing.T, typ, path string) {
	t.Helper()
	args := []string{"-q", "-t", typ, "-N", "", "-C", "", "-f", path}
	if typ == "rsa" {
		args = append(args, "-b", "2048")
	}
	if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v: %s", err, out)
	}
}

// startSSHD runs sshd with extra config lines and returns once it
// accepts connections. It is stopped when the test ends.
func startSSHD(t *testing.T, extra ...string) *testServer {
	t.Helper()
	sshd := findSSHD(t)
	dir := t.TempDir()
	s := &testServer{dir: dir, hostPubs: map[string]string{}, userKeys: map[string]string{}}
	cfg := []string{"ListenAddress 127.0.0.1", "UsePAM no", "StrictModes no",
		"PasswordAuthentication no", "KbdInteractiveAuthentication no",
		"PidFile " + filepath.Join(dir, "sshd.pid"),
		"AuthorizedKeysFile " + filepath.Join(dir, "authorized_keys"),
		"AllowTcpForwarding yes", "LogLevel ERROR"}
	for _, typ := range []string{"ed25519", "ecdsa", "rsa"} {
		hk := filepath.Join(dir, "host_"+typ)
		keygen(t, typ, hk)
		cfg = append(cfg, "HostKey "+hk)
		pub, _ := os.ReadFile(hk + ".pub")
		f := strings.Fields(string(pub))
		s.hostPubs[f[0]] = f[1]
		uk := filepath.Join(dir, "user_"+typ)
		keygen(t, typ, uk)
		s.userKeys[typ] = uk
		upub, _ := os.ReadFile(uk + ".pub")
		af, _ := os.OpenFile(filepath.Join(dir, "authorized_keys"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		af.Write(upub)
		af.Close()
	}
	cfg = append(cfg, extra...)

	// Pick a free port; retry if sshd loses the race for it.
	for attempt := 0; attempt < 5; attempt++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s.port = l.Addr().(*net.TCPAddr).Port
		l.Close()
		conf := filepath.Join(dir, "sshd_config")
		body := append([]string{"Port " + strconv.Itoa(s.port)}, cfg...)
		os.WriteFile(conf, []byte(strings.Join(body, "\n")+"\n"), 0o600)
		var logBuf bytes.Buffer
		cmd := exec.Command(sshd, "-D", "-e", "-f", conf)
		cmd.Stderr = &logBuf
		if err := cmd.Start(); err != nil {
			t.Skipf("start sshd: %v", err)
		}
		exited := make(chan struct{})
		go func() { cmd.Wait(); close(exited) }()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-exited:
				goto retry
			default:
			}
			if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(s.port)); err == nil {
				c.Close()
				t.Cleanup(func() {
					cmd.Process.Kill()
					<-exited
					if t.Failed() {
						t.Logf("sshd log:\n%s", logBuf.String())
					}
				})
				return s
			}
			time.Sleep(20 * time.Millisecond)
		}
		cmd.Process.Kill()
		<-exited
	retry:
		if strings.Contains(logBuf.String(), "Address already in use") {
			continue
		}
		t.Skipf("sshd did not start: %s", logBuf.String())
	}
	t.Skip("sshd could not get a port")
	return nil
}

func (s *testServer) signer(t *testing.T, typ string) Signer {
	t.Helper()
	data, err := os.ReadFile(s.userKeys[typ])
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParsePrivateKey(data)
	if err != nil {
		t.Fatalf("parse %s key: %v", typ, err)
	}
	return k
}

func (s *testServer) config(t *testing.T, keyType string) Config {
	u, err := currentUser()
	if err != nil {
		t.Skip(err)
	}
	return Config{
		Host: "127.0.0.1", Port: s.port, User: u,
		Signer:         s.signer(t, keyType),
		KnownHostsFile: filepath.Join(s.dir, "known_hosts"),
		HostKeyPolicy:  PolicyAcceptNew,
		ConnectTimeout: 10 * time.Second,
	}
}

func currentUser() (string, error) {
	if u := os.Getenv("USER"); u != "" {
		return u, nil
	}
	out, err := exec.Command("id", "-un").Output()
	return strings.TrimSpace(string(out)), err
}

func dial(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// echoServer echoes every connection until EOF, then half-closes.
func echoServer(t *testing.T) string {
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
				c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	return l.Addr().String()
}

func TestSSHDAuthKeyTypes(t *testing.T) {
	s := startSSHD(t)
	for _, typ := range []string{"ed25519", "ecdsa", "rsa"} {
		t.Run(typ, func(t *testing.T) {
			c := dial(t, s.config(t, typ))
			if !c.strict {
				t.Error("server did not negotiate strict KEX")
			}
			if c.RTT() <= 0 {
				t.Error("no RTT measured")
			}
		})
	}
}

func TestSSHDHostKeyAlgorithms(t *testing.T) {
	s := startSSHD(t)
	for keyType, algos := range map[string][]string{
		"ssh-ed25519":         {"ssh-ed25519"},
		"ecdsa-sha2-nistp256": {"ecdsa-sha2-nistp256"},
		"ssh-rsa":             {"rsa-sha2-512", "rsa-sha2-256"},
	} {
		for _, algo := range algos {
			t.Run(algo, func(t *testing.T) {
				saved := hostKeyAlgos
				hostKeyAlgos = []string{algo}
				defer func() { hostKeyAlgos = saved }()
				cfg := s.config(t, "ed25519")
				cfg.KnownHostsFile = filepath.Join(t.TempDir(), "kh")
				dial(t, cfg).Close()
				data, _ := os.ReadFile(cfg.KnownHostsFile)
				want := fmt.Sprintf("[127.0.0.1]:%d %s %s\n", s.port, keyType, s.hostPubs[keyType])
				if string(data) != want {
					t.Fatalf("known_hosts = %q, want %q", data, want)
				}
			})
		}
	}
}

func TestSSHDCiphers(t *testing.T) {
	s := startSSHD(t)
	for _, ci := range cipherAlgos {
		t.Run(ci, func(t *testing.T) {
			saved := cipherAlgos
			cipherAlgos = []string{ci}
			defer func() { cipherAlgos = saved }()
			c := dial(t, s.config(t, "ed25519"))
			roundTrip(t, c, echoServer(t), 1<<20)
		})
	}
}

func TestSSHDHostKeyChecks(t *testing.T) {
	s := startSSHD(t)
	cfg := s.config(t, "ed25519")
	cfg.HostKeyPolicy = PolicyYes
	if _, err := Dial(context.Background(), cfg); !errors.Is(err, ErrHostKeyUnknown) {
		t.Fatalf("strict, unknown host: %v", err)
	}
	cfg.HostKeyPolicy = PolicyAcceptNew
	dial(t, cfg).Close()
	cfg.HostKeyPolicy = PolicyYes
	dial(t, cfg).Close()

	// Replace the recorded key with a different one of the same type.
	other := filepath.Join(t.TempDir(), "other")
	keygen(t, "ed25519", other)
	pub, _ := os.ReadFile(other + ".pub")
	line := fmt.Sprintf("[127.0.0.1]:%d %s\n", s.port, strings.Join(strings.Fields(string(pub))[:2], " "))
	os.WriteFile(cfg.KnownHostsFile, []byte(line), 0o600)
	for _, p := range []string{PolicyYes, PolicyAcceptNew} {
		cfg.HostKeyPolicy = p
		if _, err := Dial(context.Background(), cfg); !errors.Is(err, ErrHostKeyChanged) {
			t.Fatalf("%s, changed key: %v", p, err)
		}
	}
}

func TestSSHDWrongKeyRefused(t *testing.T) {
	s := startSSHD(t)
	cfg := s.config(t, "ed25519")
	other := filepath.Join(t.TempDir(), "other")
	keygen(t, "ed25519", other)
	data, _ := os.ReadFile(other)
	cfg.Signer, _ = ParsePrivateKey(data)
	_, err := Dial(context.Background(), cfg)
	var ae *AuthError
	if !errors.As(err, &ae) || !contains(ae.Methods, "publickey") {
		t.Fatalf("got %v", err)
	}
}

// roundTrip sends n random bytes through an echo channel and checks
// they come back intact.
func roundTrip(t *testing.T, c *Client, echo string, n int) {
	t.Helper()
	ch, err := c.DialTCP(context.Background(), echo)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer ch.Close()
	data := make([]byte, n)
	rand.Read(data)
	errc := make(chan error, 1)
	go func() {
		_, err := ch.Write(data)
		if err == nil {
			err = ch.(interface{ CloseWrite() error }).CloseWrite()
		}
		errc <- err
	}()
	got, err := io.ReadAll(ch)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("echo returned %d bytes, %x..., want %d bytes", len(got), sha256.Sum256(got), n)
	}
}

func TestSSHDChannelEcho(t *testing.T) {
	s := startSSHD(t)
	c := dial(t, s.config(t, "ed25519"))
	echo := echoServer(t)
	for _, n := range []int{0, 1, 32 * 1024, 32*1024 + 1, 8 << 20} {
		roundTrip(t, c, echo, n)
	}
}

func TestSSHDManyChannels(t *testing.T) {
	s := startSSHD(t)
	c := dial(t, s.config(t, "ed25519"))
	echo := echoServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			roundTrip(t, c, echo, 256*1024)
		}()
	}
	wg.Wait()
	c.mu.Lock()
	left := len(c.chans)
	c.mu.Unlock()
	// The server's CLOSE for the last channels may still be in flight.
	deadline := time.Now().Add(5 * time.Second)
	for left > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		c.mu.Lock()
		left = len(c.chans)
		c.mu.Unlock()
	}
	if left != 0 {
		t.Fatalf("%d channels still registered", left)
	}
}

func TestSSHDOpenFailure(t *testing.T) {
	s := startSSHD(t)
	c := dial(t, s.config(t, "ed25519"))
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	_, err := c.DialTCP(context.Background(), addr)
	var oe *OpenError
	if !errors.As(err, &oe) || oe.Reason != OpenConnectFailed {
		t.Fatalf("got %v", err)
	}
	// The connection is still usable.
	roundTrip(t, c, echoServer(t), 1000)
}

func TestSSHDForwardingDisabled(t *testing.T) {
	s := startSSHD(t, "DisableForwarding yes")
	c := dial(t, s.config(t, "ed25519"))
	_, err := c.DialTCP(context.Background(), echoServer(t))
	var oe *OpenError
	if !errors.As(err, &oe) || oe.Reason != OpenAdministrativelyProhibited {
		t.Fatalf("got %v", err)
	}
}

func TestSSHDServerRekey(t *testing.T) {
	// sshd rekeys every 1 MB in each direction.
	s := startSSHD(t, "RekeyLimit 1M")
	c := dial(t, s.config(t, "ed25519"))
	echo := echoServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			roundTrip(t, c, echo, 6<<20)
		}()
	}
	wg.Wait()
	if n := c.kexCount.Load(); n < 5 {
		t.Fatalf("%d key exchanges for 24 MB at RekeyLimit 1M", n)
	}
}

func TestSSHDClientRekey(t *testing.T) {
	s := startSSHD(t)
	cfg := s.config(t, "ed25519")
	cfg.RekeyBytes = 512 * 1024
	c := dial(t, cfg)
	first := c.lastKex.Load()
	roundTrip(t, c, echoServer(t), 8<<20)
	if c.lastKex.Load() == first {
		t.Fatal("no rekey happened")
	}
}

func TestSSHDKeepAlive(t *testing.T) {
	s := startSSHD(t)
	cfg := s.config(t, "ed25519")
	cfg.KeepAliveInterval = 50 * time.Millisecond
	c := dial(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := c.SendKeepAlive(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("keepalive reply after %v", time.Since(start))
	time.Sleep(300 * time.Millisecond)
	select {
	case <-c.Done():
		t.Fatalf("connection ended: %v", c.Err())
	default:
	}
}

// freezeProxy relays TCP to target until frozen; after that it keeps
// both sockets open but forwards nothing, like a dead network path.
type freezeProxy struct {
	addr   string
	mu     sync.Mutex
	frozen bool
}

func newFreezeProxy(t *testing.T, target string) *freezeProxy {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p := &freezeProxy{addr: l.Addr().String()}
	go func() {
		for {
			a, err := l.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", target)
			if err != nil {
				a.Close()
				continue
			}
			t.Cleanup(func() { a.Close(); b.Close() })
			go p.pipe(a, b)
			go p.pipe(b, a)
		}
	}()
	return p
}

func (p *freezeProxy) pipe(dst, src net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if err != nil {
			return
		}
		p.mu.Lock()
		frozen := p.frozen
		p.mu.Unlock()
		if frozen {
			continue // drop it
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			return
		}
	}
}

func (p *freezeProxy) freeze() {
	p.mu.Lock()
	p.frozen = true
	p.mu.Unlock()
}

func TestSSHDDeadPath(t *testing.T) {
	s := startSSHD(t)
	px := newFreezeProxy(t, "127.0.0.1:"+strconv.Itoa(s.port))
	cfg := s.config(t, "ed25519")
	_, portStr, _ := net.SplitHostPort(px.addr)
	cfg.Port, _ = strconv.Atoi(portStr)
	// Record the host key under the proxy's port.
	cfg.KnownHostsFile = filepath.Join(t.TempDir(), "kh")
	cfg.KeepAliveInterval = 100 * time.Millisecond
	cfg.KeepAliveCountMax = 2
	c := dial(t, cfg)
	ch, err := c.DialTCP(context.Background(), echoServer(t))
	if err != nil {
		t.Fatal(err)
	}
	px.freeze()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("client did not notice the dead path")
	}
	if !errors.Is(c.Err(), ErrKeepAliveTimeout) {
		t.Errorf("Err = %v, want keepalive timeout", c.Err())
	}
	if _, err := ch.Read(make([]byte, 10)); err == nil {
		t.Fatal("read on a dead connection succeeded")
	}
	if _, err := c.DialTCP(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("DialTCP on a dead connection succeeded")
	}
}

func TestSSHDDialCancel(t *testing.T) {
	// A listener that accepts but never speaks SSH.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	k := filepath.Join(t.TempDir(), "k")
	keygen(t, "ed25519", k)
	data, _ := os.ReadFile(k)
	sg, _ := ParsePrivateKey(data)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Dial(ctx, Config{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "x", Signer: sg,
		KnownHostsFile: filepath.Join(t.TempDir(), "kh")})
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("Dial returned %v after %v", err, time.Since(start))
	}
}

func TestSSHDChannelDeadline(t *testing.T) {
	s := startSSHD(t)
	c := dial(t, s.config(t, "ed25519"))
	ch, err := c.DialTCP(context.Background(), echoServer(t))
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	ch.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := ch.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	// Clearing the deadline makes the channel usable again.
	ch.SetReadDeadline(time.Time{})
	ch.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(ch, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("read %q, %v", buf, err)
	}
}

func TestSSHDWindowGrows(t *testing.T) {
	s := startSSHD(t)
	cfg := s.config(t, "ed25519")
	cfg.InitialWindow = 64 * 1024
	cfg.MaxWindow = 1 << 20
	c := dial(t, cfg)
	// Loopback RTT is tiny, so force the "window-limited" verdict.
	c.rttNanos.Store(int64(time.Second))
	ch, err := c.DialTCP(context.Background(), echoServer(t))
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	go func() {
		ch.Write(make([]byte, 4<<20))
	}()
	io.ReadFull(ch, make([]byte, 4<<20))
	cc := ch.(*channel)
	cc.mu.Lock()
	ws := cc.windowSize
	cc.mu.Unlock()
	if ws != cfg.MaxWindow {
		t.Fatalf("window %d, want it grown to %d", ws, cfg.MaxWindow)
	}
}

func TestSSHDWindowBudgetShared(t *testing.T) {
	s := startSSHD(t)
	cfg := s.config(t, "ed25519")
	cfg.InitialWindow = 64 * 1024
	cfg.MaxWindow = 1 << 20
	c := dial(t, cfg)
	c.rttNanos.Store(int64(time.Second)) // every channel looks window-limited
	echo := echoServer(t)
	var peak int64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-stop:
				return
			default:
			}
			c.budgetMu.Lock()
			if c.windowTotal > peak {
				peak = c.windowTotal
			}
			c.budgetMu.Unlock()
			time.Sleep(time.Millisecond)
		}
	}()
	var wg sync.WaitGroup
	const n = 4
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			roundTrip(t, c, echo, 4<<20)
		}()
	}
	wg.Wait()
	close(stop)
	<-sampled
	// Initial windows may exceed the budget; growth may not.
	if limit := int64(cfg.MaxWindow) + n*int64(cfg.InitialWindow); peak > limit {
		t.Fatalf("window total peaked at %d, budget %d (+ %d initial)", peak, cfg.MaxWindow, n*cfg.InitialWindow)
	}
	t.Logf("peak window total %dK of a %dK budget", peak>>10, cfg.MaxWindow>>10)
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.budgetMu.Lock()
		total := c.windowTotal
		c.budgetMu.Unlock()
		if total == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("window total %d after all channels closed", total)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func findSFTPServer(t *testing.T) string {
	for _, p := range []string{"/usr/lib/openssh/sftp-server", "/usr/libexec/sftp-server", "/usr/lib/ssh/sftp-server", "/usr/libexec/openssh/sftp-server"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("no sftp-server found")
	return ""
}

// TestSSHDSubsystem starts sftp on a session channel and exchanges the
// SFTP version handshake; closing it returns the channel's budget.
func TestSSHDSubsystem(t *testing.T) {
	s := startSSHD(t, "Subsystem sftp "+findSFTPServer(t))
	c := dial(t, s.config(t, "ed25519"))
	ch, err := c.Subsystem(context.Background(), "sftp")
	if err != nil {
		t.Fatalf("Subsystem: %v", err)
	}
	// SSH_FXP_INIT, version 3.
	if _, err := ch.Write([]byte{0, 0, 0, 5, 1, 0, 0, 0, 3}); err != nil {
		t.Fatal(err)
	}
	ch.SetReadDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 9)
	if _, err := io.ReadFull(ch, head); err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	if head[4] != 2 || head[8] != 3 {
		t.Fatalf("not an SFTP v3 VERSION reply: % x", head)
	}
	ch.Close()
	waitUntil(t, 5*time.Second, func() bool { n, w := c.Stats(); return n == 0 && w == 0 })
	if n, w := c.Stats(); n != 0 || w != 0 {
		t.Fatalf("after close: %d channels, %d window bytes held", n, w)
	}
	// The connection is still usable.
	ch2, err := c.Subsystem(context.Background(), "sftp")
	if err != nil {
		t.Fatalf("second Subsystem: %v", err)
	}
	ch2.Close()
}

func TestSSHDSubsystemRefused(t *testing.T) {
	s := startSSHD(t) // no Subsystem line: sftp is off
	c := dial(t, s.config(t, "ed25519"))
	_, err := c.Subsystem(context.Background(), "sftp")
	if !errors.Is(err, ErrSubsystemRefused) {
		t.Fatalf("got %v, want ErrSubsystemRefused", err)
	}
	waitUntil(t, 5*time.Second, func() bool { n, _ := c.Stats(); return n == 0 })
	if n, _ := c.Stats(); n != 0 {
		t.Fatalf("%d channels left open", n)
	}
	// A refused subsystem leaves the connection working.
	ch, err := c.DialTCP(context.Background(), echoServer(t))
	if err != nil {
		t.Fatal(err)
	}
	ch.Close()
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
}
