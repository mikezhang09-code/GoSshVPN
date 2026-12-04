// Package pool manages a pool of OpenSSH -D (dynamic SOCKS5) tunnels.
//
// Each tunnel is one `ssh -N -D 127.0.0.1:<port> user@host` child process.
// The pool supervises the processes (restart with backoff), health-checks
// each tunnel by dialing through it, and dials outbound connections through
// the least-loaded healthy tunnel.
package pool

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/log"
)

// Pool is a set of supervised SSH tunnels to one host.
type Pool struct {
	cfg     config.SSHConfig
	log     *log.Logger
	tunnels []*tunnel
	stopCh  chan struct{}
	wg      sync.WaitGroup
	stopped int32
}

type tunnel struct {
	id        int
	socksAddr string
	mu        sync.Mutex
	cmd       *exec.Cmd
	stderr    lockedBuffer
	healthy   int32 // 1 = healthy, 0 = not
	inflight  int32
}

// lockedBuffer is a bytes.Buffer safe for concurrent use.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.b.String()
	if len(s) > 500 {
		s = s[len(s)-500:]
	}
	return s
}

func (w *lockedBuffer) Reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b.Reset()
}

// New returns a Pool that is not yet started.
func New(cfg config.SSHConfig, logger *log.Logger) *Pool {
	return &Pool{cfg: cfg, log: logger, stopCh: make(chan struct{})}
}

// Start allocates a local SOCKS port per tunnel and starts supervision.
func (p *Pool) Start() error {
	for i := 0; i < p.cfg.PoolSize; i++ {
		port, err := freePort()
		if err != nil {
			return err
		}
		t := &tunnel{id: i, socksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
		p.tunnels = append(p.tunnels, t)
		p.wg.Add(1)
		go p.supervise(t)
	}
	p.wg.Add(1)
	go p.healthLoop()
	return nil
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (p *Pool) isStopped() bool { return atomic.LoadInt32(&p.stopped) == 1 }

// Stop terminates all tunnels and waits for the supervisors to exit.
func (p *Pool) Stop() {
	if !atomic.CompareAndSwapInt32(&p.stopped, 0, 1) {
		return
	}
	close(p.stopCh)
	for _, t := range p.tunnels {
		t.mu.Lock()
		if t.cmd != nil && t.cmd.Process != nil {
			_ = t.cmd.Process.Signal(syscall.SIGTERM)
		}
		t.mu.Unlock()
	}
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		for _, t := range p.tunnels {
			t.mu.Lock()
			if t.cmd != nil && t.cmd.Process != nil {
				_ = t.cmd.Process.Kill()
			}
			t.mu.Unlock()
		}
		<-done
	}
}

// supervise runs one tunnel, restarting it with backoff until the pool stops.
func (p *Pool) supervise(t *tunnel) {
	defer p.wg.Done()
	backoff := time.Second
	for !p.isStopped() {
		waitCh, err := p.launch(t)
		if err != nil {
			p.log.Error("tunnel launch failed", "tunnel", t.id, "err", err)
		} else {
			p.log.Info("tunnel up", "tunnel", t.id, "socks", t.socksAddr)
			err := <-waitCh
			atomic.StoreInt32(&t.healthy, 0)
			if p.isStopped() {
				return
			}
			p.log.Warn("tunnel exited", "tunnel", t.id, "err", err, "stderr", t.stderr.String())
		}
		select {
		case <-p.stopCh:
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

// launch starts one ssh process and waits until its SOCKS listener accepts
// connections (or the process exits early). It returns a channel that
// delivers the process exit error.
func (p *Pool) launch(t *tunnel) (chan error, error) {
	args := []string{
		"-N",
		"-D", t.socksAddr,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "IdentitiesOnly=yes",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ConnectTimeout=15",
		"-o", fmt.Sprintf("ServerAliveInterval=%d", p.cfg.ServerAliveInterval),
		"-o", fmt.Sprintf("ServerAliveCountMax=%d", p.cfg.ServerAliveCountMax),
		"-i", p.cfg.KeyFile,
		"-p", strconv.Itoa(p.cfg.Port),
		fmt.Sprintf("%s@%s", p.cfg.User, p.cfg.Host),
	}
	cmd := exec.Command("ssh", args...)
	t.mu.Lock()
	t.stderr.Reset()
	cmd.Stderr = &t.stderr
	t.cmd = cmd
	t.mu.Unlock()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-waitCh:
			return nil, fmt.Errorf("ssh exited early: %v (stderr: %s)", err, t.stderr.String())
		case <-p.stopCh:
			return nil, fmt.Errorf("stopping")
		default:
		}
		c, err := net.DialTimeout("tcp", t.socksAddr, time.Second)
		if err == nil {
			c.Close()
			return waitCh, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil, fmt.Errorf("tunnel %d: SOCKS listener %s did not come up in 20s", t.id, t.socksAddr)
}

// healthLoop probes every tunnel on a schedule.
func (p *Pool) healthLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	p.checkAll()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.checkAll()
		}
	}
}

func (p *Pool) checkAll() {
	for _, t := range p.tunnels {
		healthy := p.probe(t)
		was := atomic.LoadInt32(&t.healthy) == 1
		if healthy != was {
			if healthy {
				atomic.StoreInt32(&t.healthy, 1)
				p.log.Info("tunnel healthy", "tunnel", t.id)
			} else {
				atomic.StoreInt32(&t.healthy, 0)
				p.log.Warn("tunnel unhealthy", "tunnel", t.id)
			}
		}
	}
}

// probe dials a well-known address through the tunnel's SOCKS listener.
func (p *Pool) probe(t *tunnel) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := socks5Dial(ctx, t.socksAddr, "1.1.1.1:443")
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// HealthyCount returns the number of tunnels currently marked healthy.
func (p *Pool) HealthyCount() int {
	n := 0
	for _, t := range p.tunnels {
		if atomic.LoadInt32(&t.healthy) == 1 {
			n++
		}
	}
	return n
}

// WaitHealthy blocks until at least one tunnel is healthy or the timeout
// expires, and reports whether a healthy tunnel was seen.
func (p *Pool) WaitHealthy(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if p.HealthyCount() > 0 {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// orderedTunnels returns tunnels sorted healthy-first, least-loaded first.
func (p *Pool) orderedTunnels() []*tunnel {
	out := make([]*tunnel, len(p.tunnels))
	copy(out, p.tunnels)
	sort.Slice(out, func(i, j int) bool {
		hi := atomic.LoadInt32(&out[i].healthy) == 1
		hj := atomic.LoadInt32(&out[j].healthy) == 1
		if hi != hj {
			return hi
		}
		return atomic.LoadInt32(&out[i].inflight) < atomic.LoadInt32(&out[j].inflight)
	})
	return out
}

// DialContext dials address (host:port) through the least-loaded healthy
// tunnel, falling back to any tunnel. The returned connection counts
// against the tunnel's in-flight total until closed.
func (p *Pool) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	var lastErr error
	for _, t := range p.orderedTunnels() {
		c, err := p.dialVia(t, ctx, address)
		if err == nil {
			return c, nil
		}
		lastErr = err
		atomic.StoreInt32(&t.healthy, 0)
		p.log.Debug("dial via tunnel failed", "tunnel", t.id, "target", address, "err", err)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no SSH tunnels available")
	}
	return nil, lastErr
}

func (p *Pool) dialVia(t *tunnel, ctx context.Context, address string) (net.Conn, error) {
	c, err := socks5Dial(ctx, t.socksAddr, address)
	if err != nil {
		return nil, err
	}
	atomic.AddInt32(&t.inflight, 1)
	return &countedConn{Conn: c, t: t}, nil
}

// countedConn decrements its tunnel's in-flight count on first Close.
type countedConn struct {
	net.Conn
	t    *tunnel
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { atomic.AddInt32(&c.t.inflight, -1) })
	return c.Conn.Close()
}

// CloseWrite delegates to the underlying connection when supported.
func (c *countedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// socks5Dial opens a TCP connection to a SOCKS5 proxy and asks it to
// CONNECT to target. It is a minimal SOCKS5 client (no-auth only).
func socks5Dial(ctx context.Context, proxyAddr, target string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fail := func(err error) (net.Conn, error) {
		c.Close()
		return nil, err
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fail(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return fail(err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		return fail(fmt.Errorf("socks5: no acceptable auth method"))
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fail(err)
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fail(fmt.Errorf("socks5: hostname too long"))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return fail(err)
	}
	if hdr[0] != 0x05 {
		return fail(fmt.Errorf("socks5: bad reply version %d", hdr[0]))
	}
	if hdr[1] != 0x00 {
		return fail(fmt.Errorf("socks5: connect failed, rep=%d", hdr[1]))
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil {
			return fail(err)
		}
		skip = int(b[0]) + 2
	default:
		return fail(fmt.Errorf("socks5: bad address type %d", hdr[3]))
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip)); err != nil {
		return fail(err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}
