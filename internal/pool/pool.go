// Package pool manages a pool of SSH tunnels to one host.
//
// With the default OpenSSH engine each tunnel is one
// `ssh -N -D 127.0.0.1:<port> user@host` child process; with the native
// engine (ssh.engine "native", see native.go) it is one connection of
// the built-in client. The pool supervises the workers (restart with
// backoff), health-checks each tunnel by dialing through it, and dials
// outbound connections through the least-loaded healthy tunnel.
package pool

import (
	"bytes"
	"context"
	"errors"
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
	"sshvpn/internal/sshnative"
)

// listenerTimeout bounds how long launch waits for the ssh SOCKS
// listener to accept connections. A variable (not a constant) so
// tests can shorten it; production value is 20s.
var listenerTimeout = 20 * time.Second

// killGrace is how long killChild waits for SIGTERM to take effect
// before escalating to SIGKILL.
const killGrace = 2 * time.Second

// errRelaunchedDuringDial marks a dial that completed against a
// worker which relaunched while the dial was in flight. The
// connection belongs to the old generation, so the error says
// nothing about the new worker and must not mark it unhealthy —
// the same generation rule as checkOne's stale-probe ignore.
var errRelaunchedDuringDial = errors.New("relaunched during dial")

// sshSysProcAttr is the process setup for every ssh child:
//
//   - Setpgid puts the child in its own process group, so graceful
//     stop can signal the whole group (signalChildGroup) instead of
//     just the ssh process — any helper ssh spawns dies with it.
//   - Pdeathsig SIGKILL makes the kernel kill the child the moment
//     its parent (sshvpn) dies, even on SIGKILL/crash, so no
//     orphaned ssh -D is left holding the SOCKS port.
//
// Go's forkExec applies Pdeathsig in the child after fork and before
// exec, and self-signals if the parent already died in between, so
// no LockOSThread launcher helper is needed for the fork→prctl race
// (Go 1.25 syscall/exec_linux.go). The setting survives exec (ssh is
// not setuid), and a plain `ssh -N -D` spawns no children of its
// own, so the direct child is the one that needs it.
func sshSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}

// signalChildGroup signals the ssh child's process group. The child
// is its own group leader (Setpgid in launch), so -pid reaches the
// child and anything it spawned. A missing group (already gone)
// fails harmlessly with ESRCH and is ignored.
func signalChildGroup(cmd *exec.Cmd, sig syscall.Signal) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, sig)
}

// Pool is a set of supervised SSH tunnels to one host.
type Pool struct {
	cfg     config.SSHConfig
	log     *log.Logger
	tunnels []*tunnel
	stopCh  chan struct{}
	// disconnects counts established tunnels lost since Start: one
	// per tunnel that had come up and then exited (the supervisor
	// relaunches it right after). A launch that never came up is
	// not a disconnect — it is logged as a launch failure and does
	// not count here. Published to `sshvpn status` via the run
	// state file (Sprint D, D3 observability).
	disconnects atomic.Uint64
	// nudgeCh is a broadcast channel: Nudge closes the current
	// channel and replaces it, so every waiter (all supervisors
	// plus the health loop) wakes instead of just one consumer
	// of a shared buffered channel. Guarded by nudgeMu, along
	// with nudges, a generation count: a Nudge that lands while
	// the health loop is mid-probe closes a channel it is not
	// selecting on, so the count is how the loop notices it
	// afterwards instead of waiting for the next tick.
	nudgeMu sync.Mutex
	nudgeCh chan struct{}
	nudges  uint64
	// localFault is 1 while the network watcher reports a
	// local-path fault (physical link down, or the managed
	// exception route missing — the kernel flushes it when the
	// link goes down). Set by the TUN-mode watcher callback via
	// SetLocalFault; supervise consults it when classifying a
	// tunnel death (see classifyFailure).
	localFault int32
	wg         sync.WaitGroup
	stopped    int32
}

// TunnelStatus is a point-in-time snapshot of one SSH tunnel worker.
type TunnelStatus struct {
	ID         int    `json:"id"`
	SocksAddr  string `json:"socks_addr"` // empty with the native engine
	Engine     string `json:"engine"`     // "openssh" or "native"
	Healthy    bool   `json:"healthy"`
	Inflight   int32  `json:"inflight"`
	RTTMs      int64  `json:"rtt_ms"`
	Generation uint64 `json:"generation"`
}

type tunnel struct {
	id        int
	socksAddr string
	mu        sync.Mutex
	cmd       *exec.Cmd
	client    *sshnative.Client // native engine: the current connection
	stderr    lockedBuffer
	healthy   int32 // 1 = healthy, 0 = not
	rttMs     int64 // EWMA probe latency in ms (0 = not measured yet)
	// genMu serialises every step that touches gen and inflight
	// together (Grok 6): the generation bump + in-flight reset in
	// launch, the generation check + increment in dialVia, the
	// generation check + decrement in countedConn.Close, and the
	// generation check + health store in checkOne (Grok 14).
	// Both fields are plain values guarded by genMu and are never
	// touched outside it, so -race catches any stray access.
	// (healthy is a separate atomic: it is not paired with gen,
	// only the store is gated on gen.)
	genMu    sync.Mutex
	inflight int32
	gen      uint64 // worker generation, incremented on each launch
}

// loadGen returns the current generation.
func (t *tunnel) loadGen() uint64 {
	t.genMu.Lock()
	defer t.genMu.Unlock()
	return t.gen
}

// loadInflight returns the current in-flight count.
func (t *tunnel) loadInflight() int32 {
	t.genMu.Lock()
	defer t.genMu.Unlock()
	return t.inflight
}

// nextGeneration starts a new worker generation: bump gen and reset
// the in-flight count as one step, so a reset can never land
// between another goroutine's generation check and its increment
// (or decrement) and strand a +1 — or a -1 — on the new worker.
func (t *tunnel) nextGeneration() {
	t.genMu.Lock()
	defer t.genMu.Unlock()
	t.gen++
	t.inflight = 0
}

// addInflight counts one more in-flight connection, but only if the
// tunnel is still at gen: a dial that completed against a worker
// which relaunched mid-dial belongs to the old generation and must
// not count against the new one.
func (t *tunnel) addInflight(gen uint64) bool {
	t.genMu.Lock()
	defer t.genMu.Unlock()
	if t.gen != gen {
		return false
	}
	t.inflight++
	return true
}

// dropInflight releases one in-flight connection, but only if the
// tunnel is still the generation that opened it: a relaunch resets
// the count, so a stale close must not drive it negative.
func (t *tunnel) dropInflight(gen uint64) {
	t.genMu.Lock()
	defer t.genMu.Unlock()
	if t.gen == gen {
		t.inflight--
	}
}

// setHealthyIfGen stores the health flag, but only if the tunnel is
// still at gen. The generation re-read and the store are one step
// under genMu, so a relaunch cannot slip between them and let a
// stale probe mark the new worker (Grok 14).
func (t *tunnel) setHealthyIfGen(gen uint64, healthy bool) bool {
	t.genMu.Lock()
	defer t.genMu.Unlock()
	if t.gen != gen {
		return false
	}
	if healthy {
		atomic.StoreInt32(&t.healthy, 1)
	} else {
		atomic.StoreInt32(&t.healthy, 0)
	}
	return true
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
	return &Pool{cfg: cfg, log: logger, stopCh: make(chan struct{}), nudgeCh: make(chan struct{})}
}

// Nudge wakes the supervisors and the health loop for an immediate
// retry/check, e.g. after the network changed. It never blocks and
// is safe to call concurrently and repeatedly: closing the current
// broadcast channel wakes every waiter at once, and the replacement
// channel is fresh for the next round of waiters.
func (p *Pool) Nudge() {
	p.nudgeMu.Lock()
	ch := p.nudgeCh
	p.nudgeCh = make(chan struct{})
	p.nudges++
	p.nudgeMu.Unlock()
	close(ch)
}

// nudgeCount returns how many Nudges have happened so far.
func (p *Pool) nudgeCount() uint64 {
	p.nudgeMu.Lock()
	defer p.nudgeMu.Unlock()
	return p.nudges
}

// SetLocalFault records whether the network watcher currently
// sees a local-path fault (link down / exception route missing).
// The flag is only ever set by the TUN-mode watcher callback,
// which fires on every tick while the route is missing, so it
// tracks the fault episode: true through the down window, false
// again once a rebuild restores the route.
func (p *Pool) SetLocalFault(down bool) {
	var v int32
	if down {
		v = 1
	}
	atomic.StoreInt32(&p.localFault, v)
}

// classifyFailure classifies a tunnel launch failure or exit
// (Sprint D, D4-c). While the watcher reports a local-path fault,
// every failure is local: ssh cannot tell a reset caused by local
// link loss from a reset caused by the remote end — both surface
// as "Connection reset by peer" or "Connection timed out", which
// read remote from the error text alone — but when the local link
// is down the death is local by construction, and it must get the
// flat local retry (and be logged as local), not the exponential
// remote backoff. With no local fault in effect the classification
// is purely textual, as before.
func (p *Pool) classifyFailure(err error, stderr string) FailClass {
	if atomic.LoadInt32(&p.localFault) == 1 {
		return FailLocal
	}
	return ClassifyDialError(err, stderr)
}

// nudgeChan returns the current broadcast channel. Callers must
// re-read it on every wait: a Nudge closes the channel they hold,
// so a stale channel still wakes them, and the next wait picks up
// the replacement.
func (p *Pool) nudgeChan() chan struct{} {
	p.nudgeMu.Lock()
	defer p.nudgeMu.Unlock()
	return p.nudgeCh
}

// Start allocates a local SOCKS port per tunnel and starts supervision.
func (p *Pool) Start() error {
	for i := 0; i < p.cfg.PoolSize; i++ {
		t := &tunnel{id: i}
		if !p.native() {
			port, err := freePort()
			if err != nil {
				return err
			}
			t.socksAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		}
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
		t.closeNativeLocked()
		if t.cmd != nil && t.cmd.Process != nil {
			// Group signal: the child is its own group leader
			// (Setpgid in launch), so this also reaches any
			// helper the ssh process spawned.
			signalChildGroup(t.cmd, syscall.SIGTERM)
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
				signalChildGroup(t.cmd, syscall.SIGKILL)
			}
			t.mu.Unlock()
		}
		<-done
	}
}

// supervise runs one tunnel, restarting it until the pool stops.
// Retry policy (Swift Sprint 6, N4): a local failure — the network
// just changed, the address is gone — retries on a flat 2s cadence
// for 20s, because the route rebuild that fixes it lands ~1s after
// the change settles; a remote failure uses exponential backoff
// (1s doubling to 30s). A successful launch resets the backoff, so a
// tunnel that ran fine and then died retries fast instead of
// inheriting a 30s sleep from an old failure.
func (p *Pool) supervise(t *tunnel) {
	defer p.wg.Done()
	backoff := time.Second
	var localUntil time.Time
	for !p.isStopped() {
		// Sample the Nudge count before launch (Grok 7): a
		// Nudge that lands while launch is in progress closes
		// a channel nobody is selecting on yet, so the select
		// below would read the replacement channel and miss
		// it. The count is how the retry below notices it.
		nudgesBefore := p.nudgeCount()
		waitCh, err := p.launch(t)
		var delay time.Duration
		if err != nil {
			class := p.classifyFailure(err, t.stderr.String())
			p.log.Error("tunnel launch failed", "tunnel", t.id, "class", string(class), "err", err)
			delay = p.retryDelay(class, &backoff, &localUntil)
			// The network changed while ssh was starting, so
			// the backoff this failure earned is already stale:
			// retry at once instead of waiting it out. This
			// only zeroes this one retry — a later failure
			// with no new Nudge takes the normal delay, and
			// the backoff state above still advanced.
			if p.nudgeCount() != nudgesBefore {
				delay = 0
			}
		} else {
			if p.native() {
				p.log.Info("tunnel up", "tunnel", t.id, "engine", config.EngineNative)
			} else {
				p.log.Info("tunnel up", "tunnel", t.id, "socks", t.socksAddr)
			}
			backoff = time.Second
			localUntil = time.Time{}
			// Probe now instead of waiting up to 10s for the next
			// health tick: the first checkAll at startup usually
			// runs before any launch finishes.
			p.Nudge()
			err := <-waitCh
			atomic.StoreInt32(&t.healthy, 0)
			if p.isStopped() {
				return
			}
			// An established tunnel died: count the disconnect
			// (the relaunch follows below). A launch that never
			// came up takes the error branch above instead, so it
			// is not counted here.
			p.disconnects.Add(1)
			class := p.classifyFailure(err, t.stderr.String())
			p.log.Warn("tunnel exited", "tunnel", t.id, "class", string(class), "err", err, "stderr", t.stderr.String(), "disconnects", p.disconnects.Load())
			delay = p.retryDelay(class, &backoff, &localUntil)
		}
		select {
		case <-p.stopCh:
			return
		case <-p.nudgeChan():
			// Network change (or a manual nudge): retry now.
		case <-time.After(delay):
		}
	}
}

// retryDelay picks the sleep before the next launch attempt for a
// failure of the given class, advancing the backoff state. Local
// failures get a flat 2s retry while inside the 20s local window;
// everything else gets the exponential backoff.
func (p *Pool) retryDelay(class FailClass, backoff *time.Duration, localUntil *time.Time) time.Duration {
	now := time.Now()
	if class == FailLocal {
		if localUntil.IsZero() {
			*localUntil = now.Add(20 * time.Second)
		}
		if now.Before(*localUntil) {
			return 2 * time.Second
		}
		// Local window expired: fall through to backoff, and stop
		// treating further failures as part of this episode.
		*localUntil = time.Time{}
	} else {
		*localUntil = time.Time{}
	}
	d := *backoff
	if *backoff < 30*time.Second {
		*backoff *= 2
		if *backoff > 30*time.Second {
			*backoff = 30 * time.Second
		}
	}
	return d
}

// sshArgs builds the ssh command line for one tunnel. Split out from
// launch so the host-key policy (and the rest of the invocation) is
// unit-testable without spawning ssh.
//
//   - -F /dev/null: ~/.ssh/config must not inject a conflicting
//     ProxyCommand or ControlMaster. The setup relies on nothing
//     from it — key (-i) and host-key policy are explicit below,
//     and known_hosts keeps its default (~/.ssh/known_hosts).
//   - StrictHostKeyChecking comes from cfg: "accept-new" (default)
//     trusts a host key on first sight and pins it afterwards;
//     "yes" is strict against pre-seeded known_hosts — a host whose
//     key is not already there fails to start.
func (p *Pool) sshArgs(t *tunnel) []string {
	return []string{
		"-F", "/dev/null",
		"-N",
		"-D", t.socksAddr,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=" + p.cfg.StrictHostKeyCheckingMode(),
		"-o", "IdentitiesOnly=yes",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "Compression=no",
		"-o", "TCPKeepAlive=no",
		"-c", "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"-o", "ConnectTimeout=15",
		"-o", fmt.Sprintf("ServerAliveInterval=%d", p.cfg.ServerAliveInterval),
		"-o", fmt.Sprintf("ServerAliveCountMax=%d", p.cfg.ServerAliveCountMax),
		"-i", p.cfg.KeyFile,
		"-p", strconv.Itoa(p.cfg.Port),
		fmt.Sprintf("%s@%s", p.cfg.User, p.cfg.Host),
	}
}

// launch starts one ssh process and waits until its SOCKS listener accepts
// connections (or the process exits early). It returns a channel that
// delivers the process exit error.
//
// Each launch bumps the tunnel's generation and resets its in-flight
// count as one step (nextGeneration): results (probes, dials)
// captured against an older generation must not be applied to the
// new worker (Swift Sprint 2, B1/B3 — a slow probe landing on a
// relaunched worker that reused the port used to mark it dead).
func (p *Pool) launch(t *tunnel) (chan error, error) {
	if p.native() {
		return p.launchNative(t)
	}
	t.nextGeneration()
	args := p.sshArgs(t)
	cmd := exec.Command("ssh", args...)
	// Own process group + parent-death SIGKILL (see sshSysProcAttr):
	// a crash of sshvpn must not leave this ssh -D behind.
	cmd.SysProcAttr = sshSysProcAttr()
	t.mu.Lock()
	t.stderr.Reset()
	cmd.Stderr = &t.stderr
	t.mu.Unlock()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	// Publish t.cmd only after Start succeeds (Sprint D, D4-a):
	// Start writes cmd.Process, and Stop reads t.cmd.Process
	// under t.mu. Publishing before Start let a Stop landing
	// mid-launch race on cmd.Process — the write in Start and
	// the read in Stop had no happens-before edge between them.
	// Publishing after Start means cmd.Process is fully written
	// before any reader can reach it through t.cmd (the publish
	// lock release happens-before Stop's lock acquire). A failed
	// Start leaves t.cmd at its previous (dead) value, which
	// Stop signals harmlessly (ESRCH).
	t.mu.Lock()
	t.cmd = cmd
	t.mu.Unlock()
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	deadline := time.Now().Add(listenerTimeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-waitCh:
			return nil, fmt.Errorf("ssh exited early: %v (stderr: %s)", err, t.stderr.String())
		case <-p.stopCh:
			killChild(cmd, waitCh)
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
	killChild(cmd, waitCh)
	return nil, fmt.Errorf("tunnel %d: SOCKS listener %s did not come up in %s", t.id, t.socksAddr, listenerTimeout)
}

// killChild terminates a still-running ssh child and drains waitCh
// so the process is reaped before the caller returns. SIGTERM
// first (to the whole process group: the child is its own group
// leader, so helpers it spawned die too), SIGKILL after a short
// grace. It never kills a child that already exited: group signals
// on a finished process fail harmlessly with ESRCH, and the
// buffered waitCh already holds its exit error, so the drain
// returns at once. Callers must not use waitCh afterwards — it has
// been consumed here.
func killChild(cmd *exec.Cmd, waitCh chan error) {
	if cmd.Process == nil {
		return
	}
	signalChildGroup(cmd, syscall.SIGTERM)
	select {
	case <-waitCh:
	case <-time.After(killGrace):
		signalChildGroup(cmd, syscall.SIGKILL)
		<-waitCh
	}
}

// healthLoop probes every tunnel on a schedule.
func (p *Pool) healthLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		// Probe until a round completes with no new Nudge: a
		// Nudge that lands mid-round closes a channel this loop
		// is not selecting on, so without the generation check
		// it would be missed and the tunnel would wait for the
		// next tick to be marked healthy.
		for {
			before := p.nudgeCount()
			p.checkAll()
			if p.nudgeCount() == before {
				break
			}
		}
		select {
		case <-p.stopCh:
			return
		case <-p.nudgeChan():
		case <-ticker.C:
		}
	}
}

func (p *Pool) checkAll() {
	// Probes run concurrently: sequential probing costs up to
	// PoolSize * 5s (one probe timeout each) per round. Each
	// goroutine touches only its own tunnel, and health updates
	// are atomic stores guarded by the generation check, so
	// concurrent rounds are safe.
	var wg sync.WaitGroup
	for _, t := range p.tunnels {
		wg.Add(1)
		go func(t *tunnel) {
			defer wg.Done()
			p.checkOne(t)
		}(t)
	}
	wg.Wait()
}

// checkOne probes a single tunnel and applies the result, ignoring
// probes that outlived a relaunch and local-fault probes (which say
// nothing about the tunnel).
func (p *Pool) checkOne(t *tunnel) {
	gen := t.loadGen()
	healthy, class := p.probe(t)
	// A probe that outlived a relaunch belongs to the old worker:
	// ignore it instead of letting it mark the new worker.
	if t.loadGen() != gen {
		p.log.Debug("stale probe result ignored", "tunnel", t.id)
		return
	}
	// A local-fault probe (network changing under us) says
	// nothing about the tunnel: do not mark it unhealthy.
	if !healthy && class == FailLocal {
		p.log.Debug("probe failed with local fault, keeping health", "tunnel", t.id)
		return
	}
	was := atomic.LoadInt32(&t.healthy) == 1
	if healthy != was {
		// Re-read the generation immediately before the store:
		// a relaunch between the probe and this store would
		// otherwise let a stale result mark the new worker.
		// setHealthyIfGen makes the re-read and the store one
		// step, so no relaunch can slip between them.
		if !t.setHealthyIfGen(gen, healthy) {
			p.log.Debug("stale probe result ignored", "tunnel", t.id)
			return
		}
		if healthy {
			p.log.Info("tunnel healthy", "tunnel", t.id)
		} else {
			p.log.Warn("tunnel unhealthy", "tunnel", t.id, "class", string(class))
		}
	}
}

// probe dials the configured probe address (ssh.probe_addr,
// default 1.1.1.1:443) through the tunnel's SOCKS listener.
// It returns the result plus the failure class (FailLocal when the
// failure is on this machine, e.g. the SOCKS listener itself is gone).
func (p *Pool) probe(t *tunnel) (bool, FailClass) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	c, err := p.tunnelDial(ctx, t, p.cfg.ProbeAddrOrDefault())
	if err != nil {
		return false, ClassifyDialError(err, "")
	}
	rtt := time.Since(start).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}
	// Smooth probe RTT with an EWMA (alpha = 0.3) so single jitter spikes
	// do not thrash tunnel selection.
	if prev := atomic.LoadInt64(&t.rttMs); prev > 0 {
		rtt = (prev*7 + rtt*3) / 10
	}
	atomic.StoreInt64(&t.rttMs, rtt)
	c.Close()
	return true, ""
}

// Snapshot returns a point-in-time status slice for all tunnels in the pool.
func (p *Pool) Snapshot() []TunnelStatus {
	out := make([]TunnelStatus, 0, len(p.tunnels))
	for _, t := range p.tunnels {
		t.genMu.Lock()
		inf := t.inflight
		gen := t.gen
		t.genMu.Unlock()
		out = append(out, TunnelStatus{
			ID:         t.id,
			SocksAddr:  t.socksAddr,
			Engine:     p.cfg.EngineOrDefault(),
			Healthy:    atomic.LoadInt32(&t.healthy) == 1,
			Inflight:   inf,
			RTTMs:      atomic.LoadInt64(&t.rttMs),
			Generation: gen,
		})
	}
	return out
}

// Disconnects returns how many established tunnels have been lost
// (and relaunched) since Start. See the disconnects field.
func (p *Pool) Disconnects() uint64 {
	return p.disconnects.Load()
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

// orderedTunnels returns tunnels sorted healthy-first, then by lowest
// composite score combining active load and smoothed probe latency.
func (p *Pool) orderedTunnels() []*tunnel {
	out := make([]*tunnel, len(p.tunnels))
	copy(out, p.tunnels)
	sort.Slice(out, func(i, j int) bool {
		hi := atomic.LoadInt32(&out[i].healthy) == 1
		hj := atomic.LoadInt32(&out[j].healthy) == 1
		if hi != hj {
			return hi
		}
		si := int64(out[i].loadInflight())*50 + atomic.LoadInt64(&out[i].rttMs)
		sj := int64(out[j].loadInflight())*50 + atomic.LoadInt64(&out[j].rttMs)
		if si != sj {
			return si < sj
		}
		return out[i].loadInflight() < out[j].loadInflight()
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
		class := ClassifyDialError(err, "")
		// Only an unattributed failure marks the tunnel
		// unhealthy. A local fault is this machine's problem, a
		// remote failure (e.g. the SOCKS layer refusing the
		// target, rep=5) is the target's problem, and a dial
		// that outlived a relaunch says nothing about the new
		// worker. Marking on any of those lets one closed
		// target port — or one relaunch — clear the whole
		// pool's health, one tunnel at a time.
		if !errors.Is(err, errRelaunchedDuringDial) && class != FailLocal && class != FailRemote {
			atomic.StoreInt32(&t.healthy, 0)
		}
		p.log.Debug("dial via tunnel failed", "tunnel", t.id, "class", string(class), "target", address, "err", err)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no SSH tunnels available")
	}
	return nil, lastErr
}

func (p *Pool) dialVia(t *tunnel, ctx context.Context, address string) (net.Conn, error) {
	gen := t.loadGen()
	c, err := p.tunnelDial(ctx, t, address)
	if err != nil {
		return nil, err
	}
	// The worker relaunched mid-dial: this connection belongs to the
	// old generation and must not count against the new one. The
	// check and the increment are one step (addInflight), so the
	// increment can never land after a relaunch reset and strand
	// a +1 on the new worker. The sentinel lets DialContext tell
	// this apart from a real failure, so the new worker is not
	// marked unhealthy for it.
	if !t.addInflight(gen) {
		c.Close()
		return nil, fmt.Errorf("tunnel %d %w", t.id, errRelaunchedDuringDial)
	}
	return &countedConn{Conn: c, t: t, gen: gen}, nil
}

// countedConn decrements its tunnel's in-flight count on first Close,
// but only if the tunnel is still the generation that opened it (a
// relaunch resets the count, so a stale close must not drive it
// negative).
type countedConn struct {
	net.Conn
	t    *tunnel
	gen  uint64
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() {
		c.t.dropInflight(c.gen)
	})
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
//
// The handshake is bounded by the caller's context deadline when it
// is sooner than the 10s cap, and by 10s otherwise; a cancelled
// context aborts the handshake at once instead of waiting out the
// deadline.
func socks5Dial(ctx context.Context, proxyAddr, target string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	handshakeDeadline := time.Now().Add(10 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(handshakeDeadline) {
		handshakeDeadline = dl
	}
	_ = c.SetDeadline(handshakeDeadline)
	// Cancel the handshake promptly: closing the conn unblocks any
	// in-flight Read/Write with an error instead of waiting for the
	// deadline. Stopped (via the deferred call) once the handshake
	// succeeds, so a later cancel cannot close the returned conn.
	// NOTE: stop() returning false means the AfterFunc callback has
	// already started — it does not wait for it — so the success
	// path below checks the return value explicitly instead of
	// relying on the deferred call (Grok 13).
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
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
	// The handshake completed, but the context may have expired at
	// the same moment: if stop() returns false, the AfterFunc
	// callback has already started closing this connection, so
	// handing it out would return a dead conn (and dialVia would
	// count it in-flight). Close it and report the context error
	// instead. stop() returning false implies the context is done,
	// so ctx.Err() is non-nil here. A second stop() from the
	// deferred call above is a harmless no-op.
	if !stop() {
		c.Close()
		return nil, ctx.Err()
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}
