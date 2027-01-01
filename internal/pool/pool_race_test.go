// Tests for the Sprint B B3 pool race fixes (Grok 6, 13, 14).
//
// Each test drives the real interleaving it guards, not a
// single-threaded approximation:
//   - Grok 6: concurrent dials against concurrent relaunches, with
//     the invariant that the in-flight count returns to exactly 0
//     once every connection is closed.
//   - Grok 13: a context cancelled at the exact moment a SOCKS
//     handshake completes, with every returned connection probed
//     for liveness.
//   - Grok 14: a relaunch landing between a probe and its health
//     store, with the invariant that one relaunch during a probe
//     leaves the tunnel unhealthy.
//
// Removing a fix must make its test fail: under -race as a data
// race on the now lock-guarded fields, or as a violated invariant.
package pool

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestInflightGenAtomicDialSide (Grok 6, dial side).
//
// Before the fix, dialVia's generation check and its in-flight
// increment were two separate steps, so a relaunch landing between
// them stranded a +1 on the new worker: the increment counted a
// connection of the old generation, whose later close sees a new
// generation and does not decrement. The test fires exactly one
// relaunch per dial, at the tightest point available — the fake
// proxy calls nextGeneration the moment it writes the CONNECT reply,
// so the relaunch races the client's generation check and increment
// microseconds later. After each dial the connection is closed and
// inflight must be exactly 0: a leaked +1 has no later relaunch to
// wipe it, because the next iteration has not started yet.
// runDialSideRace runs the dial-side race for iterations dials and
// returns the counts. resetDelay is applied by the proxy between
// writing the CONNECT reply and firing the relaunch (see
// setOnReplyDelay): without it the server side systematically beats
// the client's generation check and the race window is never
// entered.
func runDialSideRace(t *testing.T, resetDelay time.Duration, iterations int) (succeeded, relaunched, missedReset, leaked int) {
	t.Helper()
	ln := listenLoopback(t)
	srv := &signalSocksServer{}
	srv.serve(ln)
	srv.setOnReplyDelay(resetDelay)
	p := New(testSSHConfig(), testLogger())
	tun := &tunnel{id: 0, socksAddr: ln.Addr().String()}
	p.tunnels = []*tunnel{tun}
	tun.nextGeneration() // gen 1

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	for i := 0; i < iterations; i++ {
		resetDone := make(chan struct{})
		srv.setOnReply(func() {
			tun.nextGeneration()
			close(resetDone)
		})
		c, err := p.dialVia(tun, ctx, "93.184.216.34:80")
		if err != nil {
			if !errors.Is(err, errRelaunchedDuringDial) {
				t.Fatalf("iteration %d: dialVia: %v", i, err)
			}
			relaunched++
		} else {
			succeeded++
		}
		// The relaunch must have fired before the verdict: wait
		// for it, so a leaked count cannot hide behind a reset
		// that has not landed yet.
		select {
		case <-resetDone:
		case <-time.After(5 * time.Second):
			missedReset++
			if c != nil {
				c.Close()
			}
			continue
		}
		if c != nil {
			c.Close()
		}
		if got := tun.loadInflight(); got != 0 {
			leaked++
		}
	}
	return succeeded, relaunched, missedReset, leaked
}

// dialSideResetDelay aligns the proxy-fired relaunch with the
// client's generation check (see setOnReplyDelay). Tuned by
// sweeping the delay against the unfixed code: 0 leaves the
// relaunch systematically ahead of the check (500/500 dials
// relaunched), 100µs leaves it systematically behind (500/500
// succeeded); 5µs sits in the transition (216 succeeded, 284
// relaunched out of 500), so both outcomes are exercised.
const dialSideResetDelay = 5 * time.Microsecond

func TestInflightGenAtomicDialSide(t *testing.T) {
	iterations := 5000
	if runtime.GOOS == "windows" {
		// Each iteration dials loopback; Windows runs out of
		// ephemeral ports (TIME_WAIT) well before 5000.
		iterations = 1500
	}
	succeeded, relaunched, missedReset, leaked := runDialSideRace(t, dialSideResetDelay, iterations)
	t.Logf("dial-side race: %d iterations, %d dials succeeded, %d relaunched-during-dial, %d resets missed, %d leaked counts",
		iterations, succeeded, relaunched, missedReset, leaked)
	if missedReset > iterations/10 {
		t.Fatalf("%d/%d relaunches never fired; the test is vacuous", missedReset, iterations)
	}
	if leaked != 0 {
		t.Fatalf("inflight leaked on %d/%d iterations", leaked, iterations)
	}
}

// TestInflightGenAtomicCloseSide (Grok 6, close side).
//
// Before the fix, countedConn.Close loaded the generation and then
// decremented as two separate steps, so a relaunch landing between
// them drove the new worker's count negative. A negative value only
// lives until the next reset wipes it, so the test closes batches
// of connections while a relauncher hammers the generation and a
// monitor samples inflight as fast as it can. Several rounds make
// the (nanosecond) straddle window likely to be hit.
func TestInflightGenAtomicCloseSide(t *testing.T) {
	ln := listenLoopback(t)
	serveFakeSocks5Listener(ln, 0)
	p := New(testSSHConfig(), testLogger())
	tun := &tunnel{id: 0, socksAddr: ln.Addr().String()}
	p.tunnels = []*tunnel{tun}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const conns = 300
	const rounds = 5
	var globalMin atomic.Int32
	for round := 0; round < rounds; round++ {
		tun.nextGeneration() // fresh generation for the round
		open := make([]net.Conn, 0, conns)
		for i := 0; i < conns; i++ {
			c, err := p.dialVia(tun, ctx, "93.184.216.34:80")
			if err != nil {
				t.Fatalf("round %d dialVia %d: %v", round, i, err)
			}
			open = append(open, c)
		}
		if got := tun.loadInflight(); got != conns {
			t.Fatalf("round %d: inflight = %d after opening %d conns, want %d", round, got, conns, conns)
		}

		stop := make(chan struct{})
		var wg sync.WaitGroup
		var minInflight atomic.Int32
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if v := tun.loadInflight(); v < minInflight.Load() {
						for {
							old := minInflight.Load()
							if v >= old || minInflight.CompareAndSwap(old, v) {
								break
							}
						}
					}
				}
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					tun.nextGeneration()
				}
			}
		}()
		for _, c := range open {
			c.Close()
		}
		close(stop)
		wg.Wait()
		if v := minInflight.Load(); v < globalMin.Load() {
			globalMin.Store(v)
		}
		if got := tun.loadInflight(); got != 0 {
			t.Fatalf("round %d: inflight = %d after all connections closed, want 0", round, got)
		}
	}
	if got := globalMin.Load(); got < 0 {
		t.Fatalf("inflight went negative (min %d) while closes raced relaunches", got)
	}
}

// signalSocksServer is a fake SOCKS5 server that holds each
// connection open after the handshake (so a returned conn can be
// probed for liveness: a read on a live idle conn blocks until the
// deadline, while a closed one fails at once). Before writing the
// CONNECT success reply it sends on the channel currently installed
// with setSignal, so the test can cancel the client context at the
// exact moment the handshake completes. After writing the reply it
// calls the function currently installed with setOnReply, so a test
// can fire a relaunch at the exact moment the handshake completes.
type signalSocksServer struct {
	mu           sync.Mutex
	sig          chan struct{}
	onReply      func()
	onReplyDelay time.Duration
}

func (s *signalSocksServer) setSignal(ch chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sig = ch
}

func (s *signalSocksServer) setOnReply(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onReply = fn
}

// setOnReplyDelay delays the onReply call after the CONNECT reply is
// written, so the relaunch can be aligned with the client's
// generation check instead of always beating it (the server side
// of a loopback write is systematically faster than the client's
// read of it).
func (s *signalSocksServer) setOnReplyDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onReplyDelay = d
}

func (s *signalSocksServer) serve(ln net.Listener) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
}

func (s *signalSocksServer) handle(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, c, int64(hdr[1])); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var skip int
	switch req[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		skip = int(b[0])
	default:
		return
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip+2)); err != nil {
		return
	}
	s.mu.Lock()
	sig := s.sig
	onReply := s.onReply
	onReplyDelay := s.onReplyDelay
	s.mu.Unlock()
	if sig != nil {
		select {
		case sig <- struct{}{}:
		default:
		}
	}
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	if onReply != nil {
		if onReplyDelay > 0 {
			time.Sleep(onReplyDelay)
		}
		onReply()
	}
	// Hold the connection until the client closes it.
	_, _ = c.Read(make([]byte, 1))
}

// isLiveConn reports whether c is still open. A read on a live,
// idle connection blocks until the deadline; a read on a closed one
// fails immediately.
func isLiveConn(t *testing.T, c net.Conn) bool {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("unexpected data on a fresh SOCKS connection")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true
	}
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	t.Fatalf("unexpected read error probing a returned conn: %v", err)
	return false
}

// TestSocks5DialAfterFuncRace (Grok 13).
//
// The context is cancelled the instant the fake proxy sends the
// CONNECT reply, so the AfterFunc callback races the handshake's
// return. Before the fix, socks5Dial could return the connection as
// success and the callback would close it underneath the caller
// (and dialVia would count it in-flight). Every returned connection
// is probed for liveness, so a dead one fails the test.
func TestSocks5DialAfterFuncRace(t *testing.T) {
	ln := listenLoopback(t)
	srv := &signalSocksServer{}
	srv.serve(ln)

	// Run until enough dials have succeeded to check the success
	// path, instead of a fixed iteration count: on a loaded box
	// the cancel goroutine usually wins before the handshake
	// completes (~5% success on a 1.5-CPU VM), so a fixed count
	// with a success floor fails on timing, not on code. The
	// safety property is dead == 0 below; the loop only guarantees
	// The floor is a liveness check, not a performance target: it
	// only proves the success path was exercised at all. The
	// safety property is dead == 0 below.
	//
	// The loop runs until 50 successes or a 30s time budget,
	// whichever comes first: on a fast box 50 successes arrive in
	// ~1s, but on a slow box (Tencent: 16/5000 iterations, the
	// cancel wins ~99.7% of races) a fixed iteration cap fails on
	// timing, not on code. If the budget expires first the test
	// skips instead of failing — the safety property was still
	// asserted on every iteration that ran.
	const wantSucceeded = 50
	deadline := time.Now().Add(30 * time.Second)
	var succeeded, cancelled, dead int
	for succeeded < wantSucceeded && time.Now().Before(deadline) {
		sig := make(chan struct{}, 1)
		done := make(chan struct{})
		srv.setSignal(sig)
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			select {
			case <-sig:
				cancel()
			case <-done:
			}
		}()
		c, err := socks5Dial(ctx, ln.Addr().String(), "1.1.1.1:443")
		close(done)
		cancel()
		if err != nil {
			// The cancel won the race: either the handshake
			// failed on the closed conn, or (fixed code) the
			// stop() check reported the context error.
			cancelled++
			continue
		}
		succeeded++
		if !isLiveConn(t, c) {
			dead++
		}
		c.Close()
	}
	t.Logf("socks5Dial race: %d succeeded, %d cancelled mid-handshake, %d returned dead",
		succeeded, cancelled, dead)
	if dead != 0 {
		t.Fatalf("socks5Dial returned %d dead connections", dead)
	}
	if succeeded < wantSucceeded {
		t.Skipf("only %d dials succeeded in 30s; box too slow to reach the liveness sample, safety property held (dead == 0)", succeeded)
	}
}

// TestSocks5DialCancelAfterSuccessKeepsConn pins the guarantee the
// old comment claimed: a cancel issued after a successful return
// must not close the returned connection.
func TestSocks5DialCancelAfterSuccessKeepsConn(t *testing.T) {
	ln := listenLoopback(t)
	srv := &signalSocksServer{}
	srv.serve(ln)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := socks5Dial(ctx, ln.Addr().String(), "1.1.1.1:443")
	if err != nil {
		t.Fatalf("socks5Dial: %v", err)
	}
	defer c.Close()
	cancel()
	time.Sleep(50 * time.Millisecond)
	if !isLiveConn(t, c) {
		t.Fatal("connection closed by a cancel issued after socks5Dial returned")
	}
}

// TestSetHealthyIfGenRejectsStaleGeneration (Grok 14, unit level).
//
// The generation re-read and the health store are one step, so a
// store for a superseded generation is discarded instead of marking
// the new worker.
func TestSetHealthyIfGenRejectsStaleGeneration(t *testing.T) {
	tun := &tunnel{id: 0}
	tun.nextGeneration() // gen 1
	if !tun.setHealthyIfGen(1, true) {
		t.Fatal("setHealthyIfGen(1, true) returned false on the current generation")
	}
	if got := atomic.LoadInt32(&tun.healthy); got != 1 {
		t.Fatalf("healthy = %d, want 1", got)
	}
	tun.nextGeneration() // gen 2: the gen-1 result is now stale
	if tun.setHealthyIfGen(1, false) {
		t.Fatal("setHealthyIfGen(1, false) accepted a stale generation")
	}
	if got := atomic.LoadInt32(&tun.healthy); got != 1 {
		t.Fatalf("healthy = %d after a stale store, want 1 (unchanged)", got)
	}
	// The current generation can still store.
	if !tun.setHealthyIfGen(2, false) {
		t.Fatal("setHealthyIfGen(2, false) returned false on the current generation")
	}
	if got := atomic.LoadInt32(&tun.healthy); got != 0 {
		t.Fatalf("healthy = %d, want 0", got)
	}
}

// TestSetHealthyIfGenConcurrent (Grok 14, contention level).
//
// Relaunchers and storers hammer the tunnel concurrently. The
// storers deliberately use a fixed stale generation (1) instead of
// reading the current one: the generation re-read inside
// setHealthyIfGen is the access under test, and a loadGen() call in
// the loop would add lock operations whose happens-before edges
// could mask an unsynchronised read. A store must only ever land
// for the generation current at the time it runs; after the hammer
// stops, a store for the final generation still works, and -race
// must see no unsynchronised access to gen.
func TestSetHealthyIfGenConcurrent(t *testing.T) {
	tun := &tunnel{id: 0}
	tun.nextGeneration() // gen 1
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					tun.nextGeneration()
				}
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					// Stale generation on purpose (see above):
					// the re-read must still be synchronised.
					tun.setHealthyIfGen(1, true)
				}
			}
		}()
	}
	time.Sleep(500 * time.Millisecond)
	close(stop)
	wg.Wait()
	gen := tun.loadGen()
	if !tun.setHealthyIfGen(gen, false) {
		t.Fatalf("setHealthyIfGen(%d, false) returned false on the current generation", gen)
	}
	if got := atomic.LoadInt32(&tun.healthy); got != 0 {
		t.Fatalf("healthy = %d, want 0", got)
	}
}

// serveOneProbe returns a one-shot fake SOCKS5 server for a single
// probe: it accepts one connection, closes accepted as soon as it
// arrives (checkOne has captured its generation by then), answers
// the handshake after delay, and closes. handshook records whether
// the handshake completed, so the test can tell a vacuous run
// (probes failing) from a real one.
func serveOneProbe(delay time.Duration) (addr string, accepted chan struct{}, handshook *atomic.Bool, cleanup func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		// No *testing.T here (called from worker goroutines);
		// the caller treats an empty addr as a failed probe.
		return "", nil, nil, func() {}
	}
	accepted = make(chan struct{})
	handshook = &atomic.Bool{}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		close(accepted)
		defer c.Close()
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, c, int64(hdr[1])); err != nil {
			return
		}
		time.Sleep(delay)
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
		req := make([]byte, 4)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		var skip int
		switch req[3] {
		case 0x01:
			skip = 4
		case 0x04:
			skip = 16
		case 0x03:
			b := make([]byte, 1)
			if _, err := io.ReadFull(c, b); err != nil {
				return
			}
			skip = int(b[0])
		default:
			return
		}
		if _, err := io.CopyN(io.Discard, c, int64(skip+2)); err != nil {
			return
		}
		if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		handshook.Store(true)
	}()
	return ln.Addr().String(), accepted, handshook, func() { ln.Close() }
}

// TestCheckOneDiscardsStaleResultOnGenerationChange (Grok 14,
// end-to-end through checkOne).
//
// Each iteration probes a fresh tunnel (healthy=0, gen 1) against a
// one-shot proxy that takes ~2ms to answer. Exactly one simulated
// relaunch fires at a random point after the probe has started:
// the health flag is cleared and the generation bumped as one step
// under genMu, so a health store cannot land between them. Whatever
// the relaunch lands on — during the probe, between the generation
// check and the store, or after the store — the tunnel must end
// unhealthy: a probe discarded as stale stores nothing, a store
// that landed before the relaunch is wiped by the reset, and a
// store for the new generation is a fresh probe's business, not
// this one's. The only way to end healthy is a stale store landing
// after the relaunch, which is the Grok 14 window.
func TestCheckOneDiscardsStaleResultOnGenerationChange(t *testing.T) {
	const iterations = 3000
	const probeDelay = 2 * time.Millisecond
	const workers = 32

	p := New(testSSHConfig(), testLogger())
	var failures atomic.Int32
	var firstFailure atomic.Value // string
	var handshakes atomic.Int32
	var noListener atomic.Int32
	jobs := make(chan int, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				addr, accepted, handshook, cleanup := serveOneProbe(probeDelay)
				if addr == "" {
					noListener.Add(1)
					continue
				}
				tun := &tunnel{id: i, socksAddr: addr}
				tun.nextGeneration() // gen 1, healthy starts 0
				done := make(chan struct{})
				go func() {
					defer close(done)
					p.checkOne(tun)
				}()
				// The relaunch must fire after checkOne captured
				// gen 1: wait for the probe to reach the proxy,
				// then fire at a random point across the probe
				// and the store that follows it.
				select {
				case <-accepted:
				case <-time.After(5 * time.Second):
					if failures.Add(1) == 1 {
						firstFailure.Store("probe never reached the proxy")
					}
					<-done
					cleanup()
					continue
				}
				time.Sleep(time.Duration(rand.Int64N(int64(4 * time.Millisecond))))
				// Simulate a relaunch as one step: clear the
				// health flag the old worker carried, then start
				// the new generation. Both happen under genMu, so
				// a health store cannot land between them and be
				// mistaken for a stale write.
				tun.genMu.Lock()
				atomic.StoreInt32(&tun.healthy, 0)
				tun.gen++
				tun.inflight = 0
				tun.genMu.Unlock()
				<-done
				if handshook.Load() {
					handshakes.Add(1)
				}
				if got := atomic.LoadInt32(&tun.healthy); got != 0 {
					if failures.Add(1) == 1 {
						firstFailure.Store("tunnel ended healthy after a relaunch during checkOne (stale probe result stored on the new worker)")
					}
				}
				cleanup()
			}
		}()
	}
	for i := 0; i < iterations; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	t.Logf("checkOne race: %d iterations, %d handshakes completed, %d failures", iterations, handshakes.Load(), failures.Load())
	if n := noListener.Load(); n != 0 {
		t.Fatalf("%d iterations could not listen (no probe server)", n)
	}
	if got := handshakes.Load(); got < int32(iterations)*9/10 {
		t.Fatalf("only %d/%d probes completed a handshake; the test is vacuous", got, iterations)
	}
	if failures.Load() != 0 {
		f, _ := firstFailure.Load().(string)
		t.Fatalf("%d/%d iterations failed: %s", failures.Load(), iterations, f)
	}
}

// TestLaunchStopDuringLaunchRace (Sprint D, D4-a).
//
// Before the fix, launch published t.cmd under t.mu and then called
// cmd.Start() outside the lock, while Stop read t.cmd.Process under
// t.mu: a Stop landing between the publish and the Process write
// raced on cmd.Process. The fix publishes t.cmd only after Start
// succeeds, so cmd.Process is fully written before any reader can
// reach it through t.cmd (the publish lock release happens-before
// Stop's lock acquire).
//
// The race window is the fork+exec of the fake ssh (a re-exec of
// this test binary — milliseconds wide), so a real p.Stop() called
// at a random point in the first few milliseconds of a launch
// lands in it often. Over 200 iterations -race reports the old
// code's concurrent read/write of cmd.Process, and the fixed code
// stays clean. Each iteration's launch must end promptly with
// "stopping" or "exited early" — both mean Stop landed mid-launch,
// because the fake ssh never exits on its own in "hang" mode —
// which pins that the test exercised the window instead of
// stopping after the launch had already finished.
func TestLaunchStopDuringLaunchRace(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "hang")
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

	old := listenerTimeout
	listenerTimeout = 2 * time.Second
	defer func() { listenerTimeout = old }()

	const iterations = 200
	var stopping, exitedEarly, squats int
	for i := 0; i < iterations; {
		p := New(testSSHConfig(), testLogger())
		port, err := freePort()
		if err != nil {
			t.Fatalf("iteration %d: freePort: %v", i, err)
		}
		tun := &tunnel{id: 0, socksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
		// p.tunnels must hold the tunnel so Stop signals it via
		// t.cmd (the read under test), not just via stopCh.
		p.tunnels = []*tunnel{tun}
		type launchResult struct {
			waitCh chan error
			err    error
		}
		errCh := make(chan launchResult, 1)
		go func() {
			waitCh, err := p.launch(tun)
			errCh <- launchResult{waitCh, err}
		}()
		go func() {
			// Jitter the Stop across the first 3ms: the
			// publish→Start window is the fork+exec of the
			// fake ssh, i.e. the first milliseconds of the
			// launch.
			time.Sleep(time.Duration(rand.Int64N(3)) * time.Millisecond)
			p.Stop()
		}()
		select {
		case res := <-errCh:
			if res.err == nil {
				// Spurious success: something else
				// grabbed this just-freed ephemeral
				// port — under `go test ./...` other
				// packages' test binaries run in
				// parallel and can bind it as a
				// listener between freePort and the
				// first dial — so launch's dial
				// succeeded against a foreign
				// listener. The fake ssh never
				// listens in "hang" mode, so this
				// iteration proves nothing: kill the
				// child (Stop may already have run,
				// before the publish) and retry it
				// on a fresh port.
				squats++
				if squats > 10 {
					t.Fatalf("too many squatted ports (%d); the test is not exercising launch/Stop", squats)
				}
				t.Logf("iteration %d: port %d squatted by a foreign listener, retrying", i, port)
				tun.mu.Lock()
				cmd := tun.cmd
				tun.mu.Unlock()
				if cmd != nil {
					killChild(cmd, res.waitCh)
				}
				continue
			}
			switch {
			case strings.Contains(res.err.Error(), "stopping"):
				stopping++
			case strings.Contains(res.err.Error(), "exited early"):
				exitedEarly++
			default:
				t.Fatalf("iteration %d: launch err = %v, want stopping or exited early", i, res.err)
			}
			i++
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: launch did not return after Stop", i)
		}
	}
	t.Logf("launch/Stop race: %d iterations, %d stopping, %d exited early, %d squatted ports retried",
		iterations, stopping, exitedEarly, squats)
	if stopping+exitedEarly != iterations {
		t.Fatalf("only %d/%d launches ended via Stop", stopping+exitedEarly, iterations)
	}
	// No child may be left behind.
	for _, pid := range readPIDs(t, pidFile) {
		assertProcessGone(t, pid, 5*time.Second)
	}
}
