// Tests for the Item 3 pool fixes: Nudge broadcast, launch child
// cleanup, and socks5Dial context handling.
//
// The launch tests use a fake `ssh`: installFakeSSH puts a wrapper
// script named `ssh` on PATH that re-executes this test binary as
// TestFakeSSH (below), which then behaves like an ssh child in one
// of three modes. No live SSH host is ever contacted.
package pool

import (
	"context"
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
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/log"
)

func testSSHConfig() config.SSHConfig {
	return config.SSHConfig{
		Host:                "203.0.113.10",
		User:                "root",
		KeyFile:             "/nonexistent/key",
		Port:                22,
		PoolSize:            2,
		ServerAliveInterval: 10,
		ServerAliveCountMax: 3,
	}
}

func testLogger() *log.Logger { return log.New(log.ErrorLevel) }

// TestFakeSSH is not a real test: it is the fake `ssh` child process
// used by the launch tests. The wrapper script installed by
// installFakeSSH re-executes this test binary with
// GO_TEST_FAKE_SSH=1, and this function then behaves like ssh: it
// parses -D <addr> from its arguments and, depending on
// GO_TEST_FAKE_SSH_MODE, hangs forever ("hang"), serves a minimal
// SOCKS5 listener on the -D address ("listen"), or exits 255 at
// once ("exit"). Its pid is appended to GO_TEST_FAKE_SSH_PIDFILE
// when set, so tests can prove no child is left behind.
func TestFakeSSH(t *testing.T) {
	if os.Getenv("GO_TEST_FAKE_SSH") != "1" {
		return
	}
	// Record the ssh argv (after the "--" separator the wrapper
	// inserts) for tests that assert on the constructed command
	// line, e.g. the StrictHostKeyChecking mode.
	if argsFile := os.Getenv("GO_TEST_FAKE_SSH_ARGSFILE"); argsFile != "" {
		args := os.Args
		for i, a := range args {
			if a == "--" {
				args = args[i+1:]
				break
			}
		}
		if f, err := os.OpenFile(argsFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintln(f, strings.Join(args, " "))
			f.Close()
		}
	}
	mode := os.Getenv("GO_TEST_FAKE_SSH_MODE")
	var socksAddr string
	for i, a := range os.Args {
		if a == "-D" && i+1 < len(os.Args) {
			socksAddr = os.Args[i+1]
		}
	}
	if pidFile := os.Getenv("GO_TEST_FAKE_SSH_PIDFILE"); pidFile != "" {
		if f, err := os.OpenFile(pidFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
		}
	}
	switch mode {
	case "exit":
		os.Exit(255)
	case "listen":
		if socksAddr == "" {
			os.Exit(2)
		}
		ln, err := net.Listen("tcp", socksAddr)
		if err != nil {
			os.Exit(2)
		}
		serveFakeSocks5Listener(ln, 0)
		select {} // killed by the test via SIGTERM
	default: // "hang": never opens the SOCKS listener
		select {}
	}
}

// installFakeSSH puts a fake `ssh` executable first on PATH for the
// test. The wrapper re-executes the test binary as TestFakeSSH.
func installFakeSSH(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	bin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	script := "#!/bin/sh\nGO_TEST_FAKE_SSH=1 exec " + strconv.Quote(bin) +
		" -test.run '^TestFakeSSH$' -- \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake ssh: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// waitForPIDs polls pidFile until it holds at least n pids.
func waitForPIDs(t *testing.T, pidFile string, n int, timeout time.Duration) []int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if pids := readPIDs(t, pidFile); len(pids) >= n {
			return pids
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d pid(s) in %s", n, pidFile)
	return nil
}

func readPIDs(t *testing.T, pidFile string) []int {
	t.Helper()
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return nil
	}
	var pids []int
	for _, line := range strings.Fields(string(b)) {
		if pid, err := strconv.Atoi(line); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids
}

// assertProcessGone fails if pid is still alive after timeout.
func assertProcessGone(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			return // ESRCH: no such process
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("process %d still alive after %s (leaked ssh child?)", pid, timeout)
}

func TestNudgeWakesAllWaiters(t *testing.T) {
	p := New(testSSHConfig(), testLogger())
	const n = 8
	for round := 0; round < 2; round++ {
		ready := make(chan struct{}, n)
		woke := make(chan int, n)
		for i := 0; i < n; i++ {
			go func(id int) {
				ch := p.nudgeChan()
				ready <- struct{}{}
				<-ch
				woke <- id
			}(i)
		}
		// Every waiter must be blocked on the current channel
		// before the Nudge fires, or it would pick up the
		// replacement channel and miss this round.
		for i := 0; i < n; i++ {
			select {
			case <-ready:
			case <-time.After(2 * time.Second):
				t.Fatalf("round %d: waiter %d never blocked", round, i)
			}
		}
		p.Nudge()
		timeout := time.After(2 * time.Second)
		for i := 0; i < n; i++ {
			select {
			case <-woke:
			case <-timeout:
				t.Fatalf("round %d: only %d/%d waiters woke after Nudge", round, i, n)
			}
		}
	}
}

func TestNudgeConcurrentAndNonblocking(t *testing.T) {
	p := New(testSSHConfig(), testLogger())
	// Concurrent Nudges must not panic or deadlock (each closes a
	// distinct channel), and a waiter must still wake afterwards.
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.Nudge()
		}()
	}
	wg.Wait()
	// The waiter must have acquired the current channel before
	// the Nudge fires, or it would pick up the replacement
	// channel and miss it.
	ready := make(chan struct{})
	woke := make(chan struct{})
	go func() {
		ch := p.nudgeChan()
		close(ready)
		<-ch
		close(woke)
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("waiter never blocked")
	}
	p.Nudge()
	select {
	case <-woke:
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not wake after concurrent Nudges")
	}
	// With no waiters at all, Nudge must never block.
	start := time.Now()
	for i := 0; i < 1000; i++ {
		p.Nudge()
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("1000 uncontended Nudges took %s, want < 1s", d)
	}
}

// TestNudgeDuringLaunchShortensRetry: a network change (Nudge) that
// lands while ssh is still starting must not be lost — the retry
// after that launch fails must happen at once instead of waiting
// out the backoff (Grok 7). The fake ssh hangs, so every launch
// fails on the listener timeout (FailUnknown, exponential backoff
// 1s, 2s, 4s, ...). The Nudge is injected during the third launch,
// whose post-failure delay would be 4s; the fourth launch must
// therefore start about one listener timeout (500ms) after the
// third, not ~4.5s later. The 2s bound leaves ~4x headroom over
// the ~0.5s fixed case while staying well under the ~4.5s
// unfixed case; on a heavily loaded machine the fixed case is
// still bounded by one 500ms timeout plus a process spawn.
func TestNudgeDuringLaunchShortensRetry(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "hang")
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

	old := listenerTimeout
	listenerTimeout = 500 * time.Millisecond
	defer func() { listenerTimeout = old }()

	cfg := testSSHConfig()
	cfg.PoolSize = 1
	p := New(cfg, testLogger())
	if err := p.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Wait for the second launch, then the third: the gap between
	// them is the normal 2s backoff after the second failure, and
	// pins that an un-nudged retry still waits — the fix must not
	// zero every delay.
	waitForPIDs(t, pidFile, 2, 15*time.Second)
	second := time.Now()
	waitForPIDs(t, pidFile, 3, 15*time.Second)
	third := time.Now()
	gap := third.Sub(second)
	// Launch 3 is now in progress (it runs for one listener
	// timeout, 500ms): the network changes mid-launch.
	p.Nudge()
	waitForPIDs(t, pidFile, 4, 15*time.Second)
	d := time.Since(third)
	// Stop via stopCh, not p.Stop(): this test only needs the
	// supervise loop to exit, and closing stopCh is the lightest
	// way to do that. p.Stop() is safe mid-launch since the D4-a
	// fix (launch publishes t.cmd only after cmd.Start()
	// succeeds); TestLaunchStopDuringLaunchRace exercises the
	// real Stop-during-launch path. The launch poll sees stopCh
	// and kills its own child.
	// Both timing verdicts are judged only after the pool is
	// stopped and its goroutines joined, so a failing verdict
	// cannot leak a supervisor still reading listenerTimeout
	// while the deferred restore above writes it.
	close(p.stopCh)
	p.wg.Wait()
	if gap < time.Second {
		t.Fatalf("launch 2 -> launch 3 took %s, want >= 1s (un-nudged backoff still applies?)", gap)
	}
	if d > 2*time.Second {
		t.Fatalf("launch 4 started %s after launch 3, want < 2s (Nudge during launch did not zero the retry delay?)", d)
	}
	for _, pid := range readPIDs(t, pidFile) {
		assertProcessGone(t, pid, 5*time.Second)
	}
}

func TestLaunchStopKillsChild(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "hang")
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

	p := New(testSSHConfig(), testLogger())
	port, err := freePort()
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	tun := &tunnel{id: 0, socksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	errCh := make(chan error, 1)
	go func() {
		_, err := p.launch(tun)
		errCh <- err
	}()
	pid := waitForPIDs(t, pidFile, 1, 5*time.Second)[0]
	close(p.stopCh)
	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "stopping") {
			t.Fatalf("launch err = %v, want \"stopping\"", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("launch did not return after stop")
	}
	assertProcessGone(t, pid, 5*time.Second)
}

func TestLaunchTimeoutKillsChild(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "hang")
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

	old := listenerTimeout
	listenerTimeout = 2 * time.Second
	defer func() { listenerTimeout = old }()

	p := New(testSSHConfig(), testLogger())
	start := time.Now()
	var err error
	squats := 0
	for {
		port, ferr := freePort()
		if ferr != nil {
			t.Fatalf("freePort: %v", ferr)
		}
		tun := &tunnel{id: 0, socksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
		waitCh, launchErr := p.launch(tun)
		err = launchErr
		if err != nil {
			break
		}
		// Spurious success: something else grabbed this
		// just-freed ephemeral port — under `go test ./...`
		// other packages' test binaries run in parallel and
		// can bind it as a listener while the port sits
		// unbound for the whole launch (the fake ssh never
		// listens in "hang" mode) — so launch's dial
		// succeeded against a foreign listener. Kill the
		// child and retry on a fresh port.
		squats++
		if squats > 3 {
			t.Fatalf("too many squatted ports (%d); the test is not exercising the launch timeout", squats)
		}
		t.Logf("port %d squatted by a foreign listener, retrying", port)
		tun.mu.Lock()
		cmd := tun.cmd
		tun.mu.Unlock()
		if cmd != nil {
			killChild(cmd, waitCh)
		}
	}
	if err == nil || !strings.Contains(err.Error(), "did not come up") {
		t.Fatalf("launch err = %v, want listener timeout", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("launch took %s to time out, want < 10s", d)
	}
	pids := readPIDs(t, pidFile)
	if len(pids) == 0 {
		t.Fatal("fake ssh never started (no pid recorded)")
	}
	for _, pid := range pids {
		assertProcessGone(t, pid, 5*time.Second)
	}
}

func TestLaunchEarlyExit(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "exit")
	p := New(testSSHConfig(), testLogger())
	port, err := freePort()
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	tun := &tunnel{id: 0, socksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	start := time.Now()
	_, err = p.launch(tun)
	if err == nil || !strings.Contains(err.Error(), "exited early") {
		t.Fatalf("launch err = %v, want \"exited early\"", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("launch took %s for an early exit, want < 5s", d)
	}
}

func TestLaunchSuccess(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "listen")
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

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
	if waitCh == nil {
		t.Fatal("launch returned nil waitCh on success")
	}
	// The normal success path must keep working end to end: Stop
	// terminates the child and waitCh still delivers its exit
	// error.
	p.Stop()
	select {
	case err := <-waitCh:
		if err == nil {
			t.Fatal("waitCh delivered nil error for a SIGTERMed child")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waitCh did not deliver the child exit error")
	}
	pids := readPIDs(t, pidFile)
	if len(pids) == 0 {
		t.Fatal("fake ssh never started (no pid recorded)")
	}
	assertProcessGone(t, pids[0], 5*time.Second)
}

func TestPoolStartMarksHealthyPromptly(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "listen")
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

	cfg := testSSHConfig()
	cfg.PoolSize = 2
	p := New(cfg, testLogger())
	if err := p.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// The health tick is 10s: if the launch-success Nudge did not
	// trigger an immediate probe, no tunnel would be healthy
	// before it. 8s leaves margin while still proving the point.
	start := time.Now()
	if !p.WaitHealthy(8 * time.Second) {
		t.Fatal("no tunnel healthy within 8s (launch-success probe missing?)")
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Fatalf("WaitHealthy took %s, want < 8s", d)
	}
	if got := p.HealthyCount(); got != 2 {
		t.Fatalf("HealthyCount = %d, want 2", got)
	}
	// The pool must also dial through a fake tunnel.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := p.DialContext(ctx, "tcp", "93.184.216.34:80")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	c.Close()
	p.Stop()
	pids := waitForPIDs(t, pidFile, 2, 5*time.Second)
	for _, pid := range pids {
		assertProcessGone(t, pid, 5*time.Second)
	}
}

// listenLoopback returns a loopback listener, closed on test cleanup.
func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// serveFakeSocks5Listener serves minimal SOCKS5 handshakes on ln
// (greeting + CONNECT success, no relaying). replyDelay delays the
// greeting reply, to simulate a slow proxy.
func serveFakeSocks5Listener(ln net.Listener, replyDelay time.Duration) {
	serveFakeSocks5ListenerRep(ln, replyDelay, 0x00)
}

// serveFakeSocks5ListenerRep is serveFakeSocks5Listener with an
// explicit CONNECT reply code: rep 0x05 (connection refused) makes
// the proxy refuse every target, as a closed target port would.
func serveFakeSocks5ListenerRep(ln net.Listener, replyDelay time.Duration, rep byte) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeSocks5Rep(c, replyDelay, rep)
		}
	}()
}

func handleFakeSocks5(c net.Conn, replyDelay time.Duration) {
	handleFakeSocks5Rep(c, replyDelay, 0x00)
}

func handleFakeSocks5Rep(c net.Conn, replyDelay time.Duration, rep byte) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, c, int64(hdr[1])); err != nil {
		return
	}
	if replyDelay > 0 {
		time.Sleep(replyDelay)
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
	_, _ = c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

// serveHangListener accepts connections and never answers the SOCKS5
// greeting, so a dial blocks in the handshake until its context
// ends.
func serveHangListener(t *testing.T, ln net.Listener) {
	t.Helper()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 3)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				// Never reply: block until the client goes away.
				_, _ = c.Read(make([]byte, 1))
			}(c)
		}
	}()
}

func TestSocks5DialContextCancel(t *testing.T) {
	ln := listenLoopback(t)
	serveHangListener(t, ln)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := socks5Dial(ctx, ln.Addr().String(), "1.1.1.1:443")
	if err == nil {
		t.Fatal("socks5Dial returned nil error after context cancel")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("socks5Dial took %s after cancel, want < 2s", d)
	}
}

func TestSocks5DialContextDeadline(t *testing.T) {
	ln := listenLoopback(t)
	serveHangListener(t, ln)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := socks5Dial(ctx, ln.Addr().String(), "1.1.1.1:443")
	if err == nil {
		t.Fatal("socks5Dial returned nil error after context deadline")
	}
	// Without the fix the hardcoded 10s handshake deadline would
	// make this take ~10s instead of ~300ms.
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("socks5Dial took %s for a 300ms deadline, want < 2s", d)
	}
}

func TestSocks5DialSuccess(t *testing.T) {
	ln := listenLoopback(t)
	serveFakeSocks5Listener(ln, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, target := range []string{"93.184.216.34:80", "example.com:443"} {
		c, err := socks5Dial(ctx, ln.Addr().String(), target)
		if err != nil {
			t.Fatalf("socks5Dial(%s): %v", target, err)
		}
		c.Close()
	}
}

func TestCheckAllProbesConcurrently(t *testing.T) {
	const n = 4
	const delay = 1500 * time.Millisecond
	p := New(testSSHConfig(), testLogger())
	for i := 0; i < n; i++ {
		ln := listenLoopback(t)
		serveFakeSocks5Listener(ln, delay)
		p.tunnels = append(p.tunnels, &tunnel{id: i, socksAddr: ln.Addr().String()})
	}
	start := time.Now()
	p.checkAll()
	elapsed := time.Since(start)
	// Sequential probing would take n * delay = 6s.
	if elapsed > 4500*time.Millisecond {
		t.Fatalf("checkAll took %s for %d x %s probes, want concurrent (< 4.5s)", elapsed, n, delay)
	}
	if got := p.HealthyCount(); got != n {
		t.Fatalf("HealthyCount = %d, want %d", got, n)
	}
}

// TestDialTargetRefusedKeepsTunnelHealthy: a target port that the
// SOCKS layer refuses (rep=5, FailRemote) is the target's problem,
// not the tunnel's. Before the fix, DialContext marked every tunnel
// it tried unhealthy, so one closed port cleared the whole pool.
func TestDialTargetRefusedKeepsTunnelHealthy(t *testing.T) {
	p := New(testSSHConfig(), testLogger())
	for i := 0; i < 2; i++ {
		ln := listenLoopback(t)
		serveFakeSocks5ListenerRep(ln, 0, 0x05)
		tun := &tunnel{id: i, socksAddr: ln.Addr().String()}
		atomic.StoreInt32(&tun.healthy, 1)
		p.tunnels = append(p.tunnels, tun)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := p.DialContext(ctx, "tcp", "93.184.216.34:9")
	if err == nil {
		t.Fatal("DialContext returned nil error for a refused target")
	}
	if !strings.Contains(err.Error(), "socks5: connect failed, rep=5") {
		t.Fatalf("DialContext err = %v, want rep=5 refusal", err)
	}
	if got := p.HealthyCount(); got != 2 {
		t.Fatalf("HealthyCount = %d after target refusal, want 2", got)
	}
}

// TestDialRelaunchedMidDialKeepsNewWorkerHealthy: a dial that is in
// flight when its worker relaunches must not mark the new worker
// unhealthy. The fake proxy blocks before sending the CONNECT
// success reply, so the test can bump the generation mid-dial
// deterministically: inFlight closes once the CONNECT request has
// been read, and the reply is only sent after release closes.
func TestDialRelaunchedMidDialKeepsNewWorkerHealthy(t *testing.T) {
	ln := listenLoopback(t)
	inFlight := make(chan struct{})
	release := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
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
		close(inFlight)
		<-release
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		// Hold the connection until the client closes it.
		_, _ = c.Read(make([]byte, 1))
	}()

	p := New(testSSHConfig(), testLogger())
	tun := &tunnel{id: 0, socksAddr: ln.Addr().String()}
	atomic.StoreInt32(&tun.healthy, 1)
	tun.nextGeneration() // gen 0 -> 1
	p.tunnels = []*tunnel{tun}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		_, err := p.DialContext(ctx, "tcp", "93.184.216.34:80")
		errCh <- err
	}()
	select {
	case <-inFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("dial never reached the fake proxy")
	}
	// The worker relaunches while the dial is in flight: the new
	// generation must not be blamed for the stale dial.
	tun.nextGeneration()
	close(release)
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("DialContext returned nil error for a relaunched-during-dial")
		}
		if !errors.Is(err, errRelaunchedDuringDial) {
			t.Fatalf("DialContext err = %v, want errRelaunchedDuringDial", err)
		}
		if !strings.Contains(err.Error(), "tunnel 0 relaunched during dial") {
			t.Fatalf("DialContext err = %v, want \"tunnel 0 relaunched during dial\"", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DialContext did not return after release")
	}
	if got := atomic.LoadInt32(&tun.healthy); got != 1 {
		t.Fatalf("tunnel healthy = %d after relaunched-during-dial, want 1", got)
	}
}

// TestDialUnknownFailureMarksUnhealthy pins the other side of the
// boundary: an unattributed dial failure still marks the tunnel
// unhealthy. The fake proxy reads the greeting and then closes
// without replying, so the handshake dies with an unexpected EOF
// (FailUnknown) — the tunnel's problem, not the target's.
func TestDialUnknownFailureMarksUnhealthy(t *testing.T) {
	ln := listenLoopback(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				_, _ = io.CopyN(io.Discard, c, int64(hdr[1]))
				// Close without a greeting reply.
			}(c)
		}
	}()
	p := New(testSSHConfig(), testLogger())
	tun := &tunnel{id: 0, socksAddr: ln.Addr().String()}
	atomic.StoreInt32(&tun.healthy, 1)
	p.tunnels = []*tunnel{tun}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := p.DialContext(ctx, "tcp", "93.184.216.34:80")
	if err == nil {
		t.Fatal("DialContext returned nil error for a dead handshake")
	}
	if got := atomic.LoadInt32(&tun.healthy); got != 0 {
		t.Fatalf("tunnel healthy = %d after unattributed dial failure, want 0", got)
	}
}

// TestSSHChildSysProcAttr pins the child process setup: its own
// process group (graceful stop signals the group) and a
// parent-death SIGKILL (a crash of sshvpn must not orphan ssh -D).
func TestSSHChildSysProcAttr(t *testing.T) {
	attr := sshSysProcAttr()
	if attr == nil {
		t.Fatal("sshSysProcAttr() = nil")
	}
	if !attr.Setpgid {
		t.Fatal("sshSysProcAttr().Setpgid = false, want true")
	}
	if attr.Pdeathsig != syscall.SIGKILL {
		t.Fatalf("sshSysProcAttr().Pdeathsig = %v, want SIGKILL", attr.Pdeathsig)
	}
}

// procPgid reads the process group id of pid from /proc/<pid>/stat.
// The comm field (in parens, may contain spaces) is skipped via the
// last ')'; pgrp is the third field after it.
func procPgid(t *testing.T, pid int) int {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatalf("read /proc/%d/stat: %v", pid, err)
	}
	idx := strings.LastIndexByte(string(data), ')')
	if idx < 0 {
		t.Fatalf("/proc/%d/stat has no comm parens: %q", pid, data)
	}
	fields := strings.Fields(string(data)[idx+1:])
	if len(fields) < 3 {
		t.Fatalf("/proc/%d/stat too short: %q", pid, data)
	}
	pgrp, err := strconv.Atoi(fields[2])
	if err != nil {
		t.Fatalf("parse pgrp from /proc/%d/stat: %v", pid, err)
	}
	return pgrp
}

// TestLaunchChildInOwnProcessGroup proves launch puts the ssh child
// in its own process group (Setpgid): the child's pgrp must equal
// its own pid, so a group signal in Stop/killChild reaches exactly
// this child (and anything it spawned) and nothing else.
func TestLaunchChildInOwnProcessGroup(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "hang")
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

	p := New(testSSHConfig(), testLogger())
	port, err := freePort()
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	tun := &tunnel{id: 0, socksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	errCh := make(chan error, 1)
	go func() {
		_, err := p.launch(tun)
		errCh <- err
	}()
	pid := waitForPIDs(t, pidFile, 1, 5*time.Second)[0]
	if pgrp := procPgid(t, pid); pgrp != pid {
		t.Fatalf("ssh child pid %d has pgrp %d, want pgrp == pid (Setpgid missing?)", pid, pgrp)
	}
	close(p.stopCh)
	select {
	case <-errCh:
	case <-time.After(5 * time.Second):
		t.Fatal("launch did not return after stop")
	}
	assertProcessGone(t, pid, 5*time.Second)
}

// TestPdeathLauncher is not a real test: it is the parent process
// for TestPdeathsigKillsChildWhenParentDies. It starts a sleeper
// with the pool's child process attributes and exits at once; the
// kernel must SIGKILL the sleeper when this launcher dies, exactly
// as it must kill an ssh -D child when sshvpn is kill -9'd.
func TestPdeathLauncher(t *testing.T) {
	if os.Getenv("GO_TEST_PDEATH_LAUNCHER") != "1" {
		return
	}
	pidFile := os.Getenv("GO_TEST_PDEATH_PIDFILE")
	cmd := exec.Command("sleep", "120")
	cmd.SysProcAttr = sshSysProcAttr()
	if err := cmd.Start(); err != nil {
		os.Exit(3)
	}
	if pidFile != "" {
		_ = os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o644)
	}
	// Exit immediately; Pdeathsig must kill the sleeper.
}

// TestPdeathsigKillsChildWhenParentDies is the end-to-end proof of
// the orphan fix at the level a unit test can reach: a child
// started with the pool's SysProcAttr dies when its parent exits,
// without anyone signalling it. The real `kill -9 sshvpn` case
// still needs the Tokyo live check (a test cannot kill -9 its own
// parent and report back).
func TestPdeathsigKillsChildWhenParentDies(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "sleeper.pid")
	bin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(bin, "-test.run", `^TestPdeathLauncher$`)
	cmd.Env = append(os.Environ(),
		"GO_TEST_PDEATH_LAUNCHER=1",
		"GO_TEST_PDEATH_PIDFILE="+pidFile)
	if err := cmd.Run(); err != nil {
		t.Fatalf("launcher run: %v", err)
	}
	pids := readPIDs(t, pidFile)
	if len(pids) == 0 {
		t.Fatal("launcher never recorded a sleeper pid")
	}
	assertProcessGone(t, pids[0], 5*time.Second)
}
