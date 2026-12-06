package pool

import (
	"syscall"
	"testing"
	"time"
)

// TestDisconnectsCountsTunnelExit pins the disconnect counter
// (Sprint D, D3): killing an established tunnel counts exactly one
// disconnect, and the supervisor relaunches it (the tunnel comes
// back healthy). The counter is what `sshvpn status` reports.
func TestDisconnectsCountsTunnelExit(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "listen")
	pidFile := t.TempDir() + "/pids"
	t.Setenv("GO_TEST_FAKE_SSH_PIDFILE", pidFile)

	cfg := testSSHConfig()
	cfg.PoolSize = 1
	p := New(cfg, testLogger())
	if err := p.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Stop is idempotent (CAS guard), so this also covers the
	// failure paths above; the explicit Stop before the leak check
	// below is what lets the test assert no child is left behind.
	defer p.Stop()
	if !p.WaitHealthy(8 * time.Second) {
		t.Fatal("no tunnel healthy within 8s")
	}
	if got := p.Disconnects(); got != 0 {
		t.Fatalf("Disconnects() = %d before any exit, want 0", got)
	}
	// Kill the established fake ssh: this is a disconnect, not a
	// launch failure.
	pid := waitForPIDs(t, pidFile, 1, 5*time.Second)[0]
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatalf("kill fake ssh %d: %v", pid, err)
	}
	assertProcessGone(t, pid, 5*time.Second)
	deadline := time.Now().Add(10 * time.Second)
	for p.Disconnects() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("Disconnects() stayed 0 for 10s after killing an established tunnel")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := p.Disconnects(); got != 1 {
		t.Fatalf("Disconnects() = %d after one tunnel exit, want 1", got)
	}
	// The supervisor relaunches: the tunnel must come back healthy
	// (FailUnknown exit => 1s backoff, then a fresh fake ssh).
	if !p.WaitHealthy(10 * time.Second) {
		t.Fatal("tunnel did not come back healthy after the disconnect (relaunch missing?)")
	}
	p.Stop()
	for _, pid := range readPIDs(t, pidFile) {
		assertProcessGone(t, pid, 5*time.Second)
	}
}

// TestDisconnectsIgnoresLaunchFailures pins the other side of the
// counter's definition: a launch that never came up is a launch
// failure, not a disconnect, so repeated launch failures must
// leave the counter at 0.
func TestDisconnectsIgnoresLaunchFailures(t *testing.T) {
	installFakeSSH(t)
	t.Setenv("GO_TEST_FAKE_SSH_MODE", "hang")
	pidFile := t.TempDir() + "/pids"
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
	// Wait for at least one launch to have happened, then let two
	// more launch cycles fail (500ms timeout + 1s backoff, then
	// 500ms + 2s backoff): several launch failures, zero
	// disconnects.
	waitForPIDs(t, pidFile, 1, 5*time.Second)
	time.Sleep(2500 * time.Millisecond)
	if got := p.Disconnects(); got != 0 {
		t.Fatalf("Disconnects() = %d after launch failures only, want 0", got)
	}
	// Stop via stopCh, not p.Stop(): same pre-existing launch/Stop
	// race as TestNudgeDuringLaunchShortensRetry (a launch is in
	// progress here), so the launch poll sees stopCh and kills its
	// own child. Assertions are judged only after the goroutines
	// joined, so the deferred listenerTimeout restore above cannot
	// race a supervisor still reading it.
	close(p.stopCh)
	p.wg.Wait()
	if got := p.Disconnects(); got != 0 {
		t.Fatalf("Disconnects() = %d after stop, want 0", got)
	}
	for _, pid := range readPIDs(t, pidFile) {
		assertProcessGone(t, pid, 5*time.Second)
	}
}
