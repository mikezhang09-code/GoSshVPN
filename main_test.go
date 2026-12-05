package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func writePIDFile(t *testing.T, pid int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sshvpn.pid")
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", pid)), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestReadPID verifies the PID-reuse guard: a pidfile naming a live
// but unrelated process (or a dead pid) must not read as "sshvpn
// running", or a stale pidfile could block `up` forever after the
// pid is reused.
func TestReadPID(t *testing.T) {
	// Missing file.
	if pid, alive := readPID(filepath.Join(t.TempDir(), "missing")); alive || pid != 0 {
		t.Fatalf("readPID(missing) = (%d, %v), want (0, false)", pid, alive)
	}

	// Garbage content.
	garbage := filepath.Join(t.TempDir(), "garbage")
	if err := os.WriteFile(garbage, []byte("not-a-pid\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if pid, alive := readPID(garbage); alive || pid != 0 {
		t.Fatalf("readPID(garbage) = (%d, %v), want (0, false)", pid, alive)
	}

	// Live but unrelated process (sleep): pid returned, not alive.
	sleep := exec.Command("sleep", "60")
	if err := sleep.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() { _ = sleep.Process.Kill() }()
	path := writePIDFile(t, sleep.Process.Pid)
	if pid, alive := readPID(path); alive {
		t.Fatalf("readPID(sleep pid %d) = (%d, true), want alive=false", sleep.Process.Pid, pid)
	}

	// Dead pid: not alive.
	done := exec.Command("true")
	if err := done.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	path = writePIDFile(t, done.Process.Pid)
	if pid, alive := readPID(path); alive {
		t.Fatalf("readPID(dead pid %d) = (%d, true), want alive=false", done.Process.Pid, pid)
	}

	// A process that really is named sshvpn: alive. bash exec -a
	// runs sleep with argv[0] "sshvpn".
	svpn := exec.Command("bash", "-c", "exec -a sshvpn sleep 300")
	if err := svpn.Start(); err != nil {
		t.Fatalf("start sshvpn sleeper: %v", err)
	}
	defer func() { _ = svpn.Process.Kill() }()
	// Wait until the exec has happened: bash starts with its own
	// cmdline ("bash -c ...") and only becomes "sshvpn" once it
	// execs into sleep, so a merely non-empty cmdline is not
	// enough.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", svpn.Process.Pid)); err == nil && len(b) > 7 && string(b[:7]) == "sshvpn\x00" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sshvpn sleeper pid %d never got a cmdline", svpn.Process.Pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
	path = writePIDFile(t, svpn.Process.Pid)
	if pid, alive := readPID(path); !alive || pid != svpn.Process.Pid {
		t.Fatalf("readPID(sshvpn pid) = (%d, %v), want (%d, true)", pid, alive, svpn.Process.Pid)
	}
}
