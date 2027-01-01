package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/runstate"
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
	if runtime.GOOS == "windows" {
		t.Skip("uses bash exec -a and /proc cmdlines; Windows is covered by TestIsSSHVPNProcessWindows")
	}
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

// TestFormatStatus pins the `sshvpn status` output: the run_id and
// disconnects lines are always present (Sprint D, D3), with the
// values from the run-state file when it exists and "(unknown)"
// when it does not (e.g. an older version is running). The
// pre-existing lines are asserted verbatim so a formatting change
// cannot silently drop a field.
func TestFormatStatus(t *testing.T) {
	cfg := &config.Config{
		Profile: "test",
		SSH:     config.SSHConfig{User: "root", Host: "203.0.113.10", Port: 22, PoolSize: 2},
		SOCKS5:  config.ListenConfig{Listen: "127.0.0.1:1080"},
		HTTP:    config.ListenConfig{Listen: "127.0.0.1:8080"},
		DNS:     config.DNSConfig{Listen: "127.0.0.1:53"},
		Tun:     config.TunConfig{Enabled: false, Interface: "tun0", KillSwitch: true},
	}
	st := runstate.State{RunID: "20261206T084036-3e8f", PID: 16015, Disconnects: 2}
	want := `sshvpn is running (pid 16015)
  run_id: 20261206T084036-3e8f
  disconnects: 2
  profile: test
  ssh: root@203.0.113.10:22 (pool 2)
  socks5: 127.0.0.1:1080
  http: 127.0.0.1:8080
  dns: 127.0.0.1:53
  tun: false (iface tun0, kill_switch true)
`
	if got := formatStatus(cfg, 16015, st, true); got != want {
		t.Fatalf("formatStatus with state =\n%s\nwant\n%s", got, want)
	}
	wantUnknown := strings.Replace(want, "  run_id: 20261206T084036-3e8f\n  disconnects: 2\n", "  run_id: (unknown)\n  disconnects: (unknown)\n", 1)
	if got := formatStatus(cfg, 16015, runstate.State{}, false); got != wantUnknown {
		t.Fatalf("formatStatus without state =\n%s\nwant\n%s", got, wantUnknown)
	}
}
