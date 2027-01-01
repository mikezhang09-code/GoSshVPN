package proc

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestFakeSleeper is not a real test: it is a long-lived process used
// by the live IsSSHVPNProcess tests. The test binary is copied to a
// file named "sshvpn" or "ssh" and re-executed with
// GO_TEST_PROC_SLEEPER=1; argv[0] is then that name.
func TestFakeSleeper(t *testing.T) {
	if os.Getenv("GO_TEST_PROC_SLEEPER") != "1" {
		return
	}
	select {}
}

func TestParseCmdline(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want []string
	}{
		{"normal", []byte("sshvpn\x00up\x00"), []string{"sshvpn", "up"}},
		{"no trailing NUL", []byte("sshvpn\x00up"), []string{"sshvpn", "up"}},
		{"empty", []byte{}, nil},
		{"only NULs", []byte("\x00\x00"), nil},
		{"single arg", []byte("sleep\x00"), []string{"sleep"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseCmdline(tc.raw)
			if len(got) != len(tc.want) {
				t.Fatalf("parseCmdline = %q, want %q", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("parseCmdline = %q, want %q", got, tc.want)
				}
			}
		})
	}
}

func TestMatchSSHVPNArgv(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want bool
	}{
		{"sshvpn bare", []string{"sshvpn", "up"}, true},
		{"sshvpn abs path", []string{"/usr/local/bin/sshvpn", "up"}, true},
		{"sshvpn no args", []string{"sshvpn"}, true},
		{"pool ssh child", []string{"ssh", "-F", "/dev/null", "-N", "-D", "127.0.0.1:1080", "-o", "BatchMode=yes", "root@203.0.113.1"}, true},
		{"pool ssh child abs path", []string{"/usr/bin/ssh", "-F", "/dev/null", "-N", "-D", "127.0.0.1:1080", "root@203.0.113.1"}, true},
		{"ssh without -F marker", []string{"ssh", "-N", "-D", "127.0.0.1:1080", "root@203.0.113.1"}, false},
		{"ssh without -N", []string{"ssh", "-F", "/dev/null", "-D", "127.0.0.1:1080", "root@203.0.113.1"}, false},
		{"ssh without -D", []string{"ssh", "-F", "/dev/null", "-N", "root@203.0.113.1"}, false},
		{"ssh -F other file", []string{"ssh", "-F", "/home/u/.ssh/config", "-N", "-D", "127.0.0.1:1080", "root@203.0.113.1"}, false},
		{"plain ssh session", []string{"ssh", "root@203.0.113.1"}, false},
		{"sleep", []string{"sleep", "60"}, false},
		{"similar name sshvpn2", []string{"sshvpn2", "up"}, false},
		{"similar name mysshvpn", []string{"mysshvpn"}, false},
		{"similar name sshx", []string{"sshx", "-F", "/dev/null", "-N", "-D", "127.0.0.1:1", "root@h"}, false},
		{"empty argv", nil, false},
		{"empty argv0", []string{""}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchSSHVPNArgv(tc.argv); got != tc.want {
				t.Fatalf("matchSSHVPNArgv(%q) = %v, want %v", tc.argv, got, tc.want)
			}
		})
	}
}

// startNamedSleeper runs a process whose argv[0] is name and whose
// arguments are args. name "sshvpn" is served by bash exec -a (a
// plain sleep); anything else is served by a copy of this test
// binary named `name` running TestFakeSleeper, so the full pool ssh
// argument shape can be carried. The caller must kill the returned
// command's process.
func startNamedSleeper(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	if name == "sshvpn" {
		cmd := exec.Command("bash", "-c", "exec -a sshvpn sleep 300")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start sshvpn sleeper: %v", err)
		}
		return cmd
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("read test binary: %v", err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatalf("copy test binary: %v", err)
	}
	// "--" ends the test binary's own flag parsing: the pool ssh
	// arguments that follow (-F /dev/null -N -D ...) are then
	// plain argv for the matcher to inspect, instead of being
	// rejected as undefined test flags.
	cmdArgs := append([]string{"-test.run", `^TestFakeSleeper$`, "--"}, args...)
	cmd := exec.Command(path, cmdArgs...)
	cmd.Env = append(os.Environ(), "GO_TEST_PROC_SLEEPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s sleeper: %v", name, err)
	}
	return cmd
}

func waitForCmdline(t *testing.T, pid int, wantBase string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if argv := Argv(pid); len(argv) > 0 && filepath.Base(argv[0]) == wantBase {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("pid %d never got cmdline with argv[0] %q (got %q)", pid, wantBase, Argv(pid))
}

func TestIsSSHVPNProcessLive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("argv checks need /proc; see TestIsSSHVPNProcessWindows")
	}
	// Unrelated process: must not match.
	sleep := exec.Command("sleep", "60")
	if err := sleep.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() { _ = sleep.Process.Kill() }()
	if IsSSHVPNProcess(sleep.Process.Pid) {
		t.Fatalf("IsSSHVPNProcess(sleep pid %d) = true, want false", sleep.Process.Pid)
	}

	// This test process itself: argv[0] is the test binary, not sshvpn.
	if IsSSHVPNProcess(os.Getpid()) {
		t.Fatalf("IsSSHVPNProcess(own pid) = true, want false")
	}

	// A process named sshvpn: must match. This is the pid-reuse
	// guard's positive case — a live sshvpn really is recognised.
	svpn := startNamedSleeper(t, "sshvpn")
	defer func() { _ = svpn.Process.Kill() }()
	waitForCmdline(t, svpn.Process.Pid, "sshvpn")
	if !IsSSHVPNProcess(svpn.Process.Pid) {
		t.Fatalf("IsSSHVPNProcess(sshvpn pid %d) = false, want true (argv %q)", svpn.Process.Pid, Argv(svpn.Process.Pid))
	}

	// A pool ssh child (argv[0] "ssh" + the pool's launch
	// signature): must match.
	ssh := startNamedSleeper(t, "ssh", "-F", "/dev/null", "-N", "-D", "127.0.0.1:1080", "root@203.0.113.1")
	defer func() { _ = ssh.Process.Kill() }()
	waitForCmdline(t, ssh.Process.Pid, "ssh")
	if !IsSSHVPNProcess(ssh.Process.Pid) {
		t.Fatalf("IsSSHVPNProcess(ssh child pid %d) = false, want true (argv %q)", ssh.Process.Pid, Argv(ssh.Process.Pid))
	}

	// Same name but without the pool signature: must not match.
	plain := startNamedSleeper(t, "ssh", "root@203.0.113.1")
	defer func() { _ = plain.Process.Kill() }()
	waitForCmdline(t, plain.Process.Pid, "ssh")
	if IsSSHVPNProcess(plain.Process.Pid) {
		t.Fatalf("IsSSHVPNProcess(plain ssh pid %d) = true, want false (argv %q)", plain.Process.Pid, Argv(plain.Process.Pid))
	}

	// Nonexistent pid: must not match.
	if IsSSHVPNProcess(1 << 22) {
		t.Fatal("IsSSHVPNProcess(huge pid) = true, want false")
	}
}
