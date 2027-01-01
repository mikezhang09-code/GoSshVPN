package proc

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestIsSSHVPNProcessWindows: on Windows only the image path is
// known, so a copy named sshvpn.exe matches, ssh.exe never does (no
// arguments to check the pool signature against), and a stopped
// process is neither alive nor a match.
func TestIsSSHVPNProcessWindows(t *testing.T) {
	if IsSSHVPNProcess(os.Getpid()) {
		t.Fatal("IsSSHVPNProcess(own test pid) = true, want false")
	}
	svpn := startNamedSleeper(t, "sshvpn.exe")
	defer func() { _ = svpn.Process.Kill() }()
	waitAlive(t, svpn.Process.Pid)
	if argv := Argv(svpn.Process.Pid); len(argv) != 1 || filepath.Base(argv[0]) != "sshvpn.exe" {
		t.Fatalf("Argv(sshvpn.exe) = %q", argv)
	}
	if !IsSSHVPNProcess(svpn.Process.Pid) {
		t.Fatal("IsSSHVPNProcess(sshvpn.exe) = false, want true")
	}
	ssh := startNamedSleeper(t, "ssh.exe", "-F", "NUL", "-N", "-D", "127.0.0.1:1080", "root@203.0.113.1")
	defer func() { _ = ssh.Process.Kill() }()
	waitAlive(t, ssh.Process.Pid)
	if IsSSHVPNProcess(ssh.Process.Pid) {
		t.Fatal("IsSSHVPNProcess(ssh.exe) = true, want false on Windows")
	}
	pid := svpn.Process.Pid
	_ = svpn.Process.Kill()
	_, _ = svpn.Process.Wait()
	if Alive(pid) || IsSSHVPNProcess(pid) {
		t.Fatalf("stopped pid %d still reported alive or sshvpn", pid)
	}
	if Alive(0) || Alive(-1) {
		t.Fatal("Alive accepted a non-positive pid")
	}
}

func waitAlive(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !Alive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("pid %d never became alive", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
