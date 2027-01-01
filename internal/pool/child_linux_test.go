package pool

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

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

// terminatePID sends SIGTERM to a fake ssh child.
func terminatePID(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }
