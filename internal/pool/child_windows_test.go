package pool

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// init turns this test binary into the fake ssh when it runs as
// ssh.exe (installFakeSSH copies it there). It runs before the
// testing package parses flags, so ssh's own flags (-F, -N, -D)
// never reach the test flag parser.
func init() {
	if os.Getenv("GO_TEST_FAKE_SSH") != "1" {
		return
	}
	if !strings.EqualFold(filepath.Base(os.Args[0]), "ssh.exe") && !strings.EqualFold(filepath.Base(os.Args[0]), "ssh") {
		return
	}
	fakeSSHMain(os.Args[1:])
	os.Exit(0)
}

// installFakeSSH puts a copy of this test binary named ssh.exe first
// on PATH; the init func above makes it behave like ssh.
func installFakeSSH(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	bin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	src, err := os.Open(bin)
	if err != nil {
		t.Fatalf("open test binary: %v", err)
	}
	defer src.Close()
	dst, err := os.Create(filepath.Join(dir, "ssh.exe"))
	if err != nil {
		t.Fatalf("create fake ssh.exe: %v", err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		t.Fatalf("copy fake ssh.exe: %v", err)
	}
	if err := dst.Close(); err != nil {
		t.Fatalf("close fake ssh.exe: %v", err)
	}
	t.Setenv("GO_TEST_FAKE_SSH", "1")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// terminatePID stops a fake ssh child (Windows has no SIGTERM).
func terminatePID(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}

// TestSSHChildSysProcAttr pins that ssh.exe never opens a console
// window of its own.
func TestSSHChildSysProcAttr(t *testing.T) {
	attr := sshSysProcAttr()
	if attr == nil || !attr.HideWindow || attr.CreationFlags&createNoWindow == 0 {
		t.Fatalf("sshSysProcAttr() = %+v, want HideWindow and CREATE_NO_WINDOW", attr)
	}
}

// TestJobLauncher is not a real test: it is the parent process for
// TestJobKillsChildWhenParentDies. It starts a sleeper, adopts it
// into the kill-on-close job exactly as launch adopts ssh.exe, and
// exits at once without stopping it.
func TestJobLauncher(t *testing.T) {
	if os.Getenv("GO_TEST_JOB_LAUNCHER") != "1" {
		return
	}
	bin, err := os.Executable()
	if err != nil {
		os.Exit(3)
	}
	cmd := exec.Command(bin, "-test.run", `^TestJobSleeper$`)
	cmd.Env = append(os.Environ(), "GO_TEST_JOB_LAUNCHER=", "GO_TEST_JOB_SLEEPER=1")
	cmd.SysProcAttr = sshSysProcAttr()
	if err := cmd.Start(); err != nil {
		os.Exit(3)
	}
	adoptChild(cmd)
	_ = os.WriteFile(os.Getenv("GO_TEST_JOB_PIDFILE"), []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o644)
	os.Exit(0)
}

// TestJobSleeper is not a real test: the long-lived child.
func TestJobSleeper(t *testing.T) {
	if os.Getenv("GO_TEST_JOB_SLEEPER") != "1" {
		return
	}
	time.Sleep(2 * time.Minute)
}

// TestJobKillsChildWhenParentDies is the Windows counterpart of the
// Linux Pdeathsig test: a child adopted into the job dies when its
// parent exits, without anyone stopping it.
func TestJobKillsChildWhenParentDies(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "sleeper.pid")
	bin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(bin, "-test.run", `^TestJobLauncher$`)
	cmd.Env = append(os.Environ(), "GO_TEST_JOB_LAUNCHER=1", "GO_TEST_JOB_PIDFILE="+pidFile)
	if err := cmd.Run(); err != nil {
		t.Fatalf("launcher run: %v", err)
	}
	pids := readPIDs(t, pidFile)
	if len(pids) == 0 {
		t.Fatal("launcher never recorded a sleeper pid")
	}
	assertProcessGone(t, pids[0], 10*time.Second)
}
