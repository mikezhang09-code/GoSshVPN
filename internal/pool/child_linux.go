package pool

import (
	"os/exec"
	"syscall"
)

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

// adoptChild is a no-op on Linux: Pdeathsig in sshSysProcAttr
// already ties the child's life to sshvpn's.
func adoptChild(*exec.Cmd) {}
