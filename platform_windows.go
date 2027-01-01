package main

import (
	"os"
	"syscall"
)

// stdinIsTerminal reports whether stdin is a console. A redirected
// stdin (file, pipe, NUL) has no console mode, so prompting is
// skipped there exactly as on Linux.
func stdinIsTerminal() bool {
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(os.Stdin.Fd()), &mode) == nil
}

// stopProcess stops a running sshvpn (legacy `down`). Windows has no
// SIGTERM for another process, so this is a hard stop; `down` is
// only used with the legacy `up`, which has nothing to restore in
// proxy mode.
func stopProcess(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}
