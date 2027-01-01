package main

import (
	"fmt"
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

var procSetConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

// readSecret prints prompt and reads one line from the console with
// echo turned off.
func readSecret(prompt string) (string, error) {
	h := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return "", err
	}
	const enableEchoInput = 0x4
	if r, _, err := procSetConsoleMode.Call(uintptr(h), uintptr(mode&^enableEchoInput)); r == 0 {
		return "", err
	}
	defer procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	fmt.Fprint(os.Stderr, prompt)
	line, err := readLineFrom(os.Stdin)
	fmt.Fprintln(os.Stderr)
	return line, err
}

// daemonStartCmd is the command that starts the daemon here, for hints.
const daemonStartCmd = "sshvpn start"
