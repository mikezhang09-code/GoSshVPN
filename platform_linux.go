package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// stdinIsTerminal reports whether stdin is a real terminal. A character
// device check is not enough: /dev/null is one too, and prompting there
// would read EOF and silently skip.
func stdinIsTerminal() bool {
	var termios [64]byte
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), 0x5401, uintptr(unsafe.Pointer(&termios[0])))
	return errno == 0
}

// stopProcess asks a running sshvpn (legacy `down`) to shut down.
func stopProcess(pid int) { _ = syscall.Kill(pid, syscall.SIGTERM) }

// readSecret prints prompt and reads one line from the terminal with
// echo turned off.
func readSecret(prompt string) (string, error) {
	fd := os.Stdin.Fd()
	var orig syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&orig))); errno != 0 {
		return "", errno
	}
	noEcho := orig
	noEcho.Lflag &^= syscall.ECHO
	noEcho.Lflag |= syscall.ICANON | syscall.ECHONL
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&noEcho))); errno != 0 {
		return "", errno
	}
	defer syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&orig)))
	fmt.Fprint(os.Stderr, prompt)
	return readLineFrom(os.Stdin)
}

// daemonStartCmd is the command that starts the daemon here, for hints.
const daemonStartCmd = "sudo sshvpn daemon"
