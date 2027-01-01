package main

import (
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
