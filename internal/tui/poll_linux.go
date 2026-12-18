//go:build linux

package tui

import (
	"syscall"
	"time"
	"unsafe"
)

type pollFd struct {
	fd      int32
	events  int16
	revents int16
}

const pollIn = 0x1

// waitReadable waits up to timeout for fd to become readable. It uses
// ppoll, which every Linux architecture has (arm64, riscv64 and loong64
// have no poll syscall; see internal/tun/poll_linux_ppoll.go).
func waitReadable(fd int, timeout time.Duration) (bool, error) {
	fds := []pollFd{{fd: int32(fd), events: pollIn}}
	ts := syscall.NsecToTimespec(int64(timeout))
	n, _, errno := syscall.Syscall6(syscall.SYS_PPOLL,
		uintptr(unsafe.Pointer(&fds[0])), 1, uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
	if errno == syscall.EINTR {
		return false, nil
	}
	if errno != 0 {
		return false, errno
	}
	return n > 0, nil
}
