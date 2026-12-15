//go:build linux && (arm64 || riscv64 || loong64)

package tun

import (
	"syscall"
	"time"
	"unsafe"
)

// pollOnce wraps ppoll(2) on architectures that have no poll syscall
// (arm64, riscv64, loong64 only ever got ppoll). Behaviour matches
// the poll variant in poll_linux_poll.go: waits up to timeout for
// events on fds, returns the number of entries with nonzero revents
// (0 on timeout), timeout truncated to whole milliseconds, and a
// negative timeout waits indefinitely (nil timespec). The signal
// mask is left unchanged (nil sigmask), same as poll.
func pollOnce(fds []pollFd, timeout time.Duration) (int, error) {
	ms := int64(timeout / time.Millisecond)
	var tsPtr unsafe.Pointer
	if ms >= 0 {
		ts := syscall.Timespec{Sec: ms / 1000, Nsec: (ms % 1000) * int64(time.Millisecond)}
		tsPtr = unsafe.Pointer(&ts)
	}
	n, _, errno := syscall.Syscall6(syscall.SYS_PPOLL,
		uintptr(unsafe.Pointer(&fds[0])), uintptr(len(fds)),
		uintptr(tsPtr), 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}
