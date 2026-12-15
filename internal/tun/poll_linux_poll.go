//go:build linux && (amd64 || 386 || arm || ppc64 || ppc64le || s390x || mips || mipsle || mips64 || mips64le)

package tun

import (
	"syscall"
	"time"
	"unsafe"
)

// pollOnce wraps poll(2) on architectures that have the poll syscall:
// it waits up to timeout for events on fds and returns the number of
// entries with nonzero revents (0 on timeout). Unlike syscall.Select
// it has no FD_SETSIZE ceiling — Select panics with an index out of
// range when the fd is >= 1024 (FdSet.Bits is [16]int64), which the
// old Read could hit if the process had many open fds. The TUN fd is
// opened early and is normally a low number, so the panic was
// unlikely in practice, but poll removes the limit entirely. Timeout
// is truncated to whole milliseconds. Architectures without poll
// (arm64, riscv64, loong64) use ppoll instead; see poll_linux_ppoll.go.
func pollOnce(fds []pollFd, timeout time.Duration) (int, error) {
	ms := int(timeout / time.Millisecond)
	n, _, errno := syscall.Syscall(syscall.SYS_POLL,
		uintptr(unsafe.Pointer(&fds[0])), uintptr(len(fds)), uintptr(ms))
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}
