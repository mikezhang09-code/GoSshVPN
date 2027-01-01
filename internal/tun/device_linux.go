package tun

import (
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"sshvpn/internal/log"
)

// Open creates a TUN device with the requested name (the kernel may assign
// a different name if it is taken; the actual name is returned).
func Open(name string, logger *log.Logger) (*Device, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var req [40]byte
	copy(req[0:16], name)
	req[16] = byte((iffTun | iffNoPI) & 0xff)
	req[17] = byte((iffTun | iffNoPI) >> 8)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIFF, uintptr(unsafe.Pointer(&req[0])))
	if errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, errno)
	}
	actual := strings.TrimRight(string(req[0:16]), "\x00")
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("set nonblock: %w", err)
	}
	return &Device{Name: actual, fd: fd, done: make(chan struct{}), log: logger}, nil
}

// pollFd mirrors struct pollfd (poll.h) for poll(2).
type pollFd struct {
	fd      int32
	events  int16
	revents int16
}

const (
	pollIn  = 0x1 // POLLIN: data available to read
	pollOut = 0x4 // POLLOUT: ready to write
)

// pollOnce (poll_linux_poll.go / poll_linux_ppoll.go) waits up to a
// timeout for events on pollFds; arm64/riscv64/loong64 have no poll
// syscall, so those use ppoll with identical behaviour.

// Read reads one packet from the TUN device, waiting up to readTimeout
// for data before re-checking for Close. It returns errDeviceClosed
// promptly after Close.
func (d *Device) Read(buf []byte) (int, error) {
	for {
		// Fast path: try non-blocking read first so bursts of queued
		// packets do not pay an extra poll(2) syscall per packet.
		if n, err := syscall.Read(d.fd, buf); err == nil {
			return n, nil
		} else if err != syscall.EAGAIN && err != syscall.EINTR {
			select {
			case <-d.done:
				return 0, errDeviceClosed
			default:
			}
			return 0, err
		}
		// Wait for readability with poll(2). The stdlib syscall
		// package has no poll helper on Linux, so the syscall is
		// made directly; see pollOnce.
		pfd := pollFd{fd: int32(d.fd), events: pollIn}
		n, err := pollOnce([]pollFd{pfd}, readTimeout)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return 0, err
		}
		if n == 0 {
			// Timeout: check for Close.
			select {
			case <-d.done:
				return 0, errDeviceClosed
			default:
			}
			continue
		}
		n, err = syscall.Read(d.fd, buf)
		if err == syscall.EINTR || err == syscall.EAGAIN {
			continue
		}
		return n, err
	}
}

// writeTimeout is how long Write waits for the TUN queue to drain
// (POLLOUT) after an EAGAIN before giving up and returning the error.
// The queue only fills when the reader is stalled, so a short wait is
// enough; blocking forever would wedge the drain loop, and silently
// dropping would lose packets without the caller knowing.
const writeTimeout = 50 * time.Millisecond

// Write writes one packet to the TUN device. On EAGAIN (TUN queue
// full) it waits briefly for POLLOUT, bounded by Close, and retries
// once; if the queue is still full it returns EAGAIN so the caller
// can decide (log, drop, retry) instead of the packet vanishing
// silently.
func (d *Device) Write(pkt []byte) (int, error) {
	waited := false
	for {
		n, err := syscall.Write(d.fd, pkt)
		if err == syscall.EINTR {
			continue
		}
		if err == syscall.EAGAIN && !waited {
			waited = true
			if d.waitWritable(writeTimeout) {
				continue
			}
			select {
			case <-d.done:
				return 0, errDeviceClosed
			default:
				return 0, syscall.EAGAIN
			}
		}
		return n, err
	}
}

// waitWritable polls for POLLOUT for up to timeout, returning false on
// timeout or Close. It polls in short slices so Close interrupts the
// wait promptly instead of waiting out the whole timeout.
func (d *Device) waitWritable(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		slice := time.Until(deadline)
		if slice <= 0 {
			return false
		}
		if slice > 10*time.Millisecond {
			slice = 10 * time.Millisecond
		}
		pfd := pollFd{fd: int32(d.fd), events: pollOut}
		n, err := pollOnce([]pollFd{pfd}, slice)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return false
		}
		if n > 0 {
			return true
		}
		select {
		case <-d.done:
			return false
		default:
		}
	}
}

// Close closes the device. A non-persistent TUN interface is deleted by
// the kernel when the last file descriptor closes. Close interrupts a
// Read blocked in poll promptly.
func (d *Device) Close() error {
	select {
	case <-d.done:
	default:
		close(d.done)
	}
	return syscall.Close(d.fd)
}

// CheckSupported reports whether this platform can run TUN mode.
func CheckSupported() error { return nil }
