// Package tun opens and configures a TUN device and installs the routing
// that sends traffic through it.
//
// TUN mode uses the main routing table: the default route is pointed at
// the TUN device, and explicit routes keep the SSH endpoint, the
// management SSH session and split-tunnel direct destinations reachable
// via the normal gateway.
//
// This replaced an earlier fwmark policy-routing design. The fwmark
// approach was verified not to work in this environment: packets marked
// with fwmark in the nft route chain kept their original route (the mark
// is applied after the initial routing lookup and no re-route follows),
// so they never entered the TUN device and were dropped by the kill
// switch instead (confirmed with nft tracing and `ip route get ... mark`).
// Pointing the main default route at the device is deterministic and is
// the standard approach used by VPN clients.
//
// All system changes are tracked so they can be removed on shutdown. The
// pre-TUN default gateway is recorded in a state file so a crashed run
// can restore it via the `cleanup` command. Setup is idempotent: stale
// artefacts from a previous crashed run are removed first.
package tun

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"sshvpn/internal/log"
)

const (
	tunSetIFF = 0x400454ca // TUNSETIFF
	iffTun    = 0x0001
	iffNoPI   = 0x1000
)

// gatewayStateFile records the pre-TUN default gateway so a crashed run
// can restore it. Written on Setup, removed on clean Teardown.
const gatewayStateFile = "/run/sshvpn-tun-gateway"

// errDeviceClosed is returned by Read after Close.
var errDeviceClosed = errors.New("tun device closed")

// readTimeout is how long Read waits for a packet before re-checking
// for Close. It bounds shutdown latency; it does not delay packets,
// which are returned as soon as they arrive.
const readTimeout = 100 * time.Millisecond

// Device is an open TUN device.
//
// I/O uses raw syscalls, not os.File: Go's os.File poller rejects
// /dev/net/tun ("read /dev/net/tun: not pollable"), so the read loop
// spins on errors and never receives a packet. The fd is set
// non-blocking and Read waits with syscall.Select, so Close can
// interrupt it promptly.
type Device struct {
	Name string
	fd   int
	done chan struct{}
	log  *log.Logger

	gateway    net.IP   // normal default gateway, recorded at Setup
	exceptions []string // CIDRs given an exception route via the gateway
}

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

// Read reads one packet from the TUN device, waiting up to readTimeout
// for data before re-checking for Close. It returns errDeviceClosed
// promptly after Close.
func (d *Device) Read(buf []byte) (int, error) {
	for {
		// Wait for readability with Select. The stdlib syscall package
		// has no FDSet/FDZero helpers on Linux, so set the bit directly
		// (FdSet.Bits is [16]int64; FD_SETSIZE is 1024).
		var rfds syscall.FdSet
		rfds.Bits[d.fd/64] |= 1 << (uint(d.fd) % 64)
		tv := syscall.NsecToTimeval(int64(readTimeout))
		n, err := syscall.Select(d.fd+1, &rfds, nil, nil, &tv)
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

// Write writes one packet to the TUN device.
func (d *Device) Write(pkt []byte) (int, error) {
	for {
		n, err := syscall.Write(d.fd, pkt)
		if err == syscall.EINTR {
			continue
		}
		return n, err
	}
}

// Close closes the device. A non-persistent TUN interface is deleted by
// the kernel when the last file descriptor closes. Close interrupts a
// Read blocked in select promptly.
func (d *Device) Close() error {
	select {
	case <-d.done:
	default:
		close(d.done)
	}
	return syscall.Close(d.fd)
}

// run executes a command and returns a wrapped error with its stderr.
func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runOK executes a command, ignoring failures (used for best-effort
// cleanup of artefacts that may not exist).
func runOK(name string, args ...string) {
	_ = exec.Command(name, args...).Run()
}

// toCIDR turns a bare IP into a /32 (or /128) CIDR; CIDRs pass through.
func toCIDR(s string) string {
	if strings.Contains(s, "/") {
		return s
	}
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return s
	}
	bits := 32
	if ip.To4() == nil {
		bits = 128
	}
	return fmt.Sprintf("%s/%d", strings.TrimSpace(s), bits)
}

// Setup configures the device address/MTU, brings it up, installs
// exception routes for sshHost, mgmtPeers and direct CIDRs via the normal
// gateway, and points the main default route at the TUN device.
func (d *Device) Setup(address string, mtu int, sshHost string, direct []string, mgmtPeers []net.IP) error {
	gw, err := DefaultGateway()
	if err != nil {
		return fmt.Errorf("find default gateway: %w", err)
	}
	d.gateway = gw

	// Exception routes via the normal gateway, installed before the
	// default is moved so the SSH endpoint and the management session
	// stay reachable.
	addException := func(dst string) {
		cidr := toCIDR(dst)
		runOK("ip", "route", "del", cidr, "via", gw.String())
		if err := run("ip", "route", "add", cidr, "via", gw.String()); err != nil {
			d.log.Warn("exception route failed", "dst", cidr, "err", err)
			return
		}
		d.exceptions = append(d.exceptions, cidr)
	}
	if sshHost != "" {
		addException(sshHost)
	}
	for _, ip := range mgmtPeers {
		if ip != nil {
			addException(ip.String())
		}
	}
	for _, c := range direct {
		addException(c)
	}

	// Record the gateway and the exception routes for crash recovery, then
	// move the default route. State file format: first line is the gateway,
	// subsequent lines are the exception CIDRs (removed by CleanupAll).
	state := gw.String() + "\n" + strings.Join(d.exceptions, "\n")
	if len(d.exceptions) > 0 {
		state += "\n"
	}
	if err := os.WriteFile(gatewayStateFile, []byte(state), 0o644); err != nil {
		d.log.Warn("write gateway state file failed", "err", err)
	}
	if err := run("ip", "addr", "add", address, "dev", d.Name); err != nil {
		return fmt.Errorf("ip addr add: %w", err)
	}
	if err := run("ip", "link", "set", "dev", d.Name, "up", "mtu", fmt.Sprintf("%d", mtu)); err != nil {
		return fmt.Errorf("ip link set up: %w", err)
	}
	// Replace the main default route with one via the TUN device.
	runOK("ip", "route", "del", "default")
	if err := run("ip", "route", "add", "default", "dev", d.Name); err != nil {
		return fmt.Errorf("ip route add default dev %s: %w", d.Name, err)
	}
	d.log.Info("TUN routing installed", "dev", d.Name, "addr", address, "gateway", gw.String(), "exceptions", len(d.exceptions))
	return nil
}

// Teardown restores the original default route, removes the exception
// routes, and brings the device down. The interface itself is deleted by
// the kernel when the device file is closed.
func (d *Device) Teardown() {
	if d.gateway != nil {
		runOK("ip", "route", "del", "default")
		runOK("ip", "route", "add", "default", "via", d.gateway.String())
	}
	for _, cidr := range d.exceptions {
		runOK("ip", "route", "del", cidr, "via", d.gateway.String())
	}
	d.exceptions = nil
	runOK("ip", "link", "set", "dev", d.Name, "down")
	runOK("ip", "addr", "flush", "dev", d.Name)
	_ = os.Remove(gatewayStateFile)
}

// CleanupAll removes TUN routing artefacts for a given interface without
// needing an open device, and restores the default route from the gateway
// state file when available. It also removes the exception routes recorded
// in the state file. Used on startup (stale artefacts from a crashed run)
// and by the `cleanup` command. If the state file is missing the default
// route cannot be restored automatically; the caller should re-add it by
// hand.
func CleanupAll(iface string) {
	gw := ""
	var exceptions []string
	if data, err := os.ReadFile(gatewayStateFile); err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) > 0 && lines[0] != "" {
			gw = lines[0]
			exceptions = lines[1:]
		}
	}
	runOK("ip", "route", "del", "default", "dev", iface)
	if gw != "" {
		for _, cidr := range exceptions {
			if strings.TrimSpace(cidr) != "" {
				runOK("ip", "route", "del", strings.TrimSpace(cidr), "via", gw)
			}
		}
		runOK("ip", "route", "add", "default", "via", gw)
		_ = os.Remove(gatewayStateFile)
	}
	runOK("ip", "link", "set", "dev", iface, "down")
	runOK("ip", "addr", "flush", "dev", iface)
}

// DefaultGateway returns the default gateway of the main routing table
// (the normal, non-tunnel gateway).
func DefaultGateway() (net.IP, error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return nil, fmt.Errorf("ip route show default: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		for i, tok := range f {
			if tok == "via" && i+1 < len(f) {
				if ip := net.ParseIP(f[i+1]); ip != nil {
					return ip, nil
				}
			}
		}
	}
	return nil, fmt.Errorf("no default gateway found")
}
