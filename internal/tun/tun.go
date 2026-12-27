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
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"sshvpn/internal/config"
	"sshvpn/internal/log"
	"sshvpn/internal/proc"
)

const (
	tunSetIFF = 0x400454ca // TUNSETIFF
	iffTun    = 0x0001
	iffNoPI   = 0x1000
)

// gatewayStateFile records the pre-TUN default gateway so a crashed run
// can restore it. Written on Setup, removed on clean Teardown.
//
// The path is per profile (GatewayStateFile): the default profile
// keeps the historical /run/sshvpn-tun-gateway, any other profile
// gets /run/sshvpn-<profile>-tun-gateway, so two instances (or two
// netns runs) cannot overwrite or restore each other's gateway.
const gatewayStateFile = "/run/sshvpn-tun-gateway"

// GatewayStateFile returns the gateway state file path for profile.
// An empty profile keeps the historical unparameterized path, so
// profile-less configs keep reading state files written by older
// versions.
func GatewayStateFile(profile string) string {
	if profile == "" {
		return gatewayStateFile
	}
	return "/run/sshvpn-" + config.SanitizeProfile(profile) + "-tun-gateway"
}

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
// non-blocking and Read waits with poll(2), so Close can interrupt it
// promptly.
type Device struct {
	Name string
	fd   int
	done chan struct{}
	log  *log.Logger

	gateway    net.IP   // normal default gateway, recorded at Setup; nil for an interface default route
	iface      string   // physical interface carrying the pre-TUN default route, recorded at Setup
	gateway6   net.IP   // IPv6 default gateway, recorded at Setup/RebuildExceptions; nil when none
	iface6     string   // physical interface carrying the IPv6 default route
	exceptions []string // CIDRs given an exception route via the gateway (or device)
	// origDefault is the pre-TUN default route as re-addable `ip route`
	// arguments (after "default"), e.g. via, dev, proto, src, metric,
	// so teardown restores it exactly rather than as a bare
	// `via <gw> dev <iface>` (which lost DHCP's metric and could end
	// up next to the route the DHCP client re-adds on renewal).
	origDefault []string

	// Owner of the current TUN run, recorded in the state file so a
	// later instance can tell a live run's artefacts from a stale
	// crashed run's. Set with SetOwner before Setup.
	ownerPID     int
	ownerProfile string
	ownerKill    bool
	// stateFile is the per-profile gateway state file path, derived
	// from the profile in SetOwner. Empty until SetOwner runs, in
	// which case stateFileOrDefault falls back to the historical
	// unparameterized path.
	stateFile string
}

// SetOwner records who owns this TUN run (process id, profile name, and
// whether the kill switch is armed). It must be called before Setup;
// the values are written to the gateway state file.
func (d *Device) SetOwner(pid int, profile string, killSwitch bool) {
	d.ownerPID = pid
	d.ownerProfile = profile
	d.ownerKill = killSwitch
	d.stateFile = GatewayStateFile(profile)
}

// stateFileOrDefault returns the state file path for this device,
// falling back to the historical unparameterized path when SetOwner
// was never called.
func (d *Device) stateFileOrDefault() string {
	if d.stateFile != "" {
		return d.stateFile
	}
	return gatewayStateFile
}

// State describes a previous TUN run as recorded in the state file.
type State struct {
	Gateway    net.IP
	Iface      string // physical interface of the pre-TUN default route ("none" gateway case)
	Gateway6   net.IP // IPv6 default gateway at Setup time (nil when none)
	Iface6     string // physical interface of the IPv6 default route
	Exceptions []string
	// DefaultRoute is the pre-TUN default route's re-addable arguments
	// (see Device.origDefault); nil in state files written before it.
	DefaultRoute []string
	OwnerPID     int
	Profile      string
	KillSwitch   bool
	Started      string
}

// ReadState parses the gateway state file for profile. ok is false when
// the file does not exist, is unreadable, or has no gateway line. A gateway
// line of "none" means the pre-TUN default route had no gateway
// (point-to-point/interface route); Gateway is then nil but ok is
// still true, and the interface is in State.Iface.
func ReadState(profile string) (State, bool) {
	return readStateFile(GatewayStateFile(profile))
}

// readStateFile parses a gateway state file at path. Split out from
// ReadState for unit testing.
func readStateFile(path string) (State, bool) {
	var st State
	data, err := os.ReadFile(path)
	if err != nil {
		return st, false
	}
	sawGateway := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			kv := strings.TrimSpace(strings.TrimPrefix(line, "#"))
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "owner_pid":
				st.OwnerPID, _ = strconv.Atoi(strings.TrimSpace(v))
			case "profile":
				st.Profile = strings.TrimSpace(v)
			case "kill_switch":
				st.KillSwitch = strings.TrimSpace(v) == "true"
			case "started":
				st.Started = strings.TrimSpace(v)
			case "iface":
				st.Iface = strings.TrimSpace(v)
			case "gateway6":
				st.Gateway6 = net.ParseIP(strings.TrimSpace(v))
			case "iface6":
				st.Iface6 = strings.TrimSpace(v)
			case "default_route":
				st.DefaultRoute = strings.Fields(v)
			}
			continue
		}
		if !sawGateway {
			sawGateway = true
			// "none" records a default route with no gateway; the
			// interface is in the # iface= comment.
			if line == "none" {
				continue
			}
			if ip := net.ParseIP(line); ip != nil {
				st.Gateway = ip
				continue
			}
			// Unparseable first line: corrupt state file.
			return st, false
		}
		st.Exceptions = append(st.Exceptions, line)
	}
	if !sawGateway {
		return st, false
	}
	return st, true
}

// StateOwnerAlive reports whether the state file for profile names an
// owner process that is still running. A live owner means the nft
// table and routes belong to a running instance and must not be
// removed by cleanup. The owner pid is verified against
// /proc/<pid>/cmdline (proc.IsSSHVPNProcess), so a pid reused by an
// unrelated process after a crash/reboot cannot block cleanup — and
// a zombie owner, whose cmdline reads empty, does not count as alive.
func StateOwnerAlive(profile string) (bool, int) {
	return stateOwnerAliveAt(GatewayStateFile(profile))
}

// stateOwnerAliveAt is StateOwnerAlive over an explicit path, split
// out for unit testing.
func stateOwnerAliveAt(path string) (bool, int) {
	st, ok := readStateFile(path)
	if !ok || st.OwnerPID <= 0 {
		return false, 0
	}
	if !proc.Alive(st.OwnerPID) || !proc.IsSSHVPNProcess(st.OwnerPID) {
		return false, st.OwnerPID
	}
	return true, st.OwnerPID
}

// writeState writes the gateway state file for this device's profile.
// Format: first line is the gateway ("none" when the pre-TUN default
// route had no gateway), then `# key=value` comment lines (including
// `# iface=` when the physical interface is known), then one
// exception CIDR per line. Comment lines are skipped when the file
// is parsed, and line 1 stays the gateway for backward compatibility
// with older readers (and older state files without comments still
// parse).
func (d *Device) writeState() {
	d.writeStateTo(d.stateFileOrDefault())
}

// writeStateTo writes the gateway state file to path. Split out from
// writeState for unit testing.
func (d *Device) writeStateTo(path string) {
	var sb strings.Builder
	if d.gateway != nil {
		sb.WriteString(d.gateway.String() + "\n")
	} else {
		// No gateway: write the "none" sentinel, never "<nil>".
		// net.ParseIP("<nil>") is nil, so the old String() of a nil
		// gateway made the state file unparseable.
		sb.WriteString("none\n")
	}
	if d.iface != "" {
		fmt.Fprintf(&sb, "# iface=%s\n", d.iface)
	}
	if d.gateway6 != nil {
		fmt.Fprintf(&sb, "# gateway6=%s\n", d.gateway6.String())
	}
	if d.iface6 != "" {
		fmt.Fprintf(&sb, "# iface6=%s\n", d.iface6)
	}
	if len(d.origDefault) > 0 {
		fmt.Fprintf(&sb, "# default_route=%s\n", strings.Join(d.origDefault, " "))
	}
	if d.ownerPID > 0 {
		fmt.Fprintf(&sb, "# owner_pid=%d\n", d.ownerPID)
		fmt.Fprintf(&sb, "# profile=%s\n", d.ownerProfile)
		fmt.Fprintf(&sb, "# kill_switch=%v\n", d.ownerKill)
		fmt.Fprintf(&sb, "# started=%s\n", time.Now().UTC().Format(time.RFC3339))
	}
	for _, c := range d.exceptions {
		sb.WriteString(c + "\n")
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		d.log.Warn("write gateway state file failed", "err", err)
	}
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
// The returned address is the parsed IP's canonical form: an
// IPv4-mapped IPv6 address (::ffff:10.1.0.0) becomes the dotted-quad
// 10.1.0.0/32 — keeping the original string would make `ip` (and
// ParseCIDR) read "/32" as a 128-bit prefix length and mask the
// address away entirely.
func toCIDR(s string) string {
	if strings.Contains(s, "/") {
		return s
	}
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return s
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String() + "/32"
	}
	return ip.String() + "/128"
}

// exceptionRouteArgs returns the `ip route` nexthop arguments for an
// exception route: `via <gw> dev <iface>` when a gateway and a real
// physical interface are both known, `dev <iface>` for
// point-to-point/interface default routes with no gateway. The device
// is always pinned when known: a bare `via <gw>` lets the kernel
// resolve the nexthop through the routing table, and while the
// physical link is down that resolves through the default route —
// which in TUN mode is tun0 — installing a useless
// `via <gw> dev tun0` route that the kernel never re-resolves once
// the link comes back up (observed live: a flap rebuild during the
// down window wedged the tunnel until the route was fixed by hand).
// A nil gateway used to be formatted as `via <nil>`, which `ip`
// rejects — every exception route then failed and the tunnel endpoint
// became unreachable.
func exceptionRouteArgs(gw net.IP, iface string) []string {
	if gw != nil {
		if iface != "" {
			return []string{"via", gw.String(), "dev", iface}
		}
		return []string{"via", gw.String()}
	}
	return []string{"dev", iface}
}

// writeRouteLine appends one `route <op> <cidr> <spec...>` line to a
// batch script.
func writeRouteLine(sb *strings.Builder, op, cidr string, spec []string) {
	sb.WriteString("route ")
	sb.WriteString(op)
	sb.WriteString(" ")
	sb.WriteString(cidr)
	for _, s := range spec {
		sb.WriteString(" ")
		sb.WriteString(s)
	}
	sb.WriteString("\n")
}

// routeBatchScript renders the `ip -batch -` script for one operation
// ("add" or "del") over cidrs with a shared nexthop spec. For "add",
// each route is deleted first (same spec) so a stale same-spec route
// is replaced instead of failing with "File exists". An empty cidr
// list renders an empty script (the caller skips the invocation).
// Split out so the batch input is unit-testable without root or a
// real `ip` command.
func routeBatchScript(op string, cidrs []string, spec []string) string {
	var sb strings.Builder
	for _, c := range cidrs {
		if op == "add" {
			writeRouteLine(&sb, "del", c, spec)
		}
		writeRouteLine(&sb, op, c, spec)
	}
	return sb.String()
}

// runRouteBatch executes one `ip [-6] -force -batch -` invocation with
// script on stdin. -force keeps the batch going past per-line errors,
// so one duplicate add or missing delete cannot abort the other
// ~8000 routes (without it, `ip -batch` stops at the first error —
// verified live: a duplicate in the middle aborts the rest). The exit
// code is nonzero whenever ANY line failed, so stderr is filtered:
// "File exists" (adding a route that is already there) and "No such
// process" (deleting a route that is already gone) are expected and
// dropped; any other output is returned as an error. Callers that
// need certainty (the SSH host route) verify the result with
// routeExists instead of relying on the exit code.
func runRouteBatch(ipv6 bool, script string) error {
	args := []string{"-force", "-batch", "-"}
	if ipv6 {
		args = append([]string{"-6"}, args...)
	}
	cmd := exec.Command("ip", args...)
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if _, ok := err.(*exec.ExitError); ok {
		rest := filterBatchErrors(string(out))
		if rest == "" {
			return nil
		}
		return fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(rest))
	}
	return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
}

// filterBatchErrors drops the expected per-line failures from `ip
// -batch` stderr: "File exists" (adding a route that is already
// there) and "No such process" (deleting a route that is already
// gone), each followed by its "Command failed -:N" line. Anything
// else (bad gateway, missing device, syntax errors) is kept, so a
// real failure still surfaces. Split out for unit testing.
func filterBatchErrors(out string) string {
	var keep []string
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if strings.HasPrefix(line, "RTNETLINK answers: File exists") ||
			strings.HasPrefix(line, "RTNETLINK answers: No such process") {
			// Skip the following "Command failed -:N" line too.
			if i+1 < len(lines) && strings.HasPrefix(lines[i+1], "Command failed ") {
				i++
			}
			continue
		}
		if strings.TrimSpace(line) != "" {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

// splitCIDRs partitions CIDR/IP strings by address family, turning
// bare IPs into /32 (or /128) CIDRs first. Unparseable entries go to
// the IPv4 list: the `ip` command will reject them visibly rather
// than them being silently dropped.
func splitCIDRs(cidrs []string) (v4, v6 []string) {
	for _, c := range cidrs {
		cidr := toCIDR(c)
		_, n, err := net.ParseCIDR(cidr)
		if err != nil || n.IP.To4() != nil {
			v4 = append(v4, cidr)
		} else {
			v6 = append(v6, cidr)
		}
	}
	return v4, v6
}

// isIPv6CIDR reports whether s is an IPv6 CIDR or bare IPv6 address
// (unparseable input reports false, i.e. the IPv4 path).
func isIPv6CIDR(s string) bool {
	cidr := toCIDR(s)
	_, n, err := net.ParseCIDR(cidr)
	return err == nil && n.IP.To4() == nil
}

// DefaultRoute6 returns the IPv6 default gateway and device, parsed
// from `ip -6 route show default`. An empty table (no IPv6 default
// route, or IPv6 disabled) is an error; callers that treat IPv6 as
// optional skip the v6 exception routes in that case.
func DefaultRoute6() (net.IP, string, error) {
	out, err := exec.Command("ip", "-6", "route", "show", "default").Output()
	if err != nil {
		return nil, "", fmt.Errorf("ip -6 route show default: %w", err)
	}
	return parseDefaultRoute(string(out))
}

// discoverV6Exceptions returns the IPv6 gateway/interface for
// exception routes, or ("", "", reason) when IPv6 exceptions must be
// skipped. IPv6 is optional: callers log the reason and continue
// with IPv4 — a missing v6 gateway must never fail the v4 rebuild.
// The guards mirror the IPv4 flap-trap refusal: a route via the TUN
// device itself, or a bare gateway with no pinned device (which the
// kernel could resolve via the tunnel default while the link is
// down), is never installed.
func (d *Device) discoverV6Exceptions() (net.IP, string, string) {
	gw6, iface6, err := DefaultRoute6()
	if err != nil {
		return nil, "", fmt.Sprintf("no IPv6 default route: %v", err)
	}
	if gw6 == nil && iface6 == "" {
		return nil, "", "IPv6 default route has neither gateway nor device"
	}
	if d.Name != "" && iface6 == d.Name {
		return nil, "", fmt.Sprintf("IPv6 default route points at %s", d.Name)
	}
	if gw6 != nil && iface6 == "" {
		return nil, "", fmt.Sprintf("IPv6 gateway %s without a device", gw6.String())
	}
	return gw6, iface6, ""
}

// exceptionDests collects the exception-route destinations for Setup
// / RebuildExceptions: the SSH host, the management peers and the
// split-direct CIDRs, in that order.
func exceptionDests(sshHost string, direct []string, mgmtPeers []net.IP) []string {
	var dsts []string
	if sshHost != "" {
		dsts = append(dsts, sshHost)
	}
	for _, ip := range mgmtPeers {
		if ip != nil {
			dsts = append(dsts, ip.String())
		}
	}
	return append(dsts, direct...)
}

// Setup configures the device address/MTU, brings it up, installs
// exception routes for sshHost, mgmtPeers and direct CIDRs via the normal
// gateway, and points the main default route at the TUN device.
func (d *Device) Setup(address string, mtu int, sshHost string, direct []string, mgmtPeers []net.IP) error {
	gw, iface, err := DefaultRoute()
	if err != nil {
		return fmt.Errorf("find default gateway: %w", err)
	}
	d.gateway = gw
	d.iface = iface
	if out, err := exec.Command("ip", "route", "show", "default").Output(); err == nil {
		d.origDefault = parseDefaultRouteSpec(string(out))
	}

	// Exception routes via the normal gateway (or the physical
	// interface when there is no gateway), installed before the
	// default is moved so the SSH endpoint and the management session
	// stay reachable. One `ip -batch -` invocation per family
	// instead of one fork+exec per CIDR.
	//
	// IPv6 exception routes (Sprint C C1 item 6): the direct list may
	// hold IPv6 CIDRs, which previously got a (failing) `ip route
	// add` and no exception route at all. The v6 gateway is
	// discovered here; IPv6 is optional — no v6 gateway means no v6
	// exceptions, and that must never fail the v4 setup below.
	gw6, iface6, reason := d.discoverV6Exceptions()
	if reason != "" {
		d.log.Info("skipping IPv6 exception routes", "reason", reason)
	} else {
		d.gateway6, d.iface6 = gw6, iface6
	}
	dsts := exceptionDests(sshHost, direct, mgmtPeers)
	v4, v6 := splitCIDRs(dsts)
	if len(v4) > 0 {
		if err := runRouteBatch(false, routeBatchScript("add", v4, exceptionRouteArgs(gw, iface))); err != nil {
			d.log.Warn("IPv4 exception route batch failed", "err", err)
		}
	}
	if len(v6) > 0 && (gw6 != nil || iface6 != "") {
		if err := runRouteBatch(true, routeBatchScript("add", v6, exceptionRouteArgs(gw6, iface6))); err != nil {
			d.log.Warn("IPv6 exception route batch failed", "err", err)
		}
	}
	for _, c := range dsts {
		d.exceptions = append(d.exceptions, toCIDR(c))
	}
	// The SSH host route is fatal: without it the tunnel endpoint is
	// unreachable through the tunnel and TUN mode cannot work at all.
	// (Setup runs after the kill switch is armed, so failing here
	// leaves the machine offline-but-safe per tunmode.Start.)
	// Management peers and split-direct CIDRs stay best-effort: a
	// stale peer or a transiently unroutable CIDR must not abort an
	// otherwise working tunnel. The batch exit code cannot prove the
	// SSH host route landed (a single duplicate line fails the
	// batch), so verify the route itself.
	if sshHost != "" {
		checkGW, checkIface := gw, iface
		if isIPv6CIDR(sshHost) {
			checkGW, checkIface = gw6, iface6
		}
		if !d.routeExists(sshHost, checkGW, checkIface) {
			return fmt.Errorf("exception route for SSH host %s: not present after install", sshHost)
		}
	}

	// Record the gateway, owner and exception routes for crash
	// recovery, then move the default route.
	d.writeState()
	if err := run("ip", "addr", "add", address, "dev", d.Name); err != nil {
		return fmt.Errorf("ip addr add: %w", err)
	}
	if err := run("ip", "link", "set", "dev", d.Name, "up", "mtu", fmt.Sprintf("%d", mtu)); err != nil {
		return fmt.Errorf("ip link set up: %w", err)
	}
	// Replace the main default route with one via the TUN device.
	// Delete exactly the recorded route (a second default, e.g. on
	// another NIC, stays); fall back to the first default.
	if len(d.origDefault) == 0 || run("ip", append([]string{"route", "del", "default"}, d.origDefault...)...) != nil {
		runOK("ip", "route", "del", "default")
	}
	if err := run("ip", "route", "add", "default", "dev", d.Name); err != nil {
		return fmt.Errorf("ip route add default dev %s: %w", d.Name, err)
	}
	gwStr := "none"
	if gw != nil {
		gwStr = gw.String()
	}
	d.log.Info("TUN routing installed", "dev", d.Name, "addr", address, "gateway", gwStr, "iface", iface, "exceptions", len(d.exceptions))
	return nil
}

// Teardown restores the original default route, removes the exception
// routes, and brings the device down. The interface itself is deleted by
// the kernel when the device file is closed.
func (d *Device) Teardown() {
	if d.gateway != nil || d.iface != "" {
		runOK("ip", "route", "del", "default", "dev", d.Name)
		restoreDefault(d.origDefault, d.gateway, d.iface)
	}
	v4, v6 := splitCIDRs(d.exceptions)
	if len(v4) > 0 {
		// No recorded gateway/interface: delete bare, matching any
		// nexthop.
		var spec []string
		if d.gateway != nil || d.iface != "" {
			spec = exceptionRouteArgs(d.gateway, d.iface)
		}
		_ = runRouteBatch(false, routeBatchScript("del", v4, spec))
	}
	if len(v6) > 0 {
		var spec6 []string
		if d.gateway6 != nil || d.iface6 != "" {
			spec6 = exceptionRouteArgs(d.gateway6, d.iface6)
		}
		_ = runRouteBatch(true, routeBatchScript("del", v6, spec6))
	}
	d.exceptions = nil
	runOK("ip", "link", "set", "dev", d.Name, "down")
	runOK("ip", "addr", "flush", "dev", d.Name)
	_ = os.Remove(d.stateFileOrDefault())
}

// CleanupAll removes TUN routing artefacts for a given interface without
// needing an open device, and restores the default route from the gateway
// state file for profile when available. It also removes the exception routes recorded
// in the state file. Used on startup (stale artefacts from a crashed run)
// and by the `cleanup` command. If the state file is missing the default
// route cannot be restored automatically; the caller should re-add it by
// hand.
//
// Only this profile's state file is read or removed: another
// profile's crashed run keeps its own gateway record, so its
// cleanup can still restore its own default route.
func CleanupAll(iface, profile string) {
	st, ok := ReadState(profile)
	var exceptions []string
	if ok {
		exceptions = st.Exceptions
	}
	runOK("ip", "route", "del", "default", "dev", iface)
	if ok {
		v4, v6 := splitCIDRs(exceptions)
		if len(v4) > 0 {
			var spec []string
			if st.Gateway != nil || st.Iface != "" {
				spec = exceptionRouteArgs(st.Gateway, st.Iface)
			}
			_ = runRouteBatch(false, routeBatchScript("del", v4, spec))
		}
		if len(v6) > 0 {
			var spec6 []string
			if st.Gateway6 != nil || st.Iface6 != "" {
				spec6 = exceptionRouteArgs(st.Gateway6, st.Iface6)
			}
			_ = runRouteBatch(true, routeBatchScript("del", v6, spec6))
		}
	}
	if ok && (st.Gateway != nil || st.Iface != "") {
		restoreDefault(st.DefaultRoute, st.Gateway, st.Iface)
		_ = os.Remove(GatewayStateFile(profile))
	}
	runOK("ip", "link", "set", "dev", iface, "down")
	runOK("ip", "addr", "flush", "dev", iface)
}

// DefaultRoute returns the default gateway and the device carrying the
// default route, parsed from `ip route show default`. The device is
// empty when no default route exists.
func DefaultRoute() (net.IP, string, error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return nil, "", fmt.Errorf("ip route show default: %w", err)
	}
	return parseDefaultRoute(string(out))
}

// parseDefaultRoute extracts gateway + device from `ip route` output.
// It is split out for unit testing.
func parseDefaultRoute(out string) (net.IP, string, error) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		var gw net.IP
		dev := ""
		for i, tok := range f {
			if tok == "via" && i+1 < len(f) {
				gw = net.ParseIP(f[i+1])
			}
			if tok == "dev" && i+1 < len(f) {
				dev = f[i+1]
			}
		}
		if gw != nil {
			return gw, dev, nil
		}
		// "default dev tun0" (no gateway): return the device with no gw.
		if dev != "" {
			return nil, dev, nil
		}
	}
	return nil, "", fmt.Errorf("no default gateway found")
}

// parseDefaultRouteSpec returns the re-addable arguments (after
// "default") of the default route that parseDefaultRoute picks from the
// same output: the first with a gateway, else the first with a device.
// Only attributes `ip route add` takes back are kept (via, dev, proto,
// src, metric, scope, onlink); display-only ones (linkdown, dead,
// offload, pref...) are dropped. Nil when there is no default route.
func parseDefaultRouteSpec(out string) []string {
	var pick []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		hasVia, hasDev := false, false
		for _, tok := range f {
			hasVia = hasVia || tok == "via"
			hasDev = hasDev || tok == "dev"
		}
		if hasVia {
			pick = f
			break
		}
		if hasDev && pick == nil {
			pick = f
		}
	}
	if pick == nil {
		return nil
	}
	var spec []string
	for i := 1; i < len(pick); i++ {
		switch tok := pick[i]; tok {
		case "via", "dev", "proto", "src", "metric", "scope":
			if i+1 < len(pick) {
				spec = append(spec, tok, pick[i+1])
				i++
			}
		case "onlink":
			spec = append(spec, tok)
		}
	}
	return spec
}

// specMatches reports whether a recorded default route spec still has
// the given gateway and device, i.e. it is still the right route to put
// back. A network change in between (new gateway or interface) makes
// the recording stale.
func specMatches(spec []string, gw net.IP, iface string) bool {
	var via, dev string
	for i := 0; i+1 < len(spec); i++ {
		switch spec[i] {
		case "via":
			via = spec[i+1]
		case "dev":
			dev = spec[i+1]
		}
	}
	if gw == nil {
		if via != "" {
			return false
		}
	} else if ip := net.ParseIP(via); ip == nil || !ip.Equal(gw) {
		return false
	}
	return iface == "" || dev == iface
}

// restoreDefault puts the pre-TUN default route back: the recorded
// route exactly when it still matches the gateway and device, else a
// bare `via <gw> dev <iface>`. It never adds a second default via the
// same gateway: when the exact add fails because the DHCP client
// already re-added the route, or a stale src makes it invalid, the
// bare route is added only if no default via that gateway exists.
func restoreDefault(orig []string, gw net.IP, iface string) {
	bare := exceptionRouteArgs(gw, iface)
	if len(orig) > 0 && specMatches(orig, gw, iface) {
		if run("ip", append([]string{"route", "add", "default"}, orig...)...) == nil {
			return
		}
	}
	out, err := exec.Command("ip", append([]string{"route", "show", "default"}, bare...)...).Output()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		return
	}
	runOK("ip", append([]string{"route", "add", "default"}, bare...)...)
}

// InterfaceAddr returns the primary IPv4 address of an interface,
// parsed from `ip -4 addr show dev <iface>`.
func InterfaceAddr(iface string) (net.IP, error) {
	out, err := exec.Command("ip", "-4", "addr", "show", "dev", iface).Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) >= 2 && f[0] == "inet" {
			if ip, _, err := net.ParseCIDR(f[1]); err == nil {
				return ip, nil
			}
		}
	}
	return nil, fmt.Errorf("no IPv4 address on %s", iface)
}

// FlapRetryWarnInterval bounds how often the flap-trap rebuild
// retry logs its failure: while the link is genuinely down the
// watcher fires every 2s and every rebuild fails, so an
// unthrottled WARN would repeat every tick (052002f noise). The
// first failure logs at once; repeats are dropped for this long,
// then one reminder per interval (see log.WarnThrottled). Shared
// by RebuildExceptions and the tunmode watcher callback, which
// report the same failure under the same message.
const FlapRetryWarnInterval = 30 * time.Second

// RebuildExceptions re-installs the exception routes (SSH endpoint,
// management peers, split direct CIDRs) via a new gateway after the
// network changed (new default gateway or new interface address). The
// old exception routes via the previous gateway are removed first, the
// gateway and state file are updated, and the default route via the TUN
// device is left untouched. It is a no-op returning nil when nothing
// changed.
//
// gw may be nil and iface may be a new physical interface, both from
// the network watcher. A nil gateway with a real physical interface
// means the new network has an interface default route: exception
// routes go `dev <iface>`. A nil gateway with no interface (or the
// TUN device itself) means the gateway is undiscoverable — the route
// to the SSH host falls through tun0 — so the last-known pair
// recorded at Setup is reused: it is the only gateway that ever
// worked for this run, and the watcher only fires when the network
// actually changed.
func (d *Device) RebuildExceptions(gw net.IP, iface string, sshHost string, direct []string, mgmtPeers []net.IP) error {
	if gw == nil && (iface == "" || iface == d.Name) {
		gw = d.gateway
		iface = d.iface
		if gw == nil && iface == "" {
			return fmt.Errorf("no gateway for exception rebuild (and no gateway or interface recorded)")
		}
		if gw != nil {
			d.log.Info("exception rebuild using last-known gateway", "gateway", gw.String())
		} else {
			d.log.Info("exception rebuild using last-known interface (no gateway)", "iface", iface)
		}
	}
	// Never install an exception route the kernel could resolve via
	// the TUN device: a bare `via <gw>` (no usable physical device
	// to pin) resolves through the default route while the link is
	// down, i.e. via tun0, and the bad route then persists after the
	// link recovers. Refuse instead — the watcher fires again when
	// the link comes back up (link state / exception route are part
	// of the fingerprint) and the rebuild is retried with a real
	// device.
	if gw != nil && (iface == "" || iface == d.Name) {
		return fmt.Errorf("no physical interface for exception rebuild (gateway %s, iface %q): refusing a route that could resolve via %s", gw.String(), iface, d.Name)
	}
	// Discover the IPv6 default route fresh: the watcher only tracks
	// the IPv4 fingerprint, so the v6 gateway is re-read on every
	// rebuild. On discovery failure the existing v6 routes (if any)
	// are left alone — a transient `ip` failure must not delete
	// working routes, and must never fail the v4 rebuild below.
	gw6, iface6, reason := d.discoverV6Exceptions()
	v6ok := reason == ""
	if !v6ok {
		d.log.Info("skipping IPv6 exception routes", "reason", reason)
		gw6, iface6 = d.gateway6, d.iface6
	}
	// Same gateway/interface as before is not enough to skip the rebuild: the
	// kernel flushes static routes via an interface when it goes
	// down, so the routes may be gone even though the gateway is
	// unchanged. Only skip when the SSH-endpoint route is actually
	// present via this gateway (or device) on a real device (routeExists also
	// rejects a route the kernel resolved via tun0 while the link
	// was still down). The check uses the SSH host's own family:
	// an IPv6 endpoint is checked against the v6 gateway.
	if sshHost != "" {
		checkGW, checkIface := gw, iface
		oldGW, oldIface := d.gateway, d.iface
		if isIPv6CIDR(sshHost) {
			checkGW, checkIface = gw6, iface6
			oldGW, oldIface = d.gateway6, d.iface6
		}
		if gatewayEqual(oldGW, checkGW) && oldIface == checkIface && d.routeExists(sshHost, checkGW, checkIface) {
			return nil
		}
	}
	old, oldIface := d.gateway, d.iface
	old6, oldIface6 := d.gateway6, d.iface6
	// Phase 1: delete the old exception routes (both families, old
	// specs) in one batch each. When IPv6 discovery failed above,
	// the old v6 routes are left in place (see above).
	oldV4, oldV6 := splitCIDRs(d.exceptions)
	if len(oldV4) > 0 {
		_ = runRouteBatch(false, routeBatchScript("del", oldV4, exceptionRouteArgs(old, oldIface)))
	}
	if v6ok && len(oldV6) > 0 {
		var spec6 []string
		if old6 != nil || oldIface6 != "" {
			spec6 = exceptionRouteArgs(old6, oldIface6)
		}
		_ = runRouteBatch(true, routeBatchScript("del", oldV6, spec6))
	}
	d.exceptions = nil
	d.gateway = gw
	d.iface = iface
	if v6ok {
		d.gateway6, d.iface6 = gw6, iface6
	}
	// Phase 2: add the new exception routes (both families, new specs).
	dsts := exceptionDests(sshHost, direct, mgmtPeers)
	v4, v6 := splitCIDRs(dsts)
	if len(v4) > 0 {
		if err := runRouteBatch(false, routeBatchScript("add", v4, exceptionRouteArgs(gw, iface))); err != nil {
			// Throttled (D4-b): the flap trap retries this
			// every 2s while the link is down, and every
			// attempt fails the same way — one WARN per
			// tick drowns the log. First failure logs at
			// once, then one reminder per interval.
			d.log.WarnThrottled(FlapRetryWarnInterval, "exception route rebuild failed", "err", err)
		}
	}
	if v6ok && len(v6) > 0 && (gw6 != nil || iface6 != "") {
		if err := runRouteBatch(true, routeBatchScript("add", v6, exceptionRouteArgs(gw6, iface6))); err != nil {
			d.log.WarnThrottled(FlapRetryWarnInterval, "exception route rebuild failed (IPv6)", "err", err)
		}
	}
	for _, c := range dsts {
		d.exceptions = append(d.exceptions, toCIDR(c))
	}
	d.writeState()
	if gw != nil {
		d.log.Info("exception routes rebuilt", "gateway", gw.String(), "exceptions", len(d.exceptions))
	} else {
		d.log.Info("exception routes rebuilt", "gateway", "none", "iface", iface, "exceptions", len(d.exceptions))
	}
	return nil
}

// routeExists reports whether a route to dst via gw (or via iface
// when gw is nil) is installed on a real (non-TUN) device. The device
// matters: if the route was (re)built while the physical link was
// still down, the kernel resolves the gateway through the default
// route and the exception route ends up "via <gw> dev tun0" — present
// by gateway, but useless (packets loop back into the tunnel). Such a
// route must be rebuilt, not accepted. dst may be IPv4 or IPv6; the
// lookup uses `ip -6` for IPv6.
func (d *Device) routeExists(dst string, gw net.IP, iface string) bool {
	args := []string{"route", "show", dst}
	if isIPv6CIDR(dst) {
		args = append([]string{"-6"}, args...)
	}
	out, err := exec.Command("ip", args...).Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		var via, dev string
		for i, tok := range f {
			if tok == "via" && i+1 < len(f) {
				via = f[i+1]
			}
			if tok == "dev" && i+1 < len(f) {
				dev = f[i+1]
			}
		}
		if dev == "" {
			continue
		}
		if gw != nil {
			if via != gw.String() {
				continue
			}
		} else {
			// Interface route: no gateway, and the device must be
			// the physical interface, not a leftover via-route.
			if via != "" || dev != iface {
				continue
			}
		}
		return dev != d.Name
	}
	return false
}

// RouteTo returns the gateway and device the kernel would use to
// reach host, parsed from `ip route get <host>`. In TUN mode the main
// default route points at tun0, so the default route cannot tell us
// the physical gateway — the route to the SSH endpoint can. gw is nil
// when the host is directly connected (no gateway).
func RouteTo(host string) (net.IP, string, error) {
	out, err := exec.Command("ip", "route", "get", host).Output()
	if err != nil {
		return nil, "", fmt.Errorf("ip route get %s: %w", host, err)
	}
	return parseRouteGet(string(out))
}

// parseRouteGet extracts gateway + device from `ip route get` output.
// Split out for unit testing.
func parseRouteGet(out string) (net.IP, string, error) {
	lines := strings.Split(out, "\n")
	if len(lines) == 0 {
		return nil, "", fmt.Errorf("empty route output")
	}
	f := strings.Fields(lines[0])
	var gw net.IP
	dev := ""
	for i, tok := range f {
		if tok == "via" && i+1 < len(f) {
			gw = net.ParseIP(f[i+1])
		}
		if tok == "dev" && i+1 < len(f) {
			dev = f[i+1]
		}
	}
	if dev == "" {
		return nil, "", fmt.Errorf("no device in route output: %q", strings.TrimSpace(lines[0]))
	}
	return gw, dev, nil
}

// networkFingerprint captures the signals that say the physical
// network changed: the gateway/device the SSH endpoint is reached via,
// the gateway of any default route that has one (a DHCP client adds
// a second default when it hands out a new gateway while TUN is up —
// that gateway is the one exception routes must move to), the raw
// default-route table, the physical interface address, and the
// physical interface link state (a flap changes neither the address
// nor the routes, but it kills the tunnels). The main default route
// alone is not enough: in TUN mode it points at tun0 and never
// changes.
type networkFingerprint struct {
	sshGW     string
	sshDev    string
	newGW     string
	defRoutes string
	addr      string
	link      string
	excRoute  string // `ip route show <sshHost>`: the exception route itself; empty when it is gone
}

// localFault reports whether this fingerprint shows a local-path
// fault: the managed exception route is missing (the kernel
// flushes it when the physical link goes down — the flap-trap
// condition), or the physical interface itself reports DOWN.
// Either means packets to the SSH host cannot leave this machine,
// so a tunnel death observed now is local, not remote (Sprint D,
// D4-c). watchMissingRoute gates the route check: in proxy-only
// mode no exception route is ever installed, so a missing route
// there says nothing about the link.
func (fp networkFingerprint) localFault(watchMissingRoute bool) bool {
	if watchMissingRoute && fp.excRoute == "" {
		return true
	}
	return linkIsDown(fp.link)
}

// linkIsDown reports whether a parseLinkState result
// ("state,flags", e.g. "DOWN,BROADCAST,MULTICAST" or
// "UP,...,UP,LOWER_UP") shows the interface down. An empty or
// unknown link state is not down.
func linkIsDown(link string) bool {
	state, _, _ := strings.Cut(link, ",")
	return state == "DOWN"
}

// parseLinkState extracts the operstate + flags from `ip link show`
// output, e.g. "UP,LOWER_UP" or "DOWN". Split out for unit testing.
func parseLinkState(out string) string {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		state := ""
		flags := ""
		for i, tok := range f {
			if tok == "state" && i+1 < len(f) {
				state = f[i+1]
			}
			if strings.HasPrefix(tok, "<") && strings.HasSuffix(tok, ">") {
				flags = strings.Trim(tok, "<>")
			}
		}
		if state != "" || flags != "" {
			return state + "," + flags
		}
	}
	return ""
}

func currentFingerprint(sshHost string) networkFingerprint {
	var fp networkFingerprint
	gw, dev, err := RouteTo(sshHost)
	if err != nil {
		// No route to the SSH host (yet): fall back to the default
		// route so a later recovery is still a visible change.
		gw, dev, err = DefaultRoute()
	}
	if err == nil {
		if gw != nil {
			fp.sshGW = gw.String()
		}
		fp.sshDev = dev
		if addr, err := InterfaceAddr(dev); err == nil {
			fp.addr = addr.String()
		}
		if out, err := exec.Command("ip", "link", "show", "dev", dev).Output(); err == nil {
			fp.link = parseLinkState(string(out))
		}
	}
	if out, err := exec.Command("ip", "route", "show", "default").Output(); err == nil {
		fp.defRoutes = strings.TrimSpace(string(out))
		// First default with a gateway wins: in TUN mode the
		// tun0 default has none, so a DHCP-added default via
		// the new gateway is the one that matters.
		for _, line := range strings.Split(fp.defRoutes, "\n") {
			f := strings.Fields(line)
			for i, tok := range f {
				if tok == "via" && i+1 < len(f) {
					fp.newGW = f[i+1]
					break
				}
			}
			if fp.newGW != "" {
				break
			}
		}
	}
	// The exception route itself: the kernel flushes static routes
	// via an interface when it goes down and does not restore them,
	// so a vanished exception route must be a visible change even
	// when the gateway and address are unchanged.
	if sshHost != "" {
		if out, err := exec.Command("ip", "route", "show", sshHost).Output(); err == nil {
			fp.excRoute = strings.TrimSpace(string(out))
		}
	}
	return fp
}

// shouldFire reports whether the watcher must call onChange for a
// freshly polled fingerprint: any change fires, and so does an
// unchanged fingerprint while the exception route to the SSH host is
// missing — but only when the caller manages exception routes
// (watchMissingRoute). The second case is the flap trap: the kernel
// flushes the exception route when the physical link goes down, a
// rebuild attempted during the down window fails (the gateway is
// invalid while the interface is down), and once the link is back up
// the fingerprint is identical to the down state — the route is still
// gone, and the link/address signals all read off the tun0 fallback
// the route lookup falls through to — so a change-only watcher
// would never fire again and the tunnel would stay down
// indefinitely (observed live: 60s with no post-link-up fire, the
// exception route absent at every 0.5s poll). Retrying the rebuild
// on every tick while the route is missing closes that trap: the
// attempt fails harmlessly while the link is down and succeeds as
// soon as the link is back up. In proxy-only mode no exception route
// is ever installed, so a missing route alone must never fire there
// — otherwise the watcher would fire (and Nudge the pool) on every
// tick forever (observed live: "network change detected" every 2s
// with a stable fingerprint).
func shouldFire(prev, next networkFingerprint, watchMissingRoute bool) bool {
	if next != prev {
		return true
	}
	return watchMissingRoute && next.excRoute == ""
}

// WatchNetworkChanges polls the physical network fingerprint every
// interval and calls onChange (with the new physical gateway +
// device) when any part of it changes. The gateway passed is the one
// from a default route when there is one (e.g. a DHCP-added default
// via the new gateway), falling back to the gateway the SSH endpoint
// is reached via. It stops when ctx is done. The initial fingerprint
// is captured at start, so a change that happened before the watcher
// started is not reported. Intended for the network-switch recovery
// path: the caller rebuilds exception routes and nudges the pool to
// retry.
//
// localFault tells the caller whether the watcher currently sees a
// local-path fault (the managed exception route missing, or the
// physical interface down). The caller passes it to the pool so a
// tunnel death during the fault is classified local, not remote
// (D4-c): ssh cannot tell a reset caused by local link loss from a
// remote reset, and the error text alone reads remote.
//
// watchMissingRoute enables the flap-trap retry: fire on every tick
// while the exception route is missing, so a rebuild is retried until
// it succeeds. Pass true only when the caller installs exception
// routes (TUN mode); in proxy-only mode no exception route exists,
// and passing true would fire (and Nudge) on every tick forever.
func WatchNetworkChanges(ctx context.Context, interval time.Duration, sshHost string, watchMissingRoute bool, onChange func(gw net.IP, dev string, localFault bool)) {
	prev := currentFingerprint(sshHost)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		next := currentFingerprint(sshHost)
		if !shouldFire(prev, next, watchMissingRoute) {
			continue
		}
		prev = next
		gw := next.newGW
		if gw == "" {
			gw = next.sshGW
		}
		onChange(net.ParseIP(gw), next.sshDev, next.localFault(watchMissingRoute))
	}
}

func gatewayEqual(a, b net.IP) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(b)
}
