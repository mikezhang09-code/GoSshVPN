// Package tunmode runs TUN full-VPN mode: it reads IP packets from the TUN
// device and dispatches them — TCP to the userspace TCP stack (relayed
// through the SSH tunnel pool), UDP/53 to the DNS-over-TCP service, other
// UDP to the badvpn-udpgw relay when one was detected, everything else
// dropped. Responses are written back to the TUN device.
package tunmode

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/dns"
	"sshvpn/internal/killswitch"
	"sshvpn/internal/log"
	"sshvpn/internal/pool"
	"sshvpn/internal/split"
	"sshvpn/internal/sysdns"
	"sshvpn/internal/tcpip"
	"sshvpn/internal/tun"
	"sshvpn/internal/udpgw"
)

// Mode is a running TUN mode instance.
type Mode struct {
	cfg    *config.Config
	pool   *pool.Pool
	dns    *dns.Server
	router *split.Router
	log    *log.Logger
	dev    *tun.Device
	stack  *tcpip.Stack
	relay  *udpgw.Client
	// sysDNS is the systemd-resolved setting pointing lookups at the
	// TUN device; nil when not applied (see internal/sysdns).
	sysDNS  *sysdns.Link
	writeMu sync.Mutex
	// dnsSem bounds in-flight async DNS resolutions to the same cap
	// the DNS server applies to outstanding questions
	// (dns.MaxOutstanding). Beyond it a query is dropped instead of
	// queueing unboundedly; the stub resolver retries.
	dnsSem chan struct{}
	// writeFn, when set, replaces the TUN device write (tests).
	// Production code leaves it nil and writeTun uses m.dev.
	writeFn     func([]byte)
	stopCh      chan struct{}
	watchCtx    context.Context
	watchCancel context.CancelFunc
	wg          sync.WaitGroup
	stopped     bool
}

// Start brings up TUN mode: device, routing, nft rules, packet loop.
// The pool must already be started and healthy, and the DNS server must
// already be running (its ResolvePacket is used for TUN DNS queries).
//
// Startup ordering is fail-closed (Phase 3, Item 1 — the Swift round-6
// lesson: a restart must never pass through a state with traffic
// unblocked):
//  1. Open the device and arm the kill switch FIRST, while the stale
//     routes from a crashed run are still in place. The nft rules only
//     need the SSH host / direct CIDRs / management peers, not the
//     gateway, so they can be installed before any route is touched.
//     Arm is atomic (delete+create in one transaction) and verified.
//  2. Only then clean up stale artefacts (CleanupAll restores the
//     normal default route) — the filter table is already up, so the
//     restored route cannot leak.
//  3. Setup installs exception routes and moves the default via tun0,
//     then Rearm with the final parameters.
//  4. On any error after arming, Start fails WITHOUT restoring the
//     direct route: the device is closed (the kernel deletes tun0 and
//     its default route with it) and the nft table stays armed, so the
//     machine is offline, not leaking. Run `sshvpn cleanup` to restore
//     connectivity. The error is logged loudly for exactly that reason.
func Start(cfg *config.Config, p *pool.Pool, ds *dns.Server, router *split.Router, logger *log.Logger) (*Mode, error) {
	dev, err := tun.Open(cfg.Tun.Interface, logger)
	if err != nil {
		return nil, err
	}
	dev.SetOwner(os.Getpid(), cfg.Profile, cfg.Tun.KillSwitch)
	m := &Mode{cfg: cfg, pool: p, dns: ds, router: router, log: logger, dev: dev, stopCh: make(chan struct{}), dnsSem: make(chan struct{}, dns.MaxOutstanding)}

	// 1. Arm the kill switch before touching any route.
	mgmt := killswitch.ManagementPeers()
	logger.Info("management peers detected", "peers", ips(mgmt))
	armParams := ksParams(cfg, dev.Name, router.CIDRs())
	if err := killswitch.Arm(armParams, logger); err != nil {
		// Fail closed: do NOT clean up stale routes and do NOT restore
		// the direct route. The old (possibly dead) tun0 default stays,
		// so traffic is blocked, not leaked.
		dev.Close()
		return nil, fmt.Errorf("killswitch arm (fail-closed, routes untouched — run `sshvpn cleanup` to restore connectivity): %w", err)
	}
	for _, name := range armParams.AllowIfaces {
		if name == "tailscale0" {
			warnTailscaleExitNode(logger)
		}
	}
	// 2. Clean up stale artefacts from a crashed run. The filter table
	// is already armed, so restoring the normal default route here
	// cannot leak.
	tun.CleanupAll(cfg.Tun.Interface, cfg.Profile)
	// 3. Install routing, then re-arm with the final parameters.
	hop, _ := cfg.SSH.FirstHop() // the jump host when there is one
	if err := dev.Setup(cfg.Tun.Address, cfg.Tun.MTU, hop, router.CIDRs(), mgmt); err != nil {
		// Fail closed: close the device (kernel deletes tun0 and its
		// default route) and leave the nft table armed.
		dev.Close()
		return nil, fmt.Errorf("tun setup failed (fail-closed, kill switch still armed — run `sshvpn cleanup` to restore connectivity): %w", err)
	}
	if err := killswitch.Rearm(armParams, logger); err != nil {
		dev.Close()
		return nil, fmt.Errorf("killswitch re-arm (fail-closed, kill switch still armed — run `sshvpn cleanup` to restore connectivity): %w", err)
	}
	// udpgw auto-detection (only when relay is enabled in config).
	if cfg.UDP.Relay {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		present := udpgw.Probe(ctx, p.DialContext, cfg.UDP.UdpgwAddr)
		cancel()
		if present {
			logger.Info("udpgw detected, full-UDP relay enabled", "addr", cfg.UDP.UdpgwAddr)
			m.relay = udpgw.New(p.DialContext, cfg.UDP.UdpgwAddr, m.onUDPResponse, logger)
		} else {
			logger.Info("udpgw not detected, non-DNS UDP will be dropped (TCP fallback)", "addr", cfg.UDP.UdpgwAddr)
		}
	}
	m.stack = tcpip.NewStack(p.DialContext, logger)
	// Network-switch watcher (Phase 3, Item 3 — Swift N4): poll the
	// default route + physical interface address every 2s. On a
	// change, rebuild the exception routes via the new gateway,
	// re-arm the kill switch (management peers may have changed),
	// and nudge the pool to retry immediately instead of waiting
	// out its backoff.
	m.watchCtx, m.watchCancel = context.WithCancel(context.Background())
	go tun.WatchNetworkChanges(m.watchCtx, 2*time.Second, hop, true, func(gw net.IP, dev string, localFault bool) {
		logger.Info("network change detected", "gateway", gw.String(), "dev", dev)
		// Tell the pool whether the local path is at fault
		// (D4-c): a tunnel death while the link is down is
		// local, not remote, even though ssh's stderr reads
		// remote ("Connection reset by peer"). The flag is
		// refreshed on every fire, so it tracks the fault
		// episode — true through the down window, false
		// again once a rebuild restores the route.
		p.SetLocalFault(localFault)
		mgmt := killswitch.ManagementPeers()
		if err := m.dev.RebuildExceptions(gw, dev, hop, m.router.CIDRs(), mgmt); err != nil {
			// Throttled (D4-b): the flap trap retries this
			// every 2s while the link is down, and a
			// gateway-less rebuild fails the same way each
			// time. Same message as the warn inside
			// RebuildExceptions, so both share one slot.
			logger.WarnThrottled(tun.FlapRetryWarnInterval, "exception route rebuild failed", "err", err)
		}
		if err := killswitch.Rearm(ksParams(m.cfg, m.dev.Name, m.router.CIDRs()), logger); err != nil {
			// The old table stays in place (Rearm is atomic), so a
			// failed re-arm leaves the previous protection up.
			logger.Warn("killswitch re-arm after network change failed", "err", err)
		}
		p.Nudge()
	})
	m.wg.Add(1)
	go m.readLoop()
	m.wg.Add(1)
	go m.drainLoop()
	m.wg.Add(1)
	go m.tickLoop()
	// System DNS last: routing, kill switch and the packet loop are
	// up, so lookups sent to tun0 are answered from here on. Best
	// effort; never fails the start.
	if cfg.Tun.ManageDNSEnabled() {
		m.sysDNS = sysdns.Configure(dev.Name, cfg.DNS.Upstreams, logger)
	}
	logger.Info("TUN mode up", "dev", dev.Name, "addr", cfg.Tun.Address, "kill_switch", cfg.Tun.KillSwitch, "block_ipv6", cfg.Tun.BlockIPv6Enabled(), "udp_relay", m.relay != nil)
	return m, nil
}

// Stop tears everything down in reverse order: packet loop, stack, relay,
// nft rules, routing, device. The device is closed before waiting for the
// goroutines so the readLoop's blocked Read returns promptly (Close
// interrupts it via the device done channel); Teardown then restores the
// default route and removes the exception routes.
//
// The Disarm-before-Teardown order here is safe, unlike the old Start
// order: closing the device deletes tun0, and the kernel removes the
// default-via-tun0 route with it, so between Disarm and Teardown there
// is no default route at all — traffic is blocked by the lack of a
// route, not by the (just removed) filter table.
func (m *Mode) Stop() {
	if m.stopped {
		return
	}
	m.stopped = true
	// Stop routing lookups to tun0 first, while it can still answer.
	// (A crash skips this; resolved drops the settings when tun0
	// disappears.)
	m.sysDNS.Revert()
	m.sysDNS = nil
	close(m.stopCh)
	if m.watchCancel != nil {
		m.watchCancel()
	}
	if m.stack != nil {
		m.stack.Close()
	}
	if m.relay != nil {
		m.relay.Stop()
	}
	if m.dev != nil {
		m.dev.Close()
	}
	m.wg.Wait()
	killswitch.Disarm()
	if m.dev != nil {
		m.dev.Teardown()
	}
	m.log.Info("TUN mode stopped")
}

// Stats returns active TUN TCP connections and cumulative (tx, rx) bytes.
func (m *Mode) Stats() (active int, txBytes, rxBytes uint64) {
	if m == nil || m.stack == nil {
		return 0, 0, 0
	}
	return m.stack.Stats()
}

// ReloadSplit re-reads the split-tunnel direct list from the config and
// re-arms the nft rules with the new list. Used for SIGHUP reload.
func (m *Mode) ReloadSplit() error {
	n, err := m.router.Load(m.cfg.Split.Direct, m.cfg.Split.DirectFile)
	if err != nil {
		return err
	}
	if err := killswitch.Rearm(ksParams(m.cfg, m.dev.Name, m.router.CIDRs()), m.log); err != nil {
		return fmt.Errorf("re-arm killswitch: %w", err)
	}
	m.log.Info("split list reloaded", "cidrs", n)
	return nil
}

// ksParams builds the kill-switch parameters for this config. Every arm
// and re-arm goes through it so the allow list cannot drift between
// them.
func ksParams(cfg *config.Config, dev string, direct []string) killswitch.Params {
	// The kill switch lets through the endpoint this machine connects
	// to: the jump host when there is one, not the VPS behind it.
	hop, hopPort := cfg.SSH.FirstHop()
	return killswitch.Params{
		Interface:   dev,
		SSHHost:     hop,
		SSHPort:     hopPort,
		Direct:      direct,
		Kill:        cfg.Tun.KillSwitch,
		BlockIPv6:   cfg.Tun.BlockIPv6Enabled(),
		AllowIfaces: cfg.Tun.AllowedInterfaces(),
	}
}

// warnTailscaleExitNode logs when Tailscale routes the default route
// itself (an exit node is in use: a default route in its table 52,
// which its policy rule consults before the main table). That traffic
// leaves via tailscale0, not the sshvpn tunnel, and an allowed
// tailscale0 lets it past the kill switch.
func warnTailscaleExitNode(logger *log.Logger) {
	out, err := exec.Command("ip", "-4", "route", "show", "table", "52", "default").Output()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		logger.Warn("Tailscale exit node active: traffic follows it via tailscale0, not the sshvpn tunnel")
	}
}

func ips(list []net.IP) []string {
	out := make([]string, 0, len(list))
	for _, ip := range list {
		out = append(out, ip.String())
	}
	return out
}

// writeTun writes one IPv4 packet to the TUN device (serialised).
func (m *Mode) writeTun(pkt []byte) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if m.writeFn != nil {
		m.writeFn(pkt)
		return
	}
	_, _ = m.dev.Write(pkt)
}

// readBufPool recycles the 64 KiB read buffer of the packet loop.
// The loop runs for the lifetime of TUN mode, so the saving is one
// allocation per Start rather than one per packet — the per-packet
// copy below is deliberately NOT pooled: handleUDP hands the copy to
// an async DNS goroutine and the TCP stack retains segment data, so
// a pooled packet buffer could be overwritten while still in use.
// The read buffer itself is never retained past one iteration: every
// packet is copied out of it before handle runs, so returning it to
// the pool on loop exit cannot alias live data.
var readBufPool = sync.Pool{New: func() any { return make([]byte, 65535) }}

// getReadBuf returns a 64 KiB read buffer from the pool.
func getReadBuf() []byte { return readBufPool.Get().([]byte) }

// putReadBuf returns a read buffer to the pool. Only buffers of the
// pool size are accepted, so a foreign slice can never be parked.
func putReadBuf(b []byte) {
	if len(b) == 65535 {
		readBufPool.Put(b)
	}
}

// readLoop reads packets from the TUN device and dispatches them.
func (m *Mode) readLoop() {
	defer m.wg.Done()
	buf := getReadBuf()
	defer putReadBuf(buf)
	for {
		select {
		case <-m.stopCh:
			return
		default:
		}
		n, err := m.dev.Read(buf)
		if err != nil {
			select {
			case <-m.stopCh:
				return
			default:
				m.log.Debug("TUN read error", "err", err)
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		m.handle(pkt)
	}
}

// drainLoop writes stack outbound packets to the TUN device.
func (m *Mode) drainLoop() {
	defer m.wg.Done()
	for {
		select {
		case <-m.stopCh:
			return
		case pkt, ok := <-m.stack.Outbound():
			if !ok {
				return
			}
			m.writeTun(pkt)
		}
	}
}

// tickLoop drives the TCP stack retransmission timers.
func (m *Mode) tickLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.stack.Tick()
		}
	}
}

// handle dispatches one IPv4 packet from the TUN device.
func (m *Mode) handle(pkt []byte) {
	ip, payload, err := tcpip.ParseIPv4(pkt)
	if err != nil {
		return
	}
	switch ip.Protocol {
	case 6: // TCP
		m.stack.HandlePacket(pkt)
	case 17: // UDP
		m.handleUDP(ip, payload)
	default:
		m.log.Debug("TUN dropping non-TCP/UDP packet", "proto", ip.Protocol, "dst", ip.Dst)
	}
}

// handleUDP dispatches a UDP datagram: port 53 goes to the DNS-over-TCP
// service, everything else goes to the udpgw relay when available.
func (m *Mode) handleUDP(ip *tcpip.IPv4Header, dgram []byte) {
	uh, payload, err := tcpip.ParseUDP(dgram)
	if err != nil {
		return
	}
	if uh.DstPort == 53 {
		// Resolve off the read loop: ResolvePacket can block up to
		// the 5s query deadline on a stalled upstream, and the
		// single readLoop goroutine must keep dispatching TCP/ACKs
		// meanwhile. Each resolution runs on a semaphore-guarded
		// goroutine and writes its reply back via writeTun; replies
		// are self-contained, so out-of-order completion across
		// queries is fine. When the pool is full the query is
		// dropped (the stub resolver retries) rather than stalling
		// the loop or spawning unbounded goroutines.
		select {
		case m.dnsSem <- struct{}{}:
		default:
			m.log.Debug("TUN dropping DNS query (async resolution pool full)")
			return
		}
		// wg.Add here is safe against Stop's wg.Wait: only the
		// readLoop goroutine spawns these workers, and its own Done
		// is ordered after all its Adds, so the counter cannot
		// reach zero while a spawn is still possible.
		m.wg.Add(1)
		go m.resolveDNS(ip, uh, payload)
		return
	}
	if m.relay == nil {
		m.log.Debug("TUN dropping non-DNS UDP (no udpgw)", "dst", ip.Dst, "port", uh.DstPort)
		return
	}
	var key udpgw.FlowKey
	copy(key.SrcIP[:], ip.Src.To4())
	key.SrcPort = uh.SrcPort
	copy(key.DstIP[:], ip.Dst.To4())
	key.DstPort = uh.DstPort
	if err := m.relay.Send(key, payload); err != nil {
		m.log.Debug("udpgw send failed", "err", err)
	}
}

// resolveDNS resolves one TUN DNS query off the read loop and writes
// the reply back to the TUN device. ip/uh/payload reference the
// per-read packet copy, which this goroutine retains until it returns.
func (m *Mode) resolveDNS(ip *tcpip.IPv4Header, uh *tcpip.UDPHeader, payload []byte) {
	defer m.wg.Done()
	defer func() { <-m.dnsSem }()
	resp := m.dns.ResolvePacket(payload)
	if resp == nil {
		return
	}
	reply := tcpip.BuildUDP(ip.Dst, ip.Src, 53, uh.SrcPort, resp)
	m.writeTun(tcpip.BuildIPv4(ip.Dst, ip.Src, 17, 0, reply))
}

// onUDPResponse writes a relayed UDP response back to the TUN device.
func (m *Mode) onUDPResponse(key udpgw.FlowKey, payload []byte) {
	src := net.IP(key.DstIP[:])
	dst := net.IP(key.SrcIP[:])
	dgram := tcpip.BuildUDP(src, dst, key.DstPort, key.SrcPort, payload)
	m.writeTun(tcpip.BuildIPv4(src, dst, 17, 0, dgram))
}
