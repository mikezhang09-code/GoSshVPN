// Package sysdns points the host's systemd-resolved at the TUN device
// while TUN mode is up, so system lookups go through the tunnel.
//
// Without it, a host whose resolver is systemd-resolved keeps sending
// its upstream queries to the servers it learned from DHCP. On cloud
// hosts that is often a provider resolver with its own route via the
// physical gateway (169.254.169.254 and similar), so the queries bypass
// tun0: they leak with the kill switch off and fail with it on.
//
// The fix uses resolved's per-link settings for the TUN device: its DNS
// servers are the configured upstreams and its routing domain is "~.",
// so every lookup is routed to tun0. Queries to those servers enter the
// TUN device, where UDP/53 is answered by sshvpn's DNS service and the
// TCP fallback goes through the tunnel to the real upstream.
//
// Per-link settings belong to the link: when tun0 disappears (clean stop
// or crash), resolved drops them by itself, so nothing on disk changes
// and nothing needs restoring after a crash. Stop also reverts them
// explicitly so resolved stops using tun0 before it goes away.
//
// Only systemd-resolved is handled. When resolv.conf is a plain file
// (or written by Tailscale) and NSS does not use resolved, nothing is
// changed: queries to those servers already enter the tunnel.
package sysdns

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"sshvpn/internal/log"
)

// Env is what Detect needs to know about the host.
type Env struct {
	ResolvConf     string // contents of /etc/resolv.conf
	NSSwitch       string // contents of /etc/nsswitch.conf
	HaveResolvectl bool   // resolvectl is on PATH
	ResolvedUp     bool   // `resolvectl status` answers
}

// stubAddrs are systemd-resolved's local stub listeners.
var stubAddrs = []string{"127.0.0.53", "127.0.0.54"}

// Detect reports whether the host resolves through systemd-resolved,
// and if not, why (for the log).
func Detect(e Env) (bool, string) {
	if !e.HaveResolvectl {
		return false, "resolvectl not found"
	}
	if !e.ResolvedUp {
		return false, "systemd-resolved not running"
	}
	if usesStub(e.ResolvConf) || nssUsesResolve(e.NSSwitch) {
		return true, ""
	}
	return false, "resolv.conf does not use systemd-resolved"
}

// usesStub reports whether resolv.conf points glibc at resolved's stub.
func usesStub(resolvConf string) bool {
	for _, line := range strings.Split(resolvConf, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			for _, a := range stubAddrs {
				if f[1] == a {
					return true
				}
			}
		}
	}
	return false
}

// nssUsesResolve reports whether the NSS hosts line uses nss-resolve,
// which queries resolved directly and ignores resolv.conf.
func nssUsesResolve(nsswitch string) bool {
	for _, line := range strings.Split(nsswitch, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "hosts:" {
			continue
		}
		for _, src := range f[1:] {
			if src == "resolve" || strings.HasPrefix(src, "resolve[") {
				return true
			}
		}
	}
	return false
}

// DefaultServer is used when no upstream is an IPv4 literal.
const DefaultServer = "1.1.1.1"

// Servers returns the DNS servers to give the TUN link: the IPv4
// literal hosts of the configured upstreams ("host:port" or bare host),
// deduplicated, in order. IPv6 and names are skipped (the TUN path is
// IPv4 only); when nothing is left, DefaultServer.
func Servers(upstreams []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, u := range upstreams {
		host := strings.TrimSpace(u)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			continue
		}
		s := ip.To4().String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		out = []string{DefaultServer}
	}
	return out
}

// Runner runs one command; tests replace it.
type Runner func(name string, args ...string) error

func execRunner(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Link is the resolved configuration applied to one TUN device.
type Link struct {
	iface string
	run   Runner
	log   *log.Logger
}

// Apply sets the link's DNS servers and the catch-all routing domain.
// On failure it reverts what it set and returns the error; the caller
// keeps going without it (DNS management is best effort, never a reason
// to fail the tunnel).
func Apply(iface string, servers []string, run Runner, logger *log.Logger) (*Link, error) {
	l := &Link{iface: iface, run: run, log: logger}
	if err := run("resolvectl", append([]string{"dns", iface}, servers...)...); err != nil {
		return nil, err
	}
	if err := run("resolvectl", "domain", iface, "~."); err != nil {
		l.Revert()
		return nil, err
	}
	// Explicitly the default route for lookups. Older resolved
	// versions lack the verb; "~." alone already routes everything.
	if err := run("resolvectl", "default-route", iface, "yes"); err != nil {
		logger.Debug("resolvectl default-route not applied", "err", err)
	}
	// Drop answers cached from the pre-tunnel resolvers.
	_ = run("resolvectl", "flush-caches")
	return l, nil
}

// Revert removes the link's DNS settings. Safe on a nil Link, and
// harmless when the link is already gone.
func (l *Link) Revert() {
	if l == nil {
		return
	}
	if err := l.run("resolvectl", "revert", l.iface); err != nil {
		l.log.Debug("resolvectl revert", "iface", l.iface, "err", err)
	}
	_ = l.run("resolvectl", "flush-caches")
}

// hostEnv reads the real host's resolver setup.
func hostEnv() Env {
	var e Env
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		e.ResolvConf = string(b)
	}
	if b, err := os.ReadFile("/etc/nsswitch.conf"); err == nil {
		e.NSSwitch = string(b)
	}
	if _, err := exec.LookPath("resolvectl"); err == nil {
		e.HaveResolvectl = true
		e.ResolvedUp = execRunner("resolvectl", "status", "--no-pager") == nil
	}
	return e
}

// Configure points systemd-resolved at iface when the host uses it, and
// logs what it did or why it did nothing. It returns nil when nothing
// was applied.
func Configure(iface string, upstreams []string, logger *log.Logger) *Link {
	ok, reason := Detect(hostEnv())
	if !ok {
		logger.Info("system DNS left unchanged", "reason", reason)
		return nil
	}
	servers := Servers(upstreams)
	l, err := Apply(iface, servers, execRunner, logger)
	if err != nil {
		logger.Warn("could not point systemd-resolved at the tunnel; system DNS may bypass it", "err", err)
		return nil
	}
	logger.Info("systemd-resolved now resolves via the tunnel", "link", iface, "servers", servers)
	return l
}
