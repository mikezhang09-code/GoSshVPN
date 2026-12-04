// Package split implements split tunneling: a list of CIDRs whose traffic
// bypasses the tunnel and goes out directly.
//
// The list comes from inline CIDRs in the config and/or a file (one CIDR
// per line, `#` comments and blank lines ignored). The same list is used
// in two places:
//   - the nft mark/filter rules (traffic to a listed destination is never
//     marked for the tunnel and is never dropped by the kill switch), and
//   - the proxy dial path (a connection to a listed IP is dialed directly
//     instead of through the tunnel pool; hostnames are resolved first via
//     the local DNS service so the decision can be made on the answer).
package split

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/log"
)

// Router decides per destination whether traffic goes direct or via tunnel.
type Router struct {
	mu   sync.RWMutex
	nets []*net.IPNet
	log  *log.Logger
}

// New returns an empty Router.
func New(logger *log.Logger) *Router { return &Router{log: logger} }

// Load replaces the direct list with the given inline CIDRs plus the
// contents of file (empty file path means no file). It returns the number
// of CIDRs loaded.
func (r *Router) Load(inline []string, file string) (int, error) {
	var nets []*net.IPNet
	for _, s := range inline {
		n, err := parseCIDR(s)
		if err != nil {
			return 0, fmt.Errorf("split direct %q: %w", s, err)
		}
		nets = append(nets, n)
	}
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return 0, fmt.Errorf("open split file %s: %w", file, err)
		}
		defer f.Close()
		lineno := 0
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for sc.Scan() {
			lineno++
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if i := strings.Index(line, "#"); i >= 0 {
				line = strings.TrimSpace(line[:i])
			}
			if line == "" {
				continue
			}
			n, err := parseCIDR(line)
			if err != nil {
				return 0, fmt.Errorf("split file %s:%d: %w", file, lineno, err)
			}
			nets = append(nets, n)
		}
		if err := sc.Err(); err != nil {
			return 0, fmt.Errorf("read split file %s: %w", file, err)
		}
	}
	r.mu.Lock()
	r.nets = nets
	r.mu.Unlock()
	r.log.Info("split direct list loaded", "cidrs", len(nets))
	return len(nets), nil
}

func parseCIDR(s string) (*net.IPNet, error) {
	if strings.Contains(s, "/") {
		_, n, err := net.ParseCIDR(strings.TrimSpace(s))
		return n, err
	}
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return nil, fmt.Errorf("not an IP or CIDR")
	}
	bits := 32
	if ip.To4() == nil {
		bits = 128
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
}

// IsDirect reports whether ip is in the direct list.
func (r *Router) IsDirect(ip net.IP) bool {
	if ip == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, n := range r.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// CIDRs returns the direct list as strings (for nft rule generation).
func (r *Router) CIDRs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.nets))
	for _, n := range r.nets {
		out = append(out, n.String())
	}
	return out
}

// Count returns the number of direct CIDRs.
func (r *Router) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.nets)
}

// DialFunc dials through the tunnel pool.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Dialer routes a connection: direct for listed destinations, via the
// pool otherwise. Hostnames are resolved through the local DNS listener
// (dnsAddr, e.g. 127.0.0.1:53) so the decision can use the answer IP.
type Dialer struct {
	Pool    DialFunc
	Router  *Router
	DNSAddr string
	Log     *log.Logger
}

// Dial implements the routing decision.
func (d *Dialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return d.Pool(ctx, network, address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return d.Pool(ctx, network, address)
	}
	ip := net.ParseIP(host)
	if ip == nil && d.DNSAddr != "" {
		ip = d.resolve(ctx, host)
	}
	if ip != nil && d.Router.IsDirect(ip) {
		var nd net.Dialer
		c, err := nd.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err != nil {
			return nil, err
		}
		d.Log.Debug("split direct dial", "target", address, "ip", ip)
		return c, nil
	}
	return d.Pool(ctx, network, address)
}

// resolve looks up host through the local DNS listener (UDP). It returns
// the first A/AAAA answer, or nil.
func (d *Dialer) resolve(ctx context.Context, host string) net.IP {
	if net.ParseIP(host) != nil {
		return net.ParseIP(host)
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, "udp", d.DNSAddr)
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil
	}
	return ips[0]
}
