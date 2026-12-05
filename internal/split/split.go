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
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/log"
)

// Router decides per destination whether traffic goes direct or via tunnel.
//
// Lookups are O(log N): the loaded list is kept as two sorted,
// pairwise-disjoint netip.Prefix tables (IPv4 and IPv6), so a lookup
// is one binary search plus one containment check. The full APNIC CN
// list (~11,000 CIDRs) is looked up this way; the old linear scan
// over []*net.IPNet did O(N) work per packet/dial.
//
// Load swaps the tables atomically under the write lock, so a reload
// (SIGHUP) never exposes a half-built table to a concurrent IsDirect:
// in-flight lookups see the old table or the new one, never a mix,
// and a failed Load leaves the previous list untouched.
type Router struct {
	mu  sync.RWMutex
	v4  []netip.Prefix // sorted, disjoint, normalized (see normalizePrefixes)
	v6  []netip.Prefix // same, for IPv6
	raw []string       // canonical CIDR strings, load order (for CIDRs/Count)
	log *log.Logger
}

// New returns an empty Router.
func New(logger *log.Logger) *Router { return &Router{log: logger} }

// Load replaces the direct list with the given inline CIDRs plus the
// contents of file (empty file path means no file). It returns the number
// of CIDRs loaded. On any parse error it returns 0 and the error, and
// the previous list is left untouched.
func (r *Router) Load(inline []string, file string) (int, error) {
	var prefixes []netip.Prefix
	var raw []string
	for _, s := range inline {
		p, err := parsePrefix(s)
		if err != nil {
			return 0, fmt.Errorf("split direct %q: %w", s, err)
		}
		prefixes = append(prefixes, p)
		raw = append(raw, p.String())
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
			p, err := parsePrefix(line)
			if err != nil {
				return 0, fmt.Errorf("split file %s:%d: %w", file, lineno, err)
			}
			prefixes = append(prefixes, p)
			raw = append(raw, p.String())
		}
		if err := sc.Err(); err != nil {
			return 0, fmt.Errorf("read split file %s: %w", file, err)
		}
	}
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	v4 = normalizePrefixes(v4)
	v6 = normalizePrefixes(v6)
	r.mu.Lock()
	r.v4 = v4
	r.v6 = v6
	r.raw = raw
	r.mu.Unlock()
	r.log.Info("split direct list loaded", "cidrs", len(raw))
	return len(raw), nil
}

// parsePrefix parses a CIDR or a bare IP into a masked netip.Prefix.
// Bare IPs become /32 (IPv4) or /128 (IPv6). A non-canonical CIDR such
// as 10.0.0.5/24 is masked to 10.0.0.0/24, and an IPv4-mapped IPv6 form
// (::ffff:10.1.0.0/120) is normalised to dotted-quad IPv4 (10.1.0.0/24).
func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return normalizePrefix(p), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()).Masked(), nil
}

// normalizePrefix masks p and normalises a 4-in-6 address to IPv4,
// adjusting the prefix length (a /120 in the 128-bit space is a /24
// in the 32-bit space). A 4-in-6 prefix broader than /96 spans the
// mapping boundary and cannot be expressed as IPv4, so it is kept
// as IPv6.
func normalizePrefix(p netip.Prefix) netip.Prefix {
	addr := p.Addr()
	if addr.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// normalizePrefixes sorts prefixes by address (broadest first for
// equal addresses) and drops any prefix fully contained in an earlier
// one, so the result is sorted and pairwise disjoint — the precondition
// lookupPrefix relies on for a single binary-search probe. Duplicates
// are dropped by the same rule. A later prefix that is broader than an
// earlier one it swallows (e.g. 10.0.0.0/9 kept, then 10.64.0.0/8
// arrives) replaces the swallowed entries.
func normalizePrefixes(in []netip.Prefix) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		ps = append(ps, p.Masked())
	}
	sort.Slice(ps, func(i, j int) bool {
		if c := ps[i].Addr().Compare(ps[j].Addr()); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
	out := make([]netip.Prefix, 0, len(ps))
outer:
	for _, p := range ps {
		for len(out) > 0 && out[len(out)-1].Contains(p.Addr()) {
			if out[len(out)-1].Bits() <= p.Bits() {
				// p starts inside a broader-or-equal kept prefix:
				// it is fully contained in it. Drop p.
				continue outer
			}
			// p starts inside a narrower kept prefix but is broader
			// than it. With masked prefixes this only happens when
			// p shares the kept prefix's address (a broader
			// prefix starting strictly inside a narrower one
			// would not be aligned), so p is a superset of it.
			// Drop the kept one and re-check the new last entry.
			out = out[:len(out)-1]
		}
		out = append(out, p)
	}
	return out
}

// lookupPrefix reports whether addr is in table. The table must be
// sorted and pairwise disjoint (see normalizePrefixes): the last
// prefix starting at or before addr is then the only one that can
// contain it — any earlier prefix ends before this one starts, and
// any later one starts after addr.
func lookupPrefix(table []netip.Prefix, addr netip.Addr) bool {
	i := sort.Search(len(table), func(i int) bool {
		return table[i].Addr().Compare(addr) > 0
	}) - 1
	if i < 0 {
		return false
	}
	return table[i].Contains(addr)
}

// IsDirect reports whether ip is in the direct list.
func (r *Router) IsDirect(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	r.mu.RLock()
	defer r.mu.RUnlock()
	if addr.Is4() {
		return lookupPrefix(r.v4, addr)
	}
	return lookupPrefix(r.v6, addr)
}

// CIDRs returns the direct list as strings (for nft rule generation).
// The strings are the canonical masked forms in load order, exactly
// as configured — overlaps are preserved here (the nft named set
// merges them) rather than hidden by lookup-table normalisation.
func (r *Router) CIDRs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, len(r.raw))
	copy(out, r.raw)
	return out
}

// Count returns the number of direct CIDRs.
func (r *Router) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.raw)
}

// DialFunc dials through the tunnel pool.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Dialer routes a connection: direct for listed destinations, via the
// pool otherwise. Hostnames are resolved through the local DNS listener
// (dnsAddr, e.g. 127.0.0.1:53) so the decision can be made on the answer.
type Dialer struct {
	Pool    DialFunc
	Router  *Router
	DNSAddr string
	Log     *log.Logger

	// resolveFn, when set, replaces the DNS lookup (tests). Production
	// code leaves it nil and Dial uses d.resolveAll.
	resolveFn func(ctx context.Context, host string) []net.IP
}

// Dial implements the routing decision. When a hostname resolves to
// several addresses, every answer is checked: the connection goes
// direct if ANY of them is in the direct list. Checking only the
// first answer misroutes whenever the resolver orders a non-direct
// address first (e.g. an AAAA answer ahead of a direct A answer).
func (d *Dialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return d.Pool(ctx, network, address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return d.Pool(ctx, network, address)
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else if d.DNSAddr != "" {
		resolve := d.resolveFn
		if resolve == nil {
			resolve = d.resolveAll
		}
		ips = resolve(ctx, host)
	}
	for _, ip := range ips {
		if d.Router.IsDirect(ip) {
			var nd net.Dialer
			c, err := nd.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err != nil {
				return nil, err
			}
			d.Log.Debug("split direct dial", "target", address, "ip", ip)
			return c, nil
		}
	}
	return d.Pool(ctx, network, address)
}

// resolveAll looks up host through the local DNS listener (UDP) and
// returns every A/AAAA answer, in resolver order. It returns nil on
// any error or when there are no answers.
func (d *Dialer) resolveAll(ctx context.Context, host string) []net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}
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
	return ips
}
