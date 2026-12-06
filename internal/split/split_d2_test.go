package split

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// ---- File loading edge cases ----

func TestRouterLoadFileEdgeCases(t *testing.T) {
	dir := t.TempDir()

	// A file with only comments and blank lines loads as an empty list.
	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("# only a comment\n\n   \n# another\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := New(testLogger())
	n, err := r.Load(nil, empty)
	if err != nil {
		t.Fatalf("Load(comment-only file): %v", err)
	}
	if n != 0 || r.Count() != 0 {
		t.Fatalf("Load(comment-only file) = %d, want 0", n)
	}
	if r.IsDirect(net.ParseIP("10.0.0.1")) {
		t.Errorf("empty router reports 10.0.0.1 direct")
	}

	// CRLF line endings, leading/trailing whitespace, bare IPs, a
	// trailing comment with no space before the '#', and a line that
	// is only a comment after whitespace.
	mixed := filepath.Join(dir, "mixed.txt")
	content := "  10.0.0.0/8  \r\n" +
		"192.168.1.1\r\n" +
		"2001:db8::/32#no-space-comment\r\n" +
		"   # indented comment\n" +
		"\t\n" +
		"172.16.0.0/12   # trailing comment\r\n"
	if err := os.WriteFile(mixed, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	r = New(testLogger())
	n, err = r.Load(nil, mixed)
	if err != nil {
		t.Fatalf("Load(mixed file): %v", err)
	}
	if n != 4 {
		t.Fatalf("Load(mixed file) = %d, want 4", n)
	}
	for _, ip := range []string{"10.9.9.9", "192.168.1.1", "2001:db8::1", "172.31.255.255"} {
		if !r.IsDirect(net.ParseIP(ip)) {
			t.Errorf("IsDirect(%s) = false, want true", ip)
		}
	}
	if r.IsDirect(net.ParseIP("192.168.1.2")) {
		t.Errorf("bare IP 192.168.1.1 must load as /32, but 192.168.1.2 matched")
	}

	// Inline CIDRs and a file combine: the count is the sum and both
	// sources answer lookups.
	combined := filepath.Join(dir, "combined.txt")
	if err := os.WriteFile(combined, []byte("203.0.113.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r = New(testLogger())
	n, err = r.Load([]string{"10.0.0.0/8"}, combined)
	if err != nil {
		t.Fatalf("Load(inline+file): %v", err)
	}
	if n != 2 || r.Count() != 2 {
		t.Fatalf("Load(inline+file) = %d, want 2", n)
	}
	if !r.IsDirect(net.ParseIP("10.1.1.1")) || !r.IsDirect(net.ParseIP("203.0.113.9")) {
		t.Errorf("combined list does not answer both sources")
	}
	// CIDRs() preserves load order: inline first, then file.
	if got := r.CIDRs(); len(got) != 2 || got[0] != "10.0.0.0/8" || got[1] != "203.0.113.0/24" {
		t.Errorf("CIDRs() = %v, want [10.0.0.0/8 203.0.113.0/24]", got)
	}
}

func TestRouterLoadFileErrorPreservesPrevious(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(bad, []byte("10.0.0.0/8\njunk on line two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := mustLoad(t, []string{"192.168.0.0/16"}, "")
	if _, err := r.Load(nil, bad); err == nil {
		t.Fatalf("Load(bad file) succeeded, want error")
	}
	if !r.IsDirect(net.ParseIP("192.168.1.1")) || r.IsDirect(net.ParseIP("10.1.1.1")) {
		t.Errorf("failed file Load clobbered the previous list")
	}
	if got := r.Count(); got != 1 {
		t.Errorf("Count() after failed file Load = %d, want 1", got)
	}

	// A valid inline list combined with a bad file also fails
	// atomically: nothing from the inline list is kept.
	if _, err := r.Load([]string{"10.0.0.0/8"}, bad); err == nil {
		t.Fatalf("Load(good inline + bad file) succeeded, want error")
	}
	if r.IsDirect(net.ParseIP("10.1.1.1")) || !r.IsDirect(net.ParseIP("192.168.1.1")) {
		t.Errorf("failed inline+file Load clobbered the previous list")
	}

	// A bad inline entry combined with a good file fails the same way.
	good := filepath.Join(dir, "good.txt")
	if err := os.WriteFile(good, []byte("203.0.113.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Load([]string{"not-a-cidr"}, good); err == nil {
		t.Fatalf("Load(bad inline + good file) succeeded, want error")
	}
	if r.IsDirect(net.ParseIP("203.0.113.9")) {
		t.Errorf("failed inline+file Load kept entries from the good file")
	}
}

func TestRouterLoadOversizedLine(t *testing.T) {
	// The file scanner caps a single line at 1 MiB; a longer line is
	// a read error, not a silently truncated CIDR.
	dir := t.TempDir()
	path := filepath.Join(dir, "huge.txt")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", 1024*1024+1)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := New(testLogger())
	_, err := r.Load(nil, path)
	if err == nil || !strings.Contains(err.Error(), "read split file") {
		t.Errorf("Load(oversized line) error = %v, want a read error", err)
	}
	if got := r.Count(); got != 0 {
		t.Errorf("Count() after failed Load = %d, want 0", got)
	}
}

func TestRouterReloadReplacesList(t *testing.T) {
	r := mustLoad(t, []string{"10.0.0.0/8", "2001:db8::/32"}, "")
	if _, err := r.Load([]string{"192.168.0.0/16"}, ""); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if r.IsDirect(net.ParseIP("10.1.1.1")) || r.IsDirect(net.ParseIP("2001:db8::1")) {
		t.Errorf("reload left entries from the old list")
	}
	if !r.IsDirect(net.ParseIP("192.168.1.1")) {
		t.Errorf("reload did not install the new list")
	}
	if got := r.Count(); got != 1 {
		t.Errorf("Count() after reload = %d, want 1", got)
	}
	// Reloading with an empty list clears it entirely.
	if _, err := r.Load(nil, ""); err != nil {
		t.Fatalf("reload to empty: %v", err)
	}
	if r.Count() != 0 || r.IsDirect(net.ParseIP("192.168.1.1")) {
		t.Errorf("reload to empty did not clear the list")
	}
	if got := r.CIDRs(); len(got) != 0 {
		t.Errorf("CIDRs() after empty reload = %v, want []", got)
	}
}

// ---- Lookup edge cases ----

func TestRouterOverlappingIPv6(t *testing.T) {
	// Overlapping IPv6 prefixes: the same normalisation that fixes
	// the IPv4 "last prefix starting before the address" probe must
	// hold for v6, where a narrower non-containing prefix can sort
	// after the containing one.
	r := mustLoad(t, []string{
		"2001:db8::/32",
		"2001:db8:1::/48",
		"2001:db8:2::/48",
		"2001:db8:1:1::/64",
		"2001:db9::5", // bare IPv6 -> /128
	}, "")
	cases := []struct {
		ip   string
		want bool
	}{
		{"2001:db8::1", true},      // only the /32 contains it
		{"2001:db8:1::1", true},    // in the /48 and the /32
		{"2001:db8:1:1::1", true},  // in the /64, /48 and /32
		{"2001:db8:3::1", true},    // /32 only
		{"2001:db8:ffff::1", true}, // /32 only, last address range
		{"2001:db9::1", false},
		{"2001:db9::5", true}, // the /128
		{"2001:db9::6", false},
		{"2001:db7:ffff::1", false}, // just below the /32
	}
	for _, tc := range cases {
		if got := r.IsDirect(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("IsDirect(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestParsePrefixFourInSixBoundary(t *testing.T) {
	// A 4-in-6 prefix at /96 or narrower maps to IPv4, adjusting the
	// length (a /120 in the 128-bit space is a /24 in the 32-bit one).
	p, err := parsePrefix("::ffff:10.1.0.0/120")
	if err != nil {
		t.Fatalf("parsePrefix(::ffff:10.1.0.0/120): %v", err)
	}
	if got := p.String(); got != "10.1.0.0/24" {
		t.Errorf("parsePrefix(::ffff:10.1.0.0/120) = %q, want 10.1.0.0/24", got)
	}
	// Exactly /96: the whole mapped range becomes 0.0.0.0/0.
	p, err = parsePrefix("::ffff:10.0.0.0/96")
	if err != nil {
		t.Fatalf("parsePrefix(::ffff:10.0.0.0/96): %v", err)
	}
	if got := p.String(); got != "0.0.0.0/0" {
		t.Errorf("parsePrefix(::ffff:10.0.0.0/96) = %q, want 0.0.0.0/0", got)
	}
	// Broader than /96 spans the mapping boundary and cannot be
	// expressed as IPv4: it stays an IPv6 prefix.
	p, err = parsePrefix("::ffff:0:0/95")
	if err != nil {
		t.Fatalf("parsePrefix(::ffff:0:0/95): %v", err)
	}
	if p.Addr().Is4() || p.Bits() != 95 {
		t.Errorf("parsePrefix(::ffff:0:0/95) = %v, want an IPv6 /95", p)
	}
	// A bare 4-in-6 IP unmaps to a plain IPv4 /32.
	p, err = parsePrefix("::ffff:192.0.2.1")
	if err != nil {
		t.Fatalf("parsePrefix(::ffff:192.0.2.1): %v", err)
	}
	if got := p.String(); got != "192.0.2.1/32" {
		t.Errorf("parsePrefix(::ffff:192.0.2.1) = %q, want 192.0.2.1/32", got)
	}
}

func TestIsDirectInvalidInputs(t *testing.T) {
	r := mustLoad(t, []string{"10.0.0.0/8"}, "")
	for _, ip := range []net.IP{
		nil,
		net.IP{},
		net.IP{1, 2, 3},       // too short for AddrFromSlice
		net.IP{1, 2, 3, 4, 5}, // too long for AddrFromSlice
	} {
		if got := r.IsDirect(ip); got {
			t.Errorf("IsDirect(%v) = true, want false", ip)
		}
	}
	// A 4-byte slice and its 16-byte 4-in-6 form agree.
	if !r.IsDirect(net.IP{10, 0, 0, 1}) {
		t.Errorf("IsDirect(10.0.0.1 as 4-byte slice) = false, want true")
	}
}

func TestCIDRsReturnsCopy(t *testing.T) {
	r := mustLoad(t, []string{"10.0.0.0/8"}, "")
	got := r.CIDRs()
	got[0] = "9.0.0.0/8" // mutating the returned slice must not touch the router
	if !r.IsDirect(net.ParseIP("10.1.1.1")) {
		t.Errorf("mutating CIDRs() output changed the router's list")
	}
	if again := r.CIDRs(); again[0] != "10.0.0.0/8" {
		t.Errorf("CIDRs() after mutation = %v, want [10.0.0.0/8]", again)
	}
}

// ---- Reload concurrency (lightweight companion to
// TestRouterConcurrentReloadAndLookup) ----

func TestRouterConcurrentSameListReload(t *testing.T) {
	r := mustLoad(t, []string{"10.0.0.0/8"}, "")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if _, err := r.Load([]string{"10.0.0.0/8", "192.168.0.0/16"}, ""); err != nil {
					t.Errorf("concurrent Load: %v", err)
					return
				}
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = r.IsDirect(net.ParseIP("10.1.1.1"))
				_ = r.IsDirect(net.ParseIP("8.8.8.8"))
				_ = r.Count()
				_ = r.CIDRs()
			}
		}()
	}
	wg.Wait()
	if !r.IsDirect(net.ParseIP("10.1.1.1")) || !r.IsDirect(net.ParseIP("192.168.1.1")) {
		t.Errorf("final list not visible after concurrent same-list reloads")
	}
	if got := r.Count(); got != 2 {
		t.Errorf("Count() = %d, want 2", got)
	}
}

// ---- Dialer routing edge cases ----

func TestDialerNonTCPGoesToPool(t *testing.T) {
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			c1, c2 := net.Pipe()
			_ = c1
			return c2, nil
		},
		Router:  mustLoad(t, []string{"127.0.0.0/8"}, ""),
		DNSAddr: "",
		Log:     testLogger(),
	}
	// Non-TCP networks never consult the router, even for a direct IP.
	c, err := d.Dial(context.Background(), "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("Dial udp: %v", err)
	}
	c.Close()
	if !poolCalled {
		t.Errorf("pool was not called for a non-TCP dial")
	}
}

func TestDialerMalformedAddressGoesToPool(t *testing.T) {
	poolCalled := false
	poolAddr := ""
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			poolAddr = address
			c1, c2 := net.Pipe()
			_ = c1
			return c2, nil
		},
		Router:  mustLoad(t, []string{"10.0.0.0/8"}, ""),
		DNSAddr: "",
		Log:     testLogger(),
	}
	// No port: SplitHostPort fails, so the pool gets the address as-is.
	c, err := d.Dial(context.Background(), "tcp", "example.test")
	if err != nil {
		t.Fatalf("Dial malformed address: %v", err)
	}
	c.Close()
	if !poolCalled || poolAddr != "example.test" {
		t.Errorf("poolCalled=%v poolAddr=%q, want true/example.test", poolCalled, poolAddr)
	}
}

func TestDialerHostnameWithoutDNSGoesToPool(t *testing.T) {
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			c1, c2 := net.Pipe()
			_ = c1
			return c2, nil
		},
		Router:  mustLoad(t, []string{"127.0.0.1/32"}, ""),
		DNSAddr: "", // no local DNS listener configured: no resolution is attempted
		Log:     testLogger(),
	}
	c, err := d.Dial(context.Background(), "tcp", "example.test:443")
	if err != nil {
		t.Fatalf("Dial hostname without DNS: %v", err)
	}
	c.Close()
	if !poolCalled {
		t.Errorf("pool was not called for a hostname with no DNS configured")
	}
}

func TestDialerEmptyResolveGoesToPool(t *testing.T) {
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			c1, c2 := net.Pipe()
			_ = c1
			return c2, nil
		},
		Router:  mustLoad(t, []string{"127.0.0.1/32"}, ""),
		DNSAddr: "127.0.0.1:53",
		Log:     testLogger(),
		resolveFn: func(ctx context.Context, host string) []net.IP {
			return nil // resolution failed: no answers to check
		},
	}
	c, err := d.Dial(context.Background(), "tcp", "example.test:443")
	if err != nil {
		t.Fatalf("Dial hostname with empty resolution: %v", err)
	}
	c.Close()
	if !poolCalled {
		t.Errorf("pool was not called when resolution returned no answers")
	}
}

func TestDialerDirectIPv6Literal(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback available: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			return nil, fmt.Errorf("pool must not be called for a direct IPv6 literal")
		},
		Router:  mustLoad(t, []string{"::1/128"}, ""),
		DNSAddr: "",
		Log:     testLogger(),
	}
	c, err := d.Dial(context.Background(), "tcp", net.JoinHostPort("::1", port))
	if err != nil {
		t.Fatalf("Dial direct IPv6 literal: %v", err)
	}
	c.Close()
	if poolCalled {
		t.Errorf("pool was called for a direct IPv6 literal")
	}
}

// TestNormalizePrefixesBroaderLater verifies the superset case in
// normalizePrefixes: a broader prefix arriving after the narrower
// ones it swallows replaces them instead of being dropped.
func TestNormalizePrefixesBroaderLater(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("10.2.0.0/16"),
		netip.MustParsePrefix("10.0.0.0/8"), // broader, listed last
	}
	table := normalizePrefixes(in)
	if len(table) != 1 || table[0].String() != "10.0.0.0/8" {
		t.Fatalf("normalizePrefixes(%v) = %v, want [10.0.0.0/8]", in, table)
	}
	// Adjacent prefixes are kept separate (no merging at this layer).
	in = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/9"),
		netip.MustParsePrefix("10.128.0.0/9"),
	}
	table = normalizePrefixes(in)
	if len(table) != 2 {
		t.Fatalf("normalizePrefixes(%v) = %v, want both /9s kept", in, table)
	}
}

// TestResolveAllDirect covers the two resolveAll paths that do not
// need a DNS server: an IP literal is returned as-is, and a
// cancelled context yields no answers.
func TestResolveAllDirect(t *testing.T) {
	d := &Dialer{Router: mustLoad(t, nil, ""), DNSAddr: "127.0.0.1:53", Log: testLogger()}
	ips := d.resolveAll(context.Background(), "203.0.113.9")
	if len(ips) != 1 || ips[0].String() != "203.0.113.9" {
		t.Errorf("resolveAll(IP literal) = %v, want [203.0.113.9]", ips)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ips := d.resolveAll(ctx, "example.test"); ips != nil {
		t.Errorf("resolveAll(cancelled ctx) = %v, want nil", ips)
	}
}
