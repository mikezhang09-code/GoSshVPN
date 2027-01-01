package split

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"sshvpn/internal/log"
)

func testLogger() *log.Logger { return log.New(log.ErrorLevel) }

func mustLoad(t *testing.T, inline []string, file string) *Router {
	t.Helper()
	r := New(testLogger())
	if _, err := r.Load(inline, file); err != nil {
		t.Fatalf("Load(%v, %q) error: %v", inline, file, err)
	}
	return r
}

func TestRouterLookupBasic(t *testing.T) {
	r := mustLoad(t, []string{
		"10.0.0.0/8",
		"192.168.1.0/24",
		"2001:db8::/32",
		"203.0.113.7",          // bare IPv4 -> /32
		"2001:db9::5",          // bare IPv6 -> /128
		"172.16.0.5/24",        // non-canonical -> masked to 172.16.0.0/24
		"::ffff:192.0.2.0/120", // IPv4-mapped -> 192.0.2.0/24
	}, "")
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"11.0.0.1", false},
		{"192.168.1.1", true},
		{"192.168.2.1", false},
		{"2001:db8::5", true},
		{"2001:db8::2", true}, // inside the /32, not just the /128
		{"2001:db9::1", false},
		{"203.0.113.7", true},
		{"203.0.113.8", false},
		{"2001:db9::5", true},
		{"2001:db9::6", false},
		{"172.16.0.99", true},
		{"172.16.1.1", false},
		{"192.0.2.200", true},
		{"192.0.3.1", false},
		// Boundaries: first and last address of a range, and the
		// addresses just outside it.
		{"10.0.0.0", true},
		{"9.255.255.255", false},
		{"192.168.0.255", false},
		{"192.168.1.0", true},
		{"192.168.1.255", true},
	}
	for _, tc := range cases {
		if got := r.IsDirect(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("IsDirect(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if got := r.IsDirect(nil); got {
		t.Errorf("IsDirect(nil) = true, want false")
	}
	// 4-in-6 form of an IPv4 address must match the IPv4 table.
	if got := r.IsDirect(net.ParseIP("::ffff:10.0.0.1")); !got {
		t.Errorf("IsDirect(::ffff:10.0.0.1) = false, want true")
	}
	// CIDRs() keeps the configured list (canonical, load order),
	// including overlaps — normalisation is a lookup-table detail.
	if got := r.CIDRs(); len(got) != 7 || got[0] != "10.0.0.0/8" || got[5] != "172.16.0.0/24" || got[6] != "192.0.2.0/24" {
		t.Errorf("CIDRs() = %v", got)
	}
	if got := r.Count(); got != 7 {
		t.Errorf("Count() = %d, want 7", got)
	}
}

func TestRouterLookupOverlapping(t *testing.T) {
	// Overlapping and nested prefixes: the lookup must find the
	// containing prefix even when a narrower non-containing prefix
	// sorts after it (the naive "last prefix starting before the
	// address" probe fails this without normalisation).
	r := mustLoad(t, []string{
		"10.0.0.0/8",
		"10.1.0.0/16",
		"10.2.0.0/16",
		"10.3.0.0/16",
		"10.0.0.0/9", // duplicate coverage of half the /8
		"10.128.0.0/9",
		"192.168.0.0/16",
		"192.168.1.0/24",
	}, "")
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.4.0.1", true},   // only the /8 contains it; three /16s sort before it
		{"10.1.2.3", true},   // in the /16 and the /8
		{"10.200.0.1", true}, // in the /9 and the /8
		{"10.127.255.255", true},
		{"10.128.0.1", true},
		{"192.168.1.5", true},
		{"192.168.2.5", true}, // /16 only
		{"192.169.0.1", false},
	}
	for _, tc := range cases {
		if got := r.IsDirect(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("IsDirect(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestRouterLoadErrors(t *testing.T) {
	r := New(testLogger())
	if _, err := r.Load([]string{"not-a-cidr"}, ""); err == nil {
		t.Errorf("Load(bad inline) accepted invalid input")
	}
	if _, err := r.Load([]string{"10.0.0.0/33"}, ""); err == nil {
		t.Errorf("Load(/33) accepted invalid input")
	}
	if _, err := r.Load(nil, "/nonexistent/split.txt"); err == nil {
		t.Errorf("Load(missing file) accepted invalid input")
	}
	// A failed Load leaves the previous list untouched (reload
	// atomicity: a bad SIGHUP reload must not drop the tunnel's
	// split list).
	r2 := mustLoad(t, []string{"10.0.0.0/8"}, "")
	if _, err := r2.Load([]string{"junk"}, ""); err == nil {
		t.Fatalf("Load(junk) accepted invalid input")
	}
	if !r2.IsDirect(net.ParseIP("10.1.2.3")) {
		t.Errorf("failed Load clobbered the previous list")
	}
	if got := r2.Count(); got != 1 {
		t.Errorf("Count() after failed Load = %d, want 1", got)
	}
}

func TestRouterLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "split.txt")
	content := "# comment\n\n10.0.0.0/8  # trailing comment\n192.168.0.0/16\n\n# another comment\n2001:db8::/32\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	r := mustLoad(t, nil, path)
	if got := r.Count(); got != 3 {
		t.Fatalf("Count() = %d, want 3", got)
	}
	for _, ip := range []string{"10.1.1.1", "192.168.1.1", "2001:db8::1"} {
		if !r.IsDirect(net.ParseIP(ip)) {
			t.Errorf("IsDirect(%s) = false, want true", ip)
		}
	}
	if r.IsDirect(net.ParseIP("8.8.8.8")) {
		t.Errorf("IsDirect(8.8.8.8) = true, want false")
	}
	// Bad line in the file: error names the file and line number.
	bad := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(bad, []byte("10.0.0.0/8\njunk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(testLogger()).Load(nil, bad); err == nil || !strings.Contains(err.Error(), "bad.txt:2") {
		t.Errorf("Load(bad file) error = %v, want file:line", err)
	}
}

// TestNormalizePrefixesProperty is a property test: for random prefix
// sets, the normalised table must answer exactly like a brute-force
// linear scan of the original list, for both hits and misses.
func TestNormalizePrefixesProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(20261205))
	for round := 0; round < 200; round++ {
		n := 1 + rng.Intn(60)
		var in []netip.Prefix
		for i := 0; i < n; i++ {
			// Random IPv4 prefix, random length 8..32.
			ip := netip.AddrFrom4([4]byte{byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))})
			bits := 8 + rng.Intn(25)
			in = append(in, netip.PrefixFrom(ip, bits).Masked())
		}
		table := normalizePrefixes(in)
		// The table must be sorted and pairwise disjoint.
		for i := 1; i < len(table); i++ {
			if table[i-1].Addr().Compare(table[i].Addr()) >= 0 {
				t.Fatalf("round %d: table not strictly sorted by addr: %v", round, table)
			}
			if table[i-1].Contains(table[i].Addr()) {
				t.Fatalf("round %d: overlapping entries %v %v", round, table[i-1], table[i])
			}
		}
		for q := 0; q < 200; q++ {
			ip := netip.AddrFrom4([4]byte{byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))})
			want := false
			for _, p := range in {
				if p.Contains(ip) {
					want = true
					break
				}
			}
			if got := lookupPrefix(table, ip); got != want {
				t.Fatalf("round %d: lookupPrefix(%v) = %v, want %v (in=%v table=%v)", round, ip, got, want, in, table)
			}
		}
	}
	// Same property for IPv6.
	for round := 0; round < 50; round++ {
		n := 1 + rng.Intn(20)
		var in []netip.Prefix
		for i := 0; i < n; i++ {
			var b [16]byte
			rng.Read(b[:])
			bits := 16 + rng.Intn(113)
			in = append(in, netip.PrefixFrom(netip.AddrFrom16(b), bits).Masked())
		}
		table := normalizePrefixes(in)
		for q := 0; q < 100; q++ {
			var b [16]byte
			rng.Read(b[:])
			ip := netip.AddrFrom16(b)
			want := false
			for _, p := range in {
				if p.Contains(ip) {
					want = true
					break
				}
			}
			if got := lookupPrefix(table, ip); got != want {
				t.Fatalf("v6 round %d: lookupPrefix(%v) = %v, want %v", round, ip, got, want)
			}
		}
	}
}

// TestRouterLoadAPNIC loads the full CN list extracted from the APNIC
// delegated file (testdata/apnic-cn.txt) and spot-checks real
// addresses against it.
func TestRouterLoadAPNIC(t *testing.T) {
	path := filepath.Join("testdata", "apnic-cn.txt")
	r := New(testLogger())
	n, err := r.Load(nil, path)
	if err != nil {
		t.Fatalf("Load APNIC list: %v", err)
	}
	// 8797 IPv4 + 2047 IPv6 allocations from delegated-apnic-latest.
	if n != 10844 {
		t.Fatalf("Load APNIC list = %d CIDRs, want 10844", n)
	}
	// Spot checks: addresses inside well-known CN allocations.
	for _, ip := range []string{
		"1.0.1.1",      // 1.0.1.0/24 (CN)
		"1.0.8.1",      // 1.0.8.0/21 (CN)
		"223.5.5.5",    // inside 223.4.0.0/14 (CN)
		"2400:3200::1", // Alibaba IPv6, CN allocation
	} {
		if !r.IsDirect(net.ParseIP(ip)) {
			t.Errorf("IsDirect(%s) = false, want true (CN allocation)", ip)
		}
	}
	// Spot checks: addresses outside any CN allocation.
	for _, ip := range []string{
		"8.8.8.8",              // Google DNS (US)
		"1.1.1.1",              // Cloudflare (APNIC, not CN)
		"2001:4860:4860::8888", // Google IPv6 (US)
	} {
		if r.IsDirect(net.ParseIP(ip)) {
			t.Errorf("IsDirect(%s) = true, want false (non-CN)", ip)
		}
	}
}

// TestRouterConcurrentReloadAndLookup hammers Load and IsDirect from
// many goroutines at once: a reload must never expose a half-built
// table, panic, or lose in-flight lookups. Run with -race.
func TestRouterConcurrentReloadAndLookup(t *testing.T) {
	r := mustLoad(t, []string{"10.0.0.0/8", "2001:db8::/32"}, "")
	lists := [][]string{
		{"10.0.0.0/8", "192.168.0.0/16"},
		{"172.16.0.0/12", "2001:db8:1::/48"},
		{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"},
		{"192.0.2.0/24"},
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	// Queriers: continuous IsDirect across both families.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(1000 + id)))
			for {
				select {
				case <-stop:
					return
				default:
				}
				ip := net.IP([]byte{byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))})
				_ = r.IsDirect(ip)
				_ = r.Count()
				_ = r.CIDRs()
			}
		}(i)
	}
	// Reloaders: swap the whole list repeatedly, including a file
	// reload of the full APNIC list.
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := r.Load(lists[(id+j)%len(lists)], ""); err != nil {
					t.Errorf("concurrent Load error: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 3; i++ {
			if _, err := r.Load(nil, filepath.Join("testdata", "apnic-cn.txt")); err != nil {
				t.Errorf("concurrent APNIC Load error: %v", err)
				return
			}
		}
	}()
	time.Sleep(2 * time.Second)
	close(stop)
	wg.Wait()
	// After the storm, a final deterministic load must be fully
	// visible to lookups.
	if _, err := r.Load([]string{"10.0.0.0/8"}, ""); err != nil {
		t.Fatalf("final Load: %v", err)
	}
	if !r.IsDirect(net.ParseIP("10.9.9.9")) || r.IsDirect(net.ParseIP("11.0.0.1")) {
		t.Errorf("final list not consistently visible after concurrent reloads")
	}
}

// ---- Dialer tests ----

// listenLoopback starts a TCP listener on 127.0.0.1 and accepts (then
// closes) connections in the background.
func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln
}

// firstNonLoopbackIPv4 returns the IPv4 address of the first up,
// non-loopback interface, or "" when there is none.
func firstNonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if ip := ipnet.IP.To4(); ip != nil {
					return ip.String()
				}
			}
		}
	}
	return ""
}

// listenOn starts a TCP listener on ip (an address of this machine)
// and accepts (then closes) connections in the background.
func listenOn(t *testing.T, ip string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", ip, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln
}

func TestDialerDirectIPLiteral(t *testing.T) {
	ln := listenLoopback(t)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			return nil, fmt.Errorf("pool must not be called for a direct IP")
		},
		Router:  mustLoad(t, []string{"127.0.0.1/32"}, ""),
		DNSAddr: "",
		Log:     testLogger(),
	}
	c, err := d.Dial(context.Background(), "tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("Dial direct IP: %v", err)
	}
	c.Close()
	if poolCalled {
		t.Errorf("pool was called for a direct IP literal")
	}
}

func TestDialerPoolFallback(t *testing.T) {
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			c1, c2 := net.Pipe()
			_ = c1
			return c2, nil
		},
		Router:  mustLoad(t, []string{"10.0.0.0/8"}, ""),
		DNSAddr: "",
		Log:     testLogger(),
	}
	// Non-direct IP literal goes via the pool.
	c, err := d.Dial(context.Background(), "tcp", "198.51.100.1:443")
	if err != nil {
		t.Fatalf("Dial non-direct IP: %v", err)
	}
	c.Close()
	if !poolCalled {
		t.Errorf("pool was not called for a non-direct IP literal")
	}
	// A direct IP whose port is closed returns the dial error, not a
	// silent pool fallback (the direct decision is authoritative).
	poolCalled = false
	d2 := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			return nil, fmt.Errorf("pool called")
		},
		Router:  mustLoad(t, []string{"127.0.0.1/32"}, ""),
		DNSAddr: "",
		Log:     testLogger(),
	}
	ln := listenLoopback(t)
	ln.Close() // free the port so nothing listens on it
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if _, err := d2.Dial(context.Background(), "tcp", "127.0.0.1:"+port); err == nil {
		t.Errorf("Dial direct IP with closed port succeeded, want error")
	}
	if poolCalled {
		t.Errorf("pool was called after a direct dial failed")
	}
}

// TestDialerChecksAllResolvedIPsSeam: the decision loop over resolved
// IPs, with the resolution canned (deterministic, no DNS server). The
// first answer is not direct, the second is — the old Dial checked
// only ips[0] and sent this via the pool, so this test fails on the
// old code.
func TestDialerChecksAllResolvedIPsSeam(t *testing.T) {
	ln := listenLoopback(t)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			return nil, fmt.Errorf("pool must not be called when an answer is direct")
		},
		Router:  mustLoad(t, []string{"127.0.0.1/32"}, ""),
		DNSAddr: "127.0.0.1:53", // unused: resolveFn replaces the lookup
		Log:     testLogger(),
		resolveFn: func(ctx context.Context, host string) []net.IP {
			return []net.IP{net.ParseIP("198.51.100.1"), net.ParseIP("127.0.0.1")}
		},
	}
	c, err := d.Dial(context.Background(), "tcp", "example.test:"+port)
	if err != nil {
		t.Fatalf("Dial hostname with a direct second answer: %v", err)
	}
	c.Close()
	if poolCalled {
		t.Errorf("pool was called although the second resolved IP is direct")
	}
}

// TestDialerHostnameAllNonDirectSeam: a hostname with no direct answer
// goes via the pool.
func TestDialerHostnameAllNonDirectSeam(t *testing.T) {
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			c1, c2 := net.Pipe()
			_ = c1
			return c2, nil
		},
		Router:  mustLoad(t, []string{"10.0.0.0/8", "2001:db8:1::/48"}, ""),
		DNSAddr: "127.0.0.1:53",
		Log:     testLogger(),
		resolveFn: func(ctx context.Context, host string) []net.IP {
			return []net.IP{net.ParseIP("198.51.100.1"), net.ParseIP("2001:db8::99")}
		},
	}
	c, err := d.Dial(context.Background(), "tcp", "example.test:443")
	if err != nil {
		t.Fatalf("Dial hostname with no direct answer: %v", err)
	}
	c.Close()
	if !poolCalled {
		t.Errorf("pool was not called for a hostname with no direct answer")
	}
}

// ---- Fake DNS server (live resolver tests) ----
//
// The fake server works around two properties of this sandbox (verified
// empirically): unconnected UDP sendto is blocked (EPERM), so replies
// must go out on a CONNECTED socket; and connecting the listening
// socket itself — even briefly, even with an AF_UNSPEC disconnect
// afterwards — removes it from the kernel's UDP table, so it never
// receives another query. Replies therefore come from a SEPARATE
// socket per query. The listener and each reply socket share the
// server's port via SO_REUSEPORT (15 on Linux; not in the stdlib
// syscall package), and each reply socket is connected to its peer
// and closed after one send. The server waits briefly after the
// first query so the resolver's parallel A/AAAA queries are both
// queued on the (unconnected) listener before any reply socket
// exists — a query arriving while a reply socket exists could hash
// to it and be lost.
const soReusePort = 15 // SO_REUSEPORT on Linux

// newReuseUDP creates a UDP socket bound to addr with SO_REUSEPORT,
// wrapped as *net.UDPConn.
func newReuseUDP(addr *net.UDPAddr) (*net.UDPConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soReusePort, 1); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	sa := &syscall.SockaddrInet4{Port: addr.Port}
	copy(sa.Addr[:], addr.IP.To4())
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "udp")
	pc, err := net.FilePacketConn(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("not a UDPConn: %T", pc)
	}
	return uc, nil
}

// replyFromUDP sends resp to peer from a fresh SO_REUSEPORT socket
// bound to serverAddr (so the source is the server's address),
// connected to the peer (connected send).
func replyFromUDP(serverAddr, peer *net.UDPAddr, resp []byte) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soReusePort, 1); err != nil {
		return err
	}
	sa := &syscall.SockaddrInet4{Port: serverAddr.Port}
	copy(sa.Addr[:], serverAddr.IP.To4())
	if err := syscall.Bind(fd, sa); err != nil {
		return err
	}
	psa := &syscall.SockaddrInet4{Port: peer.Port}
	copy(psa.Addr[:], peer.IP.To4())
	if err := syscall.Connect(fd, psa); err != nil {
		return err
	}
	return syscall.Sendto(fd, resp, 0, nil)
}

// fakeDNSServer is a minimal UDP DNS server for tests: it answers A
// queries for any name with aAnswers and AAAA queries with aaaaAnswers.
type fakeDNSServer struct {
	conn        *net.UDPConn
	aAnswers    []net.IP
	aaaaAnswers []net.IP
}

func startFakeDNS(t *testing.T, a, aaaa []net.IP) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		// The fake server is built around Linux SO_REUSEPORT (see
		// above); the resolver logic itself is platform-independent
		// and covered by the Linux run.
		t.Skip("fake DNS server needs Linux SO_REUSEPORT")
	}
	conn, err := newReuseUDP(&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("fake DNS listen: %v", err)
	}
	s := &fakeDNSServer{conn: conn, aAnswers: a, aaaaAnswers: aaaa}
	go s.serve()
	t.Cleanup(func() { conn.Close() })
	return conn.LocalAddr().String()
}

func (s *fakeDNSServer) serve() {
	buf := make([]byte, 2048)
	for {
		n, peer, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := append([]byte(nil), buf[:n]...)
		// Let the resolver's parallel A/AAAA queries both queue
		// before any reply socket exists (see the note above).
		time.Sleep(100 * time.Millisecond)
		s.reply(peer, req)
		// Drain already-queued queries the same way.
		for {
			_ = s.conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			n2, peer2, err := s.conn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			req2 := append([]byte(nil), buf[:n2]...)
			s.reply(peer2, req2)
		}
		_ = s.conn.SetReadDeadline(time.Time{})
	}
}

func (s *fakeDNSServer) reply(peer *net.UDPAddr, req []byte) {
	resp := s.answer(req)
	if resp == nil {
		return
	}
	_ = replyFromUDP(s.conn.LocalAddr().(*net.UDPAddr), peer, resp)
}

func (s *fakeDNSServer) answer(req []byte) []byte {
	if len(req) < 12 {
		return nil
	}
	qdcount := binary.BigEndian.Uint16(req[4:6])
	if qdcount != 1 {
		return nil
	}
	off := 12
	for {
		if off >= len(req) {
			return nil
		}
		l := int(req[off])
		if l == 0 {
			off++
			break
		}
		off += 1 + l
	}
	if off+4 > len(req) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(req[off : off+2])
	question := req[12 : off+4]
	var answers []net.IP
	var atype uint16
	switch qtype {
	case 1:
		answers, atype = s.aAnswers, 1
	case 28:
		answers, atype = s.aaaaAnswers, 28
	default:
		answers, atype = nil, qtype
	}
	resp := make([]byte, 0, 12+len(question)+len(answers)*18)
	hdr := make([]byte, 12)
	copy(hdr[0:2], req[0:2]) // transaction ID
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(answers)))
	resp = append(resp, hdr...)
	resp = append(resp, question...)
	for _, ip := range answers {
		resp = append(resp, 0xc0, 0x0c) // NAME: pointer to the question
		var tmp [2]byte
		binary.BigEndian.PutUint16(tmp[:], atype)
		resp = append(resp, tmp[:]...)
		binary.BigEndian.PutUint16(tmp[:], 1) // CLASS IN
		resp = append(resp, tmp[:]...)
		var ttl [4]byte
		binary.BigEndian.PutUint32(ttl[:], 60)
		resp = append(resp, ttl[:]...)
		var rd []byte
		if atype == 1 {
			rd = ip.To4()
		} else {
			rd = ip.To16()
		}
		binary.BigEndian.PutUint16(tmp[:], uint16(len(rd)))
		resp = append(resp, tmp[:]...)
		resp = append(resp, rd...)
	}
	return resp
}

// TestResolveAllReturnsAllAnswers: the resolver must surface every
// answer, not just the first. The old resolve() returned ips[0] only,
// so this test fails on the old code.
func TestResolveAllReturnsAllAnswers(t *testing.T) {
	dnsAddr := startFakeDNS(t,
		[]net.IP{net.ParseIP("198.51.100.1"), net.ParseIP("127.0.0.1")},
		nil)
	d := &Dialer{Router: mustLoad(t, nil, ""), DNSAddr: dnsAddr, Log: testLogger()}
	ips := d.resolveAll(context.Background(), "example.test")
	if len(ips) != 2 {
		t.Fatalf("resolveAll = %v, want 2 answers", ips)
	}
	want := map[string]bool{"198.51.100.1": true, "127.0.0.1": true}
	for _, ip := range ips {
		if !want[ip.String()] {
			t.Errorf("resolveAll returned unexpected IP %v", ip)
		}
		delete(want, ip.String())
	}
	if len(want) != 0 {
		t.Errorf("resolveAll missing answers: %v", want)
	}
}

// TestDialerChecksAllResolvedIPsLive: a hostname whose FIRST answer is
// not direct but whose SECOND answer is direct must still go direct,
// through the real resolver. The direct answer is a non-loopback
// address of this machine: the resolver sorts loopback first (RFC
// 6724), so a loopback direct answer would come back first and mask
// the old ips[0]-only bug.
func TestDialerChecksAllResolvedIPsLive(t *testing.T) {
	ip := firstNonLoopbackIPv4(t)
	if ip == "" {
		t.Skip("no non-loopback IPv4 interface")
	}
	ln := listenOn(t, ip)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	dnsAddr := startFakeDNS(t,
		[]net.IP{net.ParseIP("198.51.100.1"), net.ParseIP(ip)},
		nil)
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			return nil, fmt.Errorf("pool must not be called when an answer is direct")
		},
		Router:  mustLoad(t, []string{ip + "/32"}, ""),
		DNSAddr: dnsAddr,
		Log:     testLogger(),
	}
	c, err := d.Dial(context.Background(), "tcp", "example.test:"+port)
	if err != nil {
		t.Fatalf("Dial hostname with a direct second answer: %v", err)
	}
	c.Close()
	if poolCalled {
		t.Errorf("pool was called although the second resolved IP is direct")
	}
}

// TestDialerHostnameAllNonDirectLive: a hostname with no direct answer
// goes via the pool (live resolver path).
func TestDialerHostnameAllNonDirectLive(t *testing.T) {
	dnsAddr := startFakeDNS(t,
		[]net.IP{net.ParseIP("198.51.100.1"), net.ParseIP("203.0.113.2")},
		[]net.IP{net.ParseIP("2001:db8::99")})
	poolCalled := false
	d := &Dialer{
		Pool: func(ctx context.Context, network, address string) (net.Conn, error) {
			poolCalled = true
			c1, c2 := net.Pipe()
			_ = c1
			return c2, nil
		},
		Router:  mustLoad(t, []string{"10.0.0.0/8", "2001:db8:1::/48"}, ""),
		DNSAddr: dnsAddr,
		Log:     testLogger(),
	}
	c, err := d.Dial(context.Background(), "tcp", "example.test:443")
	if err != nil {
		t.Fatalf("Dial hostname with no direct answer: %v", err)
	}
	c.Close()
	if !poolCalled {
		t.Errorf("pool was not called for a hostname with no direct answer")
	}
}

// ---- Benchmarks (full APNIC CN list) ----

var (
	benchRouter     *Router
	benchPrefixes   []netip.Prefix // raw (unnormalised) APNIC prefixes, for the linear baseline
	benchHitIPs     []net.IP
	benchMissIPs    []net.IP
	benchMixedIPs   []net.IP
	benchSetupOnce  sync.Once
	benchSetupError error
)

func setupBench(b *testing.B) {
	b.Helper()
	benchSetupOnce.Do(func() {
		benchRouter = New(testLogger())
		_, benchSetupError = benchRouter.Load(nil, filepath.Join("testdata", "apnic-cn.txt"))
		if benchSetupError != nil {
			return
		}
		// Raw prefixes for the linear-scan baseline.
		data, err := os.ReadFile(filepath.Join("testdata", "apnic-cn.txt"))
		if err != nil {
			benchSetupError = err
			return
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			p, err := parsePrefix(line)
			if err != nil {
				benchSetupError = err
				return
			}
			benchPrefixes = append(benchPrefixes, p)
		}
		rng := rand.New(rand.NewSource(20261205))
		// Hits: random addresses inside random APNIC prefixes.
		for i := 0; i < 10000; i++ {
			p := benchPrefixes[rng.Intn(len(benchPrefixes))]
			addr := p.Addr()
			if addr.Is4() {
				b4 := addr.As4()
				// Random host bits inside the prefix.
				hostBits := 32 - p.Bits()
				var r uint32
				if hostBits > 0 {
					r = rng.Uint32() & ((uint32(1) << hostBits) - 1)
				}
				base := binary.BigEndian.Uint32(b4[:]) | r
				var out [4]byte
				binary.BigEndian.PutUint32(out[:], base)
				benchHitIPs = append(benchHitIPs, net.IP(out[:]))
			} else {
				b16 := addr.As16()
				hostBits := 128 - p.Bits()
				// Randomise only the low 64 bits (enough entropy).
				lo := binary.BigEndian.Uint64(b16[8:])
				if hostBits > 64 {
					hostBits = 64
				}
				var mask uint64
				if hostBits > 0 {
					mask = ^uint64(0) >> (64 - hostBits)
				}
				lo |= rng.Uint64() & mask
				var out [16]byte
				copy(out[:8], b16[:8])
				binary.BigEndian.PutUint64(out[8:], lo)
				benchHitIPs = append(benchHitIPs, net.IP(out[:]))
			}
		}
		// Misses: random addresses verified outside the list.
		for len(benchMissIPs) < 10000 {
			ip := net.IP([]byte{byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))})
			if !benchRouter.IsDirect(ip) {
				benchMissIPs = append(benchMissIPs, ip)
			}
		}
		benchMixedIPs = append(benchMixedIPs, benchHitIPs[:5000]...)
		benchMixedIPs = append(benchMixedIPs, benchMissIPs[:5000]...)
		rng.Shuffle(len(benchMixedIPs), func(i, j int) {
			benchMixedIPs[i], benchMixedIPs[j] = benchMixedIPs[j], benchMixedIPs[i]
		})
	})
	if benchSetupError != nil {
		b.Fatalf("benchmark setup: %v", benchSetupError)
	}
}

func BenchmarkRouterLoadAPNIC(b *testing.B) {
	setupBench(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := New(testLogger())
		if _, err := r.Load(nil, filepath.Join("testdata", "apnic-cn.txt")); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRouterIsDirectHit(b *testing.B) {
	setupBench(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = benchRouter.IsDirect(benchHitIPs[i%len(benchHitIPs)])
	}
}

func BenchmarkRouterIsDirectMiss(b *testing.B) {
	setupBench(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = benchRouter.IsDirect(benchMissIPs[i%len(benchMissIPs)])
	}
}

func BenchmarkRouterIsDirectMixed(b *testing.B) {
	setupBench(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = benchRouter.IsDirect(benchMixedIPs[i%len(benchMixedIPs)])
	}
}

// linearIsDirect is the old O(N) scan (one Contains per prefix), kept
// as the baseline the binary-search table replaces.
func linearIsDirect(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func BenchmarkRouterIsDirectLinearBaseline(b *testing.B) {
	setupBench(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ip := benchMixedIPs[i%len(benchMixedIPs)]
		addr, _ := netip.AddrFromSlice(ip)
		_ = linearIsDirect(benchPrefixes, addr.Unmap())
	}
}
