package socks5

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sshvpn/internal/log"
)

// startTestServer starts a SOCKS5 server whose Dial is dial, on a
// loopback port. The caller owns Stop; it must be called exactly once.
func startTestServer(t *testing.T, dial DialFunc) (*Server, string) {
	t.Helper()
	srv := &Server{
		Addr: "127.0.0.1:0",
		Dial: dial,
		Log:  log.New(log.ErrorLevel),
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start SOCKS5 server: %v", err)
	}
	return srv, srv.ln.Addr().String()
}

// startEchoUpstream starts a TCP listener that echoes back one read
// (up to 4096 bytes) and then closes. It reports what it received.
func startEchoUpstream(t *testing.T) (string, chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo upstream: %v", err)
	}
	seen := make(chan []byte, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				seen <- append([]byte(nil), buf[:n]...)
				_, _ = c.Write(buf[:n])
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), seen
}

// portOf returns the port of a "host:port" address as an int.
func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	return port
}

func dialProxy(t *testing.T, proxyAddr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

// greet sends a no-auth greeting and checks the method-selection reply.
func greet(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("read method selection: %v", err)
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("method selection = %v, want [5 0]", rep)
	}
}

// connectRequest sends a CONNECT request for the given address type
// and returns the 10-byte reply (for IPv4) or the raw reply bytes.
func connectRequest(t *testing.T, c net.Conn, req []byte) []byte {
	t.Helper()
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write CONNECT request: %v", err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("read CONNECT reply: %v", err)
	}
	return rep
}

func ipv4Request(ip net.IP, port int) []byte {
	return []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
}

func TestBuildReply(t *testing.T) {
	// IPv4 upstream address: ATYP 1 with the address and port.
	rep := buildReply(&net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 54321})
	want := []byte{0x05, 0x00, 0x00, 0x01, 192, 0, 2, 10, 0xD4, 0x31}
	if !bytes.Equal(rep, want) {
		t.Errorf("buildReply(IPv4) = %v, want %v", rep, want)
	}
	// A 4-in-6 address is rendered as IPv4.
	rep = buildReply(&net.TCPAddr{IP: net.ParseIP("::ffff:10.0.0.1"), Port: 80})
	if !bytes.Equal(rep[:4], []byte{0x05, 0x00, 0x00, 0x01}) || !bytes.Equal(rep[4:8], []byte{10, 0, 0, 1}) {
		t.Errorf("buildReply(4-in-6) = %v, want IPv4 form", rep)
	}
	// IPv6 upstream address: no IPv6 form exists, so the reply is the
	// zero IPv4 address (the client must not depend on it).
	rep = buildReply(&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443})
	if !bytes.Equal(rep, []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("buildReply(IPv6) = %v, want zero IPv4 reply", rep)
	}
	// Non-TCP and nil addresses fall back the same way.
	if rep := buildReply(&net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 53}); !bytes.Equal(rep, []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("buildReply(UDPAddr) = %v, want zero IPv4 reply", rep)
	}
	if rep := buildReply(nil); !bytes.Equal(rep, []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("buildReply(nil) = %v, want zero IPv4 reply", rep)
	}
}

func TestServerStartBadAddress(t *testing.T) {
	srv := &Server{Addr: "127.0.0.1:99999", Dial: nil, Log: log.New(log.ErrorLevel)}
	if err := srv.Start(); err == nil {
		t.Errorf("Start(bad address) succeeded, want error")
		srv.Stop()
	}
}

func TestConnectIPv4Echo(t *testing.T) {
	upAddr, seen := startEchoUpstream(t)
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	// CONNECT to 127.0.0.1:<upstream port>.
	rep := connectRequest(t, c, ipv4Request(net.ParseIP("127.0.0.1").To4(), portOf(t, upAddr)))
	if rep[0] != 0x05 || rep[1] != 0x00 || rep[2] != 0x00 || rep[3] != 0x01 {
		t.Fatalf("CONNECT reply = %v, want success with ATYP 1", rep)
	}
	if !bytes.Equal(rep[4:8], []byte{127, 0, 0, 1}) {
		t.Errorf("CONNECT reply bound address = %v, want 127.0.0.1", rep[4:8])
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("write tunneled data: %v", err)
	}
	echo := make([]byte, 5)
	if _, err := io.ReadFull(c, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echo) != "hello" {
		t.Errorf("echo = %q, want hello", echo)
	}
	select {
	case got := <-seen:
		if string(got) != "hello" {
			t.Errorf("upstream got %q, want hello", got)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("upstream never received the tunneled data")
	}
}

func TestConnectDomain(t *testing.T) {
	upAddr, _ := startEchoUpstream(t)
	_, upPortStr, _ := net.SplitHostPort(upAddr)
	var dialed string
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = address
		var d net.Dialer
		// The test hostname "localhost" is dialed as-is by the
		// production path; here the dialer redirects to the echo
		// upstream so no real DNS is involved.
		return d.DialContext(ctx, network, upAddr)
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	// ATYP 3 (domain), length-prefixed "localhost".
	port := portOf(t, upAddr)
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len("localhost"))}
	req = append(req, []byte("localhost")...)
	req = append(req, byte(port>>8), byte(port))
	rep := connectRequest(t, c, req)
	if rep[1] != 0x00 {
		t.Fatalf("CONNECT reply = %v, want success", rep)
	}
	if want := "localhost:" + upPortStr; dialed != want {
		t.Errorf("Dial target = %q, want %q", dialed, want)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write tunneled data: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(c, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echo) != "ping" {
		t.Errorf("echo = %q, want ping", echo)
	}
}

func TestConnectIPv6(t *testing.T) {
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
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				_, _ = c.Write(buf[:n])
			}(c)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := portOf(t, ln.Addr().String())
	var dialed string
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = address
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	// ATYP 4 (IPv6), 16-byte ::1.
	req := []byte{0x05, 0x01, 0x00, 0x04}
	req = append(req, net.ParseIP("::1").To16()...)
	req = append(req, byte(port>>8), byte(port))
	rep := connectRequest(t, c, req)
	if rep[1] != 0x00 {
		t.Fatalf("CONNECT reply = %v, want success", rep)
	}
	if dialed != "[::1]:"+portStr {
		t.Errorf("Dial target = %q, want [::1]:%s", dialed, portStr)
	}
	if _, err := c.Write([]byte("v6")); err != nil {
		t.Fatalf("write tunneled data: %v", err)
	}
	echo := make([]byte, 2)
	if _, err := io.ReadFull(c, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echo) != "v6" {
		t.Errorf("echo = %q, want v6", echo)
	}
}

func TestConnectDialFailure(t *testing.T) {
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errDialRefused
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	// The reply is REP 5 (connection refused) and then the server
	// closes the connection.
	rep := connectRequest(t, c, ipv4Request(net.ParseIP("203.0.113.1").To4(), 443))
	if rep[0] != 0x05 || rep[1] != 0x05 {
		t.Errorf("CONNECT reply = %v, want REP 5 (connection refused)", rep)
	}
	// The server closes after a failed dial: a further read gets EOF.
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Errorf("connection stayed open after a failed dial, want it closed")
	}
}

// errDialRefused is a sentinel dial error for the failure tests.
var errDialRefused = &dialError{"connection refused"}

type dialError struct{ msg string }

func (e *dialError) Error() string { return e.msg }

func TestUDPAssociateRejected(t *testing.T) {
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errDialRefused
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	// CMD 0x03 (UDP ASSOCIATE) is refused with REP 7 (command not
	// supported); the dial function must never be called for it.
	rep := connectRequest(t, c, []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	if rep[0] != 0x05 || rep[1] != 0x07 {
		t.Errorf("UDP ASSOCIATE reply = %v, want REP 7", rep)
	}
}

func TestBindRejected(t *testing.T) {
	dialCalled := false
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCalled = true
		return nil, errDialRefused
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	// CMD 0x02 (BIND) is not CONNECT: refused with REP 7, no dial.
	rep := connectRequest(t, c, []byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
	if rep[0] != 0x05 || rep[1] != 0x07 {
		t.Errorf("BIND reply = %v, want REP 7", rep)
	}
	if dialCalled {
		t.Errorf("dial was called for a BIND request")
	}
}

func TestUnsupportedAddressType(t *testing.T) {
	dialCalled := false
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCalled = true
		return nil, errDialRefused
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	// ATYP 0x05 does not exist: refused with REP 8 (address type
	// not supported), before the port is even read.
	rep := connectRequest(t, c, []byte{0x05, 0x01, 0x00, 0x05, 0, 0})
	if rep[0] != 0x05 || rep[1] != 0x08 {
		t.Errorf("bad ATYP reply = %v, want REP 8", rep)
	}
	if dialCalled {
		t.Errorf("dial was called for an unsupported address type")
	}
}

func TestBadVersionRejected(t *testing.T) {
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errDialRefused
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	// A non-SOCKS5 version byte: the server closes without replying.
	if _, err := c.Write([]byte{0x04, 0x01, 0x00}); err != nil {
		t.Fatalf("write bad version: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err == nil {
		t.Errorf("server replied to a bad version byte, want the connection closed")
	}
}

func TestMalformedClientSurvived(t *testing.T) {
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	})
	defer srv.Stop()

	// A client that sends a truncated greeting and disconnects must
	// not break the server: a good client afterwards still works.
	bad, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = bad.Write([]byte{0x05, 0x02, 0x00}) // claims 2 methods, sends 1
	bad.Close()
	time.Sleep(100 * time.Millisecond)

	upAddr, _ := startEchoUpstream(t)
	port := portOf(t, upAddr)
	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	rep := connectRequest(t, c, ipv4Request(net.ParseIP("127.0.0.1").To4(), port))
	if rep[1] != 0x00 {
		t.Fatalf("CONNECT after a malformed client = %v, want success", rep)
	}
}

func TestHalfCloseRelay(t *testing.T) {
	// Upstream reads until the client half-closes, then answers; the
	// answer must reach the client and the client must then see EOF
	// (the upstream's half-close propagates back).
	seen := make(chan []byte, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b, _ := io.ReadAll(c)
				seen <- b
				_, _ = c.Write([]byte("DONE"))
			}(c)
		}
	}()
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	port := portOf(t, ln.Addr().String())
	rep := connectRequest(t, c, ipv4Request(net.ParseIP("127.0.0.1").To4(), port))
	if rep[1] != 0x00 {
		t.Fatalf("CONNECT reply = %v, want success", rep)
	}
	if _, err := c.Write([]byte("DATA")); err != nil {
		t.Fatalf("write tunneled data: %v", err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("client half-close: %v", err)
	}
	select {
	case got := <-seen:
		if string(got) != "DATA" {
			t.Errorf("upstream got %q, want DATA", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("upstream never saw EOF after client half-close")
	}
	// The upstream's reply arrives, then EOF once it closes.
	rest, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read tunneled reply: %v", err)
	}
	if string(rest) != "DONE" {
		t.Errorf("client got %q, want DONE", rest)
	}
}

func TestPipelinedBytesAfterConnect(t *testing.T) {
	// Bytes sent in the same segment as the CONNECT request, after
	// the request itself, must reach the upstream: the server reads
	// the request through a bufio.Reader, so those bytes can sit in
	// the reader's buffer while the relay reads from the raw
	// connection. Dropping them silently corrupts the tunneled
	// stream (the same class of bug httpproxy's CONNECT already
	// handles by flushing br.Buffered()).
	seen := make(chan []byte, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b, _ := io.ReadAll(c)
				seen <- b
			}(c)
		}
	}()
	srv, proxyAddr := startTestServer(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	})
	defer srv.Stop()

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	greet(t, c)
	port := portOf(t, ln.Addr().String())
	// One write: the whole CONNECT request plus tunneled bytes.
	req := ipv4Request(net.ParseIP("127.0.0.1").To4(), port)
	req = append(req, []byte("PIPELINED")...)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write CONNECT+data: %v", err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("read CONNECT reply: %v", err)
	}
	if rep[1] != 0x00 {
		t.Fatalf("CONNECT reply = %v, want success", rep)
	}
	// Half-close so the upstream's ReadAll ends and reports.
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("client half-close: %v", err)
	}
	select {
	case got := <-seen:
		if string(got) != "PIPELINED" {
			t.Errorf("upstream got %q, want PIPELINED", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("upstream never received the pipelined bytes")
	}
}

// ---- Sprint D D1 ops tests (merged from sprint-d/d1-ops; helper renamed
// to avoid colliding with the D2 startTestServer above) ----

// holdingUpstream accepts connections and holds them open until the
// test ends, so a relayed connection stays alive unless the server
// closes it. It counts accepted connections.
type holdingUpstream struct {
	ln       net.Listener
	accepted atomic.Int32
	done     chan struct{}
	wg       sync.WaitGroup
}

func startHoldingUpstream(t *testing.T) *holdingUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen holding upstream: %v", err)
	}
	h := &holdingUpstream{ln: ln, done: make(chan struct{})}
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.accepted.Add(1)
			h.wg.Add(1)
			go func() {
				defer h.wg.Done()
				// Close the connection when the relay half-closes
				// it (Copy ends on EOF) or when the test ends:
				// otherwise the server's relay never sees EOF on
				// its read side and Server.Stop waits for the
				// handler forever.
				copyDone := make(chan struct{})
				go func() {
					_, _ = io.Copy(io.Discard, c)
					close(copyDone)
				}()
				select {
				case <-h.done:
				case <-copyDone:
				}
				c.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		close(h.done)
		ln.Close()
		h.wg.Wait()
	})
	return h
}

// socks5Connect performs a SOCKS5 greeting + CONNECT to 10.0.0.1:80
// against the server and returns the established client connection.
func socks5Connect(t *testing.T, serverAddr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", serverAddr)
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		t.Fatalf("write greeting: %v", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		c.Close()
		t.Fatalf("read greeting reply: %v", err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		c.Close()
		t.Fatalf("greeting reply = %v, want [5 0]", resp)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0, 80}); err != nil {
		c.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		c.Close()
		t.Fatalf("read CONNECT reply: %v", err)
	}
	if rep[1] != 0x00 {
		c.Close()
		t.Fatalf("CONNECT reply rep = %d, want 0", rep[1])
	}
	return c
}

func startTestServerWithLimits(t *testing.T, maxConns int, idle time.Duration) (*Server, string) {
	t.Helper()
	up := startHoldingUpstream(t)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, up.ln.Addr().String())
	}
	srv := &Server{
		Addr:             "127.0.0.1:0",
		Dial:             dial,
		Log:              log.New(log.ErrorLevel),
		MaxConns:         maxConns,
		RelayIdleTimeout: idle,
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(srv.Stop)
	return srv, srv.ln.Addr().String()
}

func TestMaxConnsRejectsExcess(t *testing.T) {
	_, addr := startTestServerWithLimits(t, 1, 0)

	// First connection holds the single slot.
	c1 := socks5Connect(t, addr)
	defer c1.Close()

	// Second connection must be closed at once, not queued.
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial second connection: %v", err)
	}
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		// Already closed before the write: also a rejection.
		return
	}
	buf := make([]byte, 2)
	_, err = io.ReadFull(c2, buf)
	if err == nil {
		t.Fatal("second connection got a greeting reply, want it closed (limit 1)")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("second connection timed out waiting, want it closed promptly (err %v)", err)
	}

	// The first connection is untouched by the rejection: it is
	// still open (a read times out instead of returning EOF).
	_ = c1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, err = c1.Read(make([]byte, 1))
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("first connection read err = %v, want a timeout (still open)", err)
	}
}

func TestMaxConnsUnlimitedByDefault(t *testing.T) {
	_, addr := startTestServerWithLimits(t, 0, 0)
	// With no cap, several simultaneous connections all complete
	// the handshake.
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < 5; i++ {
		conns = append(conns, socks5Connect(t, addr))
	}
}

func TestRelayIdleTimeoutClosesSilentConn(t *testing.T) {
	_, addr := startTestServerWithLimits(t, 0, 300*time.Millisecond)
	c := socks5Connect(t, addr)
	defer c.Close()
	// Both sides stay silent: the server must close the relay after
	// the idle timeout instead of parking it forever.
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("read on silent relay succeeded, want EOF after the idle timeout")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("read timed out after 5s, want the server to close the idle relay (err %v)", err)
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Logf("read err = %v (any non-timeout close is acceptable)", err)
	}
}

func TestRelayIdleTimeoutDisabledKeepsSilentConn(t *testing.T) {
	_, addr := startTestServerWithLimits(t, 0, 0)
	c := socks5Connect(t, addr)
	defer c.Close()
	// No timeout configured: a silent relay stays open — a read
	// times out on the client's own deadline instead of returning
	// EOF from a server-side close.
	_ = c.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("read err = %v, want a client-side timeout (connection still open)", err)
	}
}

func TestRelayIdleTimeoutLiveConnUnaffected(t *testing.T) {
	// A connection that keeps sending must not be cut off by the
	// idle timeout: the deadline refreshes on every read. The
	// holding upstream never replies, so the client drives the
	// traffic; the server must keep the relay open past the
	// timeout. (The loop only writes: a blocking read here would
	// space the writes out past the timeout and the relay would
	// legitimately go idle.)
	_, addr := startTestServerWithLimits(t, 0, 300*time.Millisecond)
	c := socks5Connect(t, addr)
	defer c.Close()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatalf("write on live relay failed: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// One final write right after the loop: it must still succeed,
	// proving the relay survived 1.5s of traffic with a 300ms idle
	// timeout — a per-direction timeout would have cut the silent
	// upstream side long ago.
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("final write on live relay failed: %v", err)
	}
	// The relay is still open immediately after that write: a short
	// read times out on the client's own deadline (well inside the
	// 300ms silence budget) instead of returning EOF from a
	// server-side close. (A read after the loop with a long
	// deadline would legitimately return EOF: once the writes
	// stop, the relay goes idle and the server closes it.)
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("read err = %v, want a client-side timeout (relay still open)", err)
	}
}
