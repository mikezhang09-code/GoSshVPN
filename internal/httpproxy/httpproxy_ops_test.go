// Tests for the Sprint D D1 HTTP proxy options: max_conns and the
// relay idle timeout on CONNECT relays. All connections here are TCP
// on 127.0.0.1, so the sandbox's one-way-broken UDP loopback does
// not apply.
package httpproxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"sshvpn/internal/log"
)

// startTestProxyWithLimits starts a proxy with the D1 limits applied.
// It mirrors startTestProxy in httpproxy_test.go with MaxConns and
// RelayIdleTimeout added.
func startTestProxyWithLimits(t *testing.T, maxConns int, idle time.Duration) (*Server, string) {
	t.Helper()
	srv := &Server{
		Addr:             "127.0.0.1:0",
		Dial:             directDial,
		Log:              log.New(log.ErrorLevel),
		MaxConns:         maxConns,
		RelayIdleTimeout: idle,
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	t.Cleanup(srv.Stop)
	return srv, srv.ln.Addr().String()
}

// connectViaProxy sends a CONNECT for target to the proxy and returns
// the client connection after the 200 response.
func connectViaProxy(t *testing.T, proxyAddr, target string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	if _, err := c.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")); err != nil {
		c.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		c.Close()
		t.Fatalf("read CONNECT response: %v", err)
	}
	if !strings.Contains(line, "200") {
		c.Close()
		t.Fatalf("CONNECT response = %q, want 200", strings.TrimSpace(line))
	}
	// Consume the blank line ending the response head.
	if _, err := br.ReadString('\n'); err != nil {
		c.Close()
		t.Fatalf("read CONNECT response end: %v", err)
	}
	return c
}

func TestHTTPMaxConnsRejectsExcess(t *testing.T) {
	// Fake upstream that accepts and holds the connection, so the
	// first CONNECT occupies the single slot.
	up := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	})
	_ = up
	// The proxy dials directDial, so the CONNECT target must be the
	// fake upstream's own address.
	_, addr := startTestProxyWithLimits(t, 1, 0)
	target := up.addr()

	c1 := connectViaProxy(t, addr, target)
	defer c1.Close()

	// Second connection must be closed at once, not queued.
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial second connection: %v", err)
	}
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Write([]byte("CONNECT " + target + " HTTP/1.1\r\n\r\n")); err != nil {
		// Already closed before the write: also a rejection.
		return
	}
	_, err = bufio.NewReader(c2).ReadString('\n')
	if err == nil {
		t.Fatal("second connection got a response, want it closed (limit 1)")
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

func TestHTTPMaxConnsUnlimitedByDefault(t *testing.T) {
	up := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	})
	_, addr := startTestProxyWithLimits(t, 0, 0)
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < 5; i++ {
		conns = append(conns, connectViaProxy(t, addr, up.addr()))
	}
}

func TestHTTPRelayIdleTimeoutClosesSilentConn(t *testing.T) {
	up := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	})
	_, addr := startTestProxyWithLimits(t, 0, 300*time.Millisecond)
	c := connectViaProxy(t, addr, up.addr())
	defer c.Close()
	// Both sides stay silent: the proxy must close the relay after
	// the idle timeout instead of parking it forever.
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("read on silent relay succeeded, want EOF after the idle timeout")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("read timed out after 5s, want the proxy to close the idle relay (err %v)", err)
	}
}

func TestHTTPRelayIdleTimeoutDisabledKeepsSilentConn(t *testing.T) {
	up := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	})
	_, addr := startTestProxyWithLimits(t, 0, 0)
	c := connectViaProxy(t, addr, up.addr())
	defer c.Close()
	// No timeout configured: a silent relay stays open — a read
	// times out on the client's own deadline instead of returning
	// EOF from a proxy-side close.
	_ = c.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("read err = %v, want a client-side timeout (connection still open)", err)
	}
}
