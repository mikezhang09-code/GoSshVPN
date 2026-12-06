// Tests for the Sprint D D1 SOCKS5 options: max_conns and the relay
// idle timeout. All connections here are TCP on 127.0.0.1, so the
// sandbox's one-way-broken UDP loopback does not apply.
package socks5

import (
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

func startTestServer(t *testing.T, maxConns int, idle time.Duration) (*Server, string) {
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
	_, addr := startTestServer(t, 1, 0)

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
	_, addr := startTestServer(t, 0, 0)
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
	_, addr := startTestServer(t, 0, 300*time.Millisecond)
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
	_, addr := startTestServer(t, 0, 0)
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
	_, addr := startTestServer(t, 0, 300*time.Millisecond)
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
