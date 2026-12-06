package httpproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"sshvpn/internal/log"
)

// errTestDial is the sentinel dial error for the failure tests.
var errTestDial = errors.New("test dial failure")

// recordingDial dials upstreamAddr regardless of the requested address
// and records what was requested.
type recordingDial struct {
	upstream string
	got      []string
}

func (r *recordingDial) dial(ctx context.Context, network, address string) (net.Conn, error) {
	r.got = append(r.got, address)
	var d net.Dialer
	return d.DialContext(ctx, network, r.upstream)
}

func TestConnectEcho(t *testing.T) {
	// A plain CONNECT (no pipelined bytes, no half-close): the 200
	// reply, then data flows both ways until the client closes.
	f := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, 1024)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		_, _ = c.Write(buf[:n])
	})
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("CONNECT " + f.addr() + " HTTP/1.1\r\nHost: " + f.addr() + "\r\n\r\n")); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q, err = %v", status, err)
	}
	if line, err := br.ReadString('\n'); err != nil || strings.TrimRight(line, "\r\n") != "" {
		t.Fatalf("CONNECT reply blank line = %q, err = %v", line, err)
	}
	if _, err := c.Write([]byte("PING")); err != nil {
		t.Fatalf("write tunneled data: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echo) != "PING" {
		t.Errorf("echo = %q, want PING", echo)
	}
}

func TestConnectDialFailure502(t *testing.T) {
	srv := &Server{
		Addr: "127.0.0.1:0",
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, errTestDial
		},
		Log: log.New(log.ErrorLevel),
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	c, err := net.Dial("tcp", srv.ln.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(status, "502") {
		t.Errorf("CONNECT status = %q, want 502 Bad Gateway", status)
	}
}

func TestPlainDialFailure502(t *testing.T) {
	srv := &Server{
		Addr: "127.0.0.1:0",
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, errTestDial
		},
		Log: log.New(log.ErrorLevel),
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	resp := postThroughProxy(t, srv.ln.Addr().String(),
		"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if !strings.Contains(string(resp), "502") {
		t.Errorf("response = %q, want 502 Bad Gateway", resp)
	}
}

func TestPlainHopHeadersStrippedAndHostAdded(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	// No Host header from the client (the proxy must add one), a
	// query string, and every hop-by-hop header the proxy strips.
	resp := postThroughProxy(t, proxyAddr,
		"GET http://"+f.addr()+"/path?q=1&r=2 HTTP/1.1\r\n"+
			"Connection: keep-alive\r\n"+
			"Proxy-Connection: keep-alive\r\n"+
			"Keep-Alive: timeout=5\r\n"+
			"TE: trailers\r\n"+
			"Trailer: X-Trailer\r\n"+
			"Proxy-Authorization: Basic abc\r\n"+
			"Upgrade: websocket\r\n"+
			"X-Custom: keep-me\r\n\r\n")
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("unexpected response: %q", resp)
	}
	req := <-up.reqCh
	if len(req.lines) == 0 || req.lines[0] != "GET /path?q=1&r=2 HTTP/1.1" {
		t.Errorf("request line = %v, want GET /path?q=1&r=2 HTTP/1.1", req.lines)
	}
	for _, hop := range []string{"proxy-connection", "keep-alive", "te", "trailer", "proxy-authorization", "upgrade"} {
		if _, ok := headerValue(req.lines, hop); ok {
			t.Errorf("upstream saw hop header %q, must be stripped: %v", hop, req.lines)
		}
	}
	if v, ok := headerValue(req.lines, "host"); !ok || v != f.addr() {
		t.Errorf("upstream Host = %q (present=%v), want %q (added by proxy)", v, ok, f.addr())
	}
	if v, ok := headerValue(req.lines, "x-custom"); !ok || v != "keep-me" {
		t.Errorf("upstream X-Custom = %q (present=%v), want keep-me", v, ok)
	}
	if v, ok := headerValue(req.lines, "connection"); ok && v != "close" {
		t.Errorf("upstream Connection = %q, want close (added by proxy)", v)
	}
}

func TestPlainDefaultPorts(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	rec := &recordingDial{upstream: f.addr()}
	srv := &Server{Addr: "127.0.0.1:0", Dial: rec.dial, Log: log.New(log.ErrorLevel)}
	if err := srv.Start(); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()
	proxyAddr := srv.ln.Addr().String()

	resp := postThroughProxy(t, proxyAddr, "GET http://example.test/x HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("http response: %q", resp)
	}
	resp = postThroughProxy(t, proxyAddr, "GET https://example.test/x HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("https response: %q", resp)
	}
	if len(rec.got) != 2 || rec.got[0] != "example.test:80" || rec.got[1] != "example.test:443" {
		t.Errorf("dialed = %v, want [example.test:80 example.test:443]", rec.got)
	}
}

func TestTransferEncodingVariants(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	// "gzip, chunked": the final coding is chunked, so the body is
	// framed as chunked.
	chunked := "2\r\nhi\r\n0\r\n\r\n"
	resp := postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"+chunked)
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("gzip,chunked response: %q", resp)
	}
	req := <-up.reqCh
	if string(req.body) != chunked {
		t.Fatalf("upstream chunked body = %q, want %q", req.body, chunked)
	}

	// Mixed-case "Chunked" is the same coding.
	resp = postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\nTransfer-Encoding: Chunked\r\n\r\n"+chunked)
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("Chunked response: %q", resp)
	}
	req = <-up.reqCh
	if string(req.body) != chunked {
		t.Fatalf("upstream chunked body = %q, want %q", req.body, chunked)
	}

	// "chunked, gzip": chunked is not the final coding, so the body
	// cannot be framed — a 400, before any dial.
	resp = postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"+chunked)
	if !strings.Contains(string(resp), "400") {
		t.Errorf("chunked,gzip response = %q, want 400 Bad Request", resp)
	}
}

func TestChunkedExtensionForwarded(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	// Chunk extensions ride along byte-for-byte, including on the
	// terminating chunk.
	chunked := "5;ext=1\r\nhello\r\n0;final=yes\r\nX-Trailer: t\r\n\r\n"
	resp := postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\nTransfer-Encoding: chunked\r\n\r\n"+chunked)
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("unexpected response: %q", resp)
	}
	req := <-up.reqCh
	if string(req.body) != chunked {
		t.Fatalf("upstream chunked body = %q, want %q", req.body, chunked)
	}
}

func TestContentLengthWithSpaces(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	resp := postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\nContent-Length:   5  \r\n\r\nhello")
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("unexpected response: %q", resp)
	}
	req := <-up.reqCh
	if string(req.body) != "hello" {
		t.Fatalf("upstream body = %q, want hello", req.body)
	}
}

func TestSlowLiveResponseNotCutOff(t *testing.T) {
	// The idle deadline refreshes on every read: an upstream that
	// sends a byte every 600ms (total 1200ms, over the 1000ms idle
	// budget) must still deliver its whole response. A single
	// deadline set at the start of the copy would abort it. (The
	// gaps carry a 400ms margin under the idle budget: 250ms gaps
	// against a 400ms budget proved too thin under a loaded
	// `go test -race ./...` run.)
	f := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		readHeaders(t, br)
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n"))
		time.Sleep(600 * time.Millisecond)
		_, _ = c.Write([]byte("HE"))
		time.Sleep(600 * time.Millisecond)
		_, _ = c.Write([]byte("LLO"))
	})
	srv, proxyAddr := startTestProxy(t, 1000*time.Millisecond)
	defer srv.Stop()

	resp := postThroughProxy(t, proxyAddr,
		"GET http://"+f.addr()+"/ HTTP/1.1\r\nHost: "+f.addr()+"\r\n\r\n")
	if !strings.HasSuffix(string(resp), "HELLO") {
		t.Errorf("response = %q, want it to end with HELLO (slow-but-live upstream cut off)", resp)
	}
}

func TestLargeResponseStreamed(t *testing.T) {
	body := strings.Repeat("x", 256*1024)
	f := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		readHeaders(t, br)
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body))
	})
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	resp := postThroughProxy(t, proxyAddr,
		"GET http://"+f.addr()+"/ HTTP/1.1\r\nHost: "+f.addr()+"\r\n\r\n")
	if !strings.HasSuffix(string(resp), body) {
		t.Errorf("response length = %d, want the full 256KiB body streamed", len(resp))
	}
}

func TestMalformedRequestLineClosed(t *testing.T) {
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	// Two parts, not method SP target SP proto: the handler returns
	// without writing anything.
	if _, err := c.Write([]byte("GET /x\r\n\r\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err == nil {
		t.Errorf("server replied %q to a malformed request line, want the connection closed", buf[:n])
	}
}

func TestRelativeURIRejected(t *testing.T) {
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	resp := postThroughProxy(t, proxyAddr,
		"GET /path HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if !strings.Contains(string(resp), "400") {
		t.Errorf("response = %q, want 400 Bad Request for an origin-form URI", resp)
	}
	// An absolute URI with no host is likewise a 400.
	resp = postThroughProxy(t, proxyAddr,
		"GET http:///path HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if !strings.Contains(string(resp), "400") {
		t.Errorf("response = %q, want 400 Bad Request for a hostless absolute URI", resp)
	}
}

func TestUpstreamHalfClose(t *testing.T) { // CONNECT where the upstream answers and then half-closes: the
	// client must see the answer and then EOF.
	f := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		// Read the CONNECT target bytes the client sends after the
		// handshake, then answer and half-close.
		buf := make([]byte, 5)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		_, _ = c.Write([]byte("HELLO"))
		_ = c.(*net.TCPConn).CloseWrite()
		// Hold the read side briefly so the relay does not race the
		// client's read of the answer.
		time.Sleep(200 * time.Millisecond)
	})
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("CONNECT " + f.addr() + " HTTP/1.1\r\nHost: " + f.addr() + "\r\n\r\n")); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q, err = %v", status, err)
	}
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatalf("read blank line: %v", err)
	}
	if _, err := c.Write([]byte("HELLO")); err != nil {
		t.Fatalf("write tunneled data: %v", err)
	}
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read tunneled reply: %v", err)
	}
	if string(rest) != "HELLO" {
		t.Errorf("client got %q, want HELLO then EOF", rest)
	}
}

// ---- forwardChunkedBody unit tests ----

func TestForwardChunkedBody(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"single chunk", "5\r\nhello\r\n0\r\n\r\n", "5\r\nhello\r\n0\r\n\r\n", false},
		{"extension and trailer", "3;ext=x\r\nabc\r\n0\r\nX-T: 1\r\n\r\n", "3;ext=x\r\nabc\r\n0\r\nX-T: 1\r\n\r\n", false},
		{"empty body", "0\r\n\r\n", "0\r\n\r\n", false},
		{"uppercase hex size", "A\r\n0123456789\r\n0\r\n\r\n", "A\r\n0123456789\r\n0\r\n\r\n", false},
		{"invalid chunk size", "ZZ\r\nhello\r\n0\r\n\r\n", "", true},
		{"negative chunk size", "-1\r\n\r\n0\r\n\r\n", "", true},
		{"truncated chunk data", "5\r\nhel", "", true},
		{"truncated terminator", "0\r\n", "", true},
		{"empty input", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var dst strings.Builder
			err := forwardChunkedBody(&dst, bufio.NewReader(strings.NewReader(tc.in)))
			if tc.wantErr {
				if err == nil {
					t.Errorf("forwardChunkedBody(%q) = nil error, want error", tc.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("forwardChunkedBody(%q) error: %v", tc.in, err)
			}
			if dst.String() != tc.want {
				t.Errorf("forwardChunkedBody(%q) forwarded %q, want %q", tc.in, dst.String(), tc.want)
			}
		})
	}
}
