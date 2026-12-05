package httpproxy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"sshvpn/internal/log"
)

// directDial dials the address as-is; tests point the request URL at the
// fake upstream listener, so no tunnel is involved.
func directDial(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

// fakeUpstream is a TCP listener that runs handler for each accepted
// connection. It records nothing itself; handlers report through
// channels or shared structs.
type fakeUpstream struct {
	t    *testing.T
	ln   net.Listener
	done chan struct{}
	wg   sync.WaitGroup
}

func startFakeUpstream(t *testing.T, handler func(net.Conn)) *fakeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake upstream: %v", err)
	}
	f := &fakeUpstream{t: t, ln: ln, done: make(chan struct{})}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				handler(c)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		close(f.done)
		f.wg.Wait()
	})
	return f
}

func (f *fakeUpstream) addr() string { return f.ln.Addr().String() }

// startTestProxy starts a proxy whose Dial connects directly. idle is the
// upstream-silence timeout for response streaming (0 = production
// default). The caller owns Stop; it must be called exactly once.
func startTestProxy(t *testing.T, idle time.Duration) (*Server, string) {
	t.Helper()
	srv := &Server{
		Addr:                "127.0.0.1:0",
		Dial:                directDial,
		Log:                 log.New(log.ErrorLevel),
		responseIdleTimeout: idle,
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	return srv, srv.ln.Addr().String()
}

// readHeaders reads a request (or response) head up to the blank line and
// returns the raw header lines without the trailing blank line.
func readHeaders(t *testing.T, br *bufio.Reader) []string {
	t.Helper()
	var lines []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return lines
		}
		lines = append(lines, line)
	}
}

// headerValue returns the value of the first header with the given name
// (case-insensitive), and whether it was present.
func headerValue(lines []string, name string) (string, bool) {
	for _, h := range lines {
		if k, v, ok := strings.Cut(h, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// readChunkedRaw reads a chunked body from br, returning the exact raw
// bytes consumed (chunk-size lines, data, terminator, trailers).
func readChunkedRaw(t *testing.T, br *bufio.Reader) []byte {
	t.Helper()
	var raw bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read chunk size: %v", err)
		}
		raw.WriteString(line)
		sizeStr := strings.TrimSpace(line)
		if i := strings.IndexByte(sizeStr, ';'); i >= 0 {
			sizeStr = sizeStr[:i]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
		if err != nil || n < 0 {
			t.Fatalf("bad chunk size %q: %v", sizeStr, err)
		}
		if n == 0 {
			for {
				tline, err := br.ReadString('\n')
				if err != nil {
					t.Fatalf("read trailer: %v", err)
				}
				raw.WriteString(tline)
				if strings.TrimRight(tline, "\r\n") == "" {
					return raw.Bytes()
				}
			}
		}
		if _, err := io.CopyN(&raw, br, n+2); err != nil {
			t.Fatalf("read chunk data: %v", err)
		}
	}
}

// plainUpstream is a fake origin that serves one fixed response. It
// reports the request it saw (head lines + raw body bytes) on reqCh.
type plainUpstream struct {
	reqCh chan upstreamRequest
}

type upstreamRequest struct {
	lines []string
	body  []byte
}

// readRequest is the upstream-side request reader used by plainUpstream.
// It is a method so tests can fail through t.
func (u *plainUpstream) readRequest(t *testing.T, c net.Conn) upstreamRequest {
	br := bufio.NewReader(c)
	lines := readHeaders(t, br)
	var body []byte
	if v, ok := headerValue(lines, "transfer-encoding"); ok && strings.Contains(strings.ToLower(v), "chunked") {
		body = readChunkedRaw(t, br)
	} else if v, ok := headerValue(lines, "content-length"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("upstream: bad content-length %q", v)
		}
		body = make([]byte, n)
		if _, err := io.ReadFull(br, body); err != nil {
			t.Fatalf("upstream: read body: %v", err)
		}
	}
	return upstreamRequest{lines: lines, body: body}
}

func (u *plainUpstream) serve(c net.Conn, t *testing.T) {
	defer c.Close()
	req := u.readRequest(t, c)
	select {
	case u.reqCh <- req:
	default:
	}
	_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
}

// postThroughProxy sends a raw request to the proxy and returns the full
// response bytes read until the proxy closes the connection.
func postThroughProxy(t *testing.T, proxyAddr, rawRequest string) []byte {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(rawRequest)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp
}

func TestMixedCaseContentLength(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	resp := postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\ncontent-length: 5\r\n\r\nhello")
	if !strings.Contains(string(resp), "200 OK") || !strings.HasSuffix(string(resp), "OK") {
		t.Fatalf("unexpected response: %q", resp)
	}
	req := <-up.reqCh
	if string(req.body) != "hello" {
		t.Fatalf("upstream body = %q, want %q", req.body, "hello")
	}
}

func TestContentLengthNoSpace(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	resp := postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\nContent-Length:3\r\n\r\nabc")
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("unexpected response: %q", resp)
	}
	req := <-up.reqCh
	if string(req.body) != "abc" {
		t.Fatalf("upstream body = %q, want %q", req.body, "abc")
	}
}

func TestChunkedRequestBodyForwarded(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	chunked := "5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: t\r\n\r\n"
	resp := postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\nTransfer-Encoding: chunked\r\n\r\n"+chunked)
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("unexpected response: %q", resp)
	}
	req := <-up.reqCh
	// The proxy forwards the chunked framing byte-for-byte, trailers
	// included; the upstream must see exactly what the client sent.
	if string(req.body) != chunked {
		t.Fatalf("upstream chunked body = %q, want %q", req.body, chunked)
	}
	if _, ok := headerValue(req.lines, "transfer-encoding"); !ok {
		t.Fatalf("upstream did not see Transfer-Encoding header: %v", req.lines)
	}
}

func TestChunkedWinsOverContentLength(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	chunked := "2\r\nhi\r\n0\r\n\r\n"
	resp := postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n"+chunked)
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("unexpected response: %q", resp)
	}
	req := <-up.reqCh
	if string(req.body) != chunked {
		t.Fatalf("upstream chunked body = %q, want %q", req.body, chunked)
	}
	if v, ok := headerValue(req.lines, "content-length"); ok {
		t.Fatalf("upstream saw Content-Length %q alongside chunked; must be stripped", v)
	}
}

func TestConnectBufferedBytes(t *testing.T) {
	seen := make(chan []byte, 1)
	f := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		// Read until the client half-closes, then answer back.
		b, _ := io.ReadAll(c)
		seen <- b
		_, _ = c.Write([]byte("UPSTREAM-HELLO"))
	})
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	// CONNECT line, headers and the first tunneled bytes in a single
	// write, so they are likely buffered in the proxy's reader.
	if _, err := c.Write([]byte("CONNECT " + f.addr() + " HTTP/1.1\r\nHost: " + f.addr() + "\r\n\r\nBUFFERED-BYTES")); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q, err = %v", status, err)
	}
	// Consume the blank line ending the 200 response.
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatalf("read blank line: %v", err)
	}
	// More tunneled bytes after the handshake, then half-close so the
	// upstream sees EOF and answers.
	if _, err := c.Write([]byte("MORE-BYTES")); err != nil {
		t.Fatalf("write more bytes: %v", err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("close write side: %v", err)
	}
	got := <-seen
	if string(got) != "BUFFERED-BYTESMORE-BYTES" {
		t.Fatalf("upstream got %q, want %q", got, "BUFFERED-BYTESMORE-BYTES")
	}
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read tunneled reply: %v", err)
	}
	if string(rest) != "UPSTREAM-HELLO" {
		t.Fatalf("client got %q, want %q", rest, "UPSTREAM-HELLO")
	}
}

func TestHalfCloseStalledUpstreamReturns(t *testing.T) {
	// Upstream reads the request, then stalls forever: never responds,
	// never closes. Without the idle deadline the handler goroutine
	// would park in io.Copy indefinitely.
	reqSeen := make(chan struct{}, 1)
	stall := make(chan struct{})
	f := startFakeUpstream(t, func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		readHeaders(t, br)
		reqSeen <- struct{}{}
		<-stall // hold the connection open without responding
	})
	t.Cleanup(func() { close(stall) })
	// Short idle timeout so the test fails fast instead of waiting out
	// the 60s production value. No deferred Stop here: the Stop call
	// in the goroutine below IS the assertion and must run exactly
	// once (Stop closes s.done and is not idempotent).
	srv, proxyAddr := startTestProxy(t, 200*time.Millisecond)

	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("GET http://" + f.addr() + "/ HTTP/1.1\r\nHost: " + f.addr() + "\r\n\r\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	// Client half-closes its write side, as a browser does after
	// sending a request it will not extend.
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("close write side: %v", err)
	}
	select {
	case <-reqSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never saw the request")
	}
	// The handler must finish once the idle timeout fires. Stop waits
	// for all handler goroutines, so if it returns, nothing leaked.
	stopped := make(chan struct{})
	go func() {
		srv.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy handler did not return after upstream stalled (goroutine leak)")
	}
}

func TestBadContentLengthRejected(t *testing.T) {
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	// Each case is a full request; conflicting duplicates needs two
	// headers, so build the requests explicitly.
	requests := []string{
		"POST http://example.invalid/x HTTP/1.1\r\nHost: example.invalid\r\nContent-Length: abc\r\n\r\n",
		"POST http://example.invalid/x HTTP/1.1\r\nHost: example.invalid\r\nContent-Length: -5\r\n\r\n",
		"POST http://example.invalid/x HTTP/1.1\r\nHost: example.invalid\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
		"POST http://example.invalid/x HTTP/1.1\r\nHost: example.invalid\r\nTransfer-Encoding: gzip\r\n\r\n",
		"POST http://example.invalid/x HTTP/1.1\r\nHost: example.invalid\r\nBadHeaderWithoutColon\r\n\r\n",
	}
	for i, raw := range requests {
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatalf("case %d: dial proxy: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write([]byte(raw)); err != nil {
			c.Close()
			t.Fatalf("case %d: write: %v", i, err)
		}
		br := bufio.NewReader(c)
		status, err := br.ReadString('\n')
		c.Close()
		if err != nil {
			t.Fatalf("case %d: read status: %v", i, err)
		}
		if !strings.Contains(status, "400") {
			t.Fatalf("case %d: status = %q, want 400 Bad Request", i, status)
		}
	}
}

func TestIdenticalDuplicateContentLengthAccepted(t *testing.T) {
	up := &plainUpstream{reqCh: make(chan upstreamRequest, 1)}
	f := startFakeUpstream(t, func(c net.Conn) { up.serve(c, t) })
	srv, proxyAddr := startTestProxy(t, 0)
	defer srv.Stop()

	resp := postThroughProxy(t, proxyAddr,
		"POST http://"+f.addr()+"/x HTTP/1.1\r\nHost: "+f.addr()+"\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc")
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("unexpected response: %q", resp)
	}
	req := <-up.reqCh
	if string(req.body) != "abc" {
		t.Fatalf("upstream body = %q, want %q", req.body, "abc")
	}
}
