// Package httpproxy implements a local HTTP proxy that forwards requests
// through a dial function — normally the SSH tunnel pool. It handles
// CONNECT (for HTTPS) and plain absolute-URI HTTP requests.
//
// Header-parsing rules (see handle):
//   - Header names are matched case-insensitively; values are trimmed.
//   - A malformed Content-Length (non-numeric, negative) is a 400.
//   - Duplicate Content-Length headers are accepted only when identical;
//     conflicting duplicates are a 400 (RFC 7230 §3.3.3).
//   - Transfer-Encoding whose final coding is "chunked" selects chunked
//     body framing; it wins over Content-Length, and the Content-Length
//     headers are stripped when forwarding so the upstream cannot see a
//     conflicting pair. Any other Transfer-Encoding is a 400: without a
//     terminal chunked coding the body length cannot be framed.
//   - A chunked request body is forwarded byte-for-byte (raw chunk
//     framing, extensions and trailers included) — it is streamed, never
//     buffered whole.
//
// Response streaming (see handlePlain) uses an idle read deadline on the
// upstream: the deadline is refreshed before every Read, so a slow but
// live response is never cut off, while an upstream that goes silent for
// the idle timeout aborts the copy instead of parking the handler
// goroutine (and both connections) forever.
package httpproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sshvpn/internal/log"
	"sshvpn/internal/relay"
)

// DialFunc dials an address through the tunnel pool.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// defaultResponseIdleTimeout is how long the upstream may stay silent
// while its response is being streamed to the client before the handler
// gives up. It is a silence budget, not a total-response budget: the
// deadline is refreshed on every Read, so a slow-but-live response is
// unaffected.
const defaultResponseIdleTimeout = 60 * time.Second

// Server is an HTTP proxy listener.
type Server struct {
	Addr string
	Dial DialFunc
	Log  *log.Logger

	// MaxConns caps simultaneous client connections (0 = unlimited).
	// A connection past the cap is closed at once instead of being
	// queued: the cap bounds handler goroutines and upstream dials.
	MaxConns int
	// RelayIdleTimeout bounds how long a relayed connection may stay
	// silent before it is closed (0 = disabled: a stalled relay is
	// left alone, as before). It governs the CONNECT relay and, when
	// set, the plain-request response stream (see idleTimeout). It
	// is a silence budget, not a total lifetime: the deadline is
	// refreshed on every read.
	RelayIdleTimeout time.Duration

	// responseIdleTimeout overrides defaultResponseIdleTimeout. Zero
	// means the default. Tests set a short value so a stalled upstream
	// fails fast instead of waiting out the production timeout.
	responseIdleTimeout time.Duration

	// sem bounds accepted connections when MaxConns > 0. Acquired in
	// the accept loop (so the count is exact) and released when the
	// handler returns. Nil when unlimited.
	sem  chan struct{}
	ln   net.Listener
	done chan struct{}
	wg   sync.WaitGroup
}

// idleTimeout returns the upstream-silence budget for response streaming.
// RelayIdleTimeout wins when set (one knob for the relay phase);
// otherwise the test override, otherwise the production default.
func (s *Server) idleTimeout() time.Duration {
	if s.RelayIdleTimeout > 0 {
		return s.RelayIdleTimeout
	}
	if s.responseIdleTimeout > 0 {
		return s.responseIdleTimeout
	}
	return defaultResponseIdleTimeout
}

// Start begins listening and accepting connections.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.done = make(chan struct{})
	if s.MaxConns > 0 {
		s.sem = make(chan struct{}, s.MaxConns)
	}
	s.wg.Add(1)
	go s.acceptLoop()
	s.Log.Info("HTTP proxy listening", "addr", s.Addr)
	return nil
}

// Stop closes the listener and waits for in-flight connections to finish.
func (s *Server) Stop() {
	close(s.done)
	if s.ln != nil {
		s.ln.Close()
	}
	s.wg.Wait()
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
				s.Log.Debug("HTTP proxy accept error", "err", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
		}
		if s.sem != nil {
			select {
			case s.sem <- struct{}{}:
			default:
				s.Log.Debug("HTTP proxy connection limit reached", "max", s.MaxConns, "from", c.RemoteAddr())
				c.Close()
				continue
			}
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if s.sem != nil {
				defer func() { <-s.sem }()
			}
			s.handle(c)
		}()
	}
}

var hopHeaders = map[string]bool{
	"connection":          true,
	"proxy-connection":    true,
	"keep-alive":          true,
	"te":                  true,
	"trailer":             true,
	"proxy-authorization": true,
	"upgrade":             true,
}

// writeSimpleResponse sends a bare status line with an empty body.
func writeSimpleResponse(c net.Conn, status string) {
	_, _ = c.Write([]byte("HTTP/1.1 " + status + "\r\nContent-Length: 0\r\n\r\n"))
}

func (s *Server) handle(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(60 * time.Second))
	br := bufio.NewReader(client)

	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		return
	}
	method, target, proto := parts[0], parts[1], parts[2]

	var headerLines []string
	contentLength := -1 // -1 means no Content-Length header was seen.
	chunked := false
	for {
		hline, err := br.ReadString('\n')
		if err != nil {
			return
		}
		hline = strings.TrimRight(hline, "\r\n")
		if hline == "" {
			break
		}
		headerLines = append(headerLines, hline)
		name, value, ok := strings.Cut(hline, ":")
		if !ok {
			// A header line without a colon is malformed; there is no
			// safe way to forward it.
			writeSimpleResponse(client, "400 Bad Request")
			return
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "content-length":
			n, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil || n < 0 {
				writeSimpleResponse(client, "400 Bad Request")
				return
			}
			if contentLength >= 0 && contentLength != n {
				// Conflicting duplicates: ambiguous body length, a
				// request-smuggling vector. Identical duplicates
				// are accepted.
				writeSimpleResponse(client, "400 Bad Request")
				return
			}
			contentLength = n
		case "transfer-encoding":
			// Only a terminal "chunked" coding can be framed. Any
			// other coding (gzip, compress, ...) leaves the body
			// length unknowable to this proxy.
			codings := strings.Split(value, ",")
			last := strings.ToLower(strings.TrimSpace(codings[len(codings)-1]))
			if last != "chunked" {
				writeSimpleResponse(client, "400 Bad Request")
				return
			}
			chunked = true
		}
	}

	if method == "CONNECT" {
		s.handleConnect(client, br, target)
		return
	}
	s.handlePlain(client, br, method, target, proto, headerLines, contentLength, chunked)
}

func (s *Server) handleConnect(client net.Conn, br *bufio.Reader, target string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	upstream, err := s.Dial(ctx, "tcp", target)
	if err != nil {
		s.Log.Debug("HTTP CONNECT dial failed", "target", target, "err", err)
		writeSimpleResponse(client, "502 Bad Gateway")
		return
	}
	defer upstream.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	// Forward any bytes the client already sent (buffered in br) before
	// the raw relay takes over the connection.
	if br.Buffered() > 0 {
		buf := make([]byte, br.Buffered())
		if _, err := io.ReadFull(br, buf); err == nil {
			if _, err := upstream.Write(buf); err != nil {
				return
			}
		}
	}
	_ = client.SetDeadline(time.Time{})
	s.Log.Debug("HTTP CONNECT", "from", client.RemoteAddr(), "target", target)
	if s.RelayIdleTimeout > 0 {
		timer := newIdleTimer(s.RelayIdleTimeout)
		relay.Relay(&idleConn{Conn: client, timer: timer}, &idleConn{Conn: upstream, timer: timer})
		return
	}
	relay.Relay(client, upstream)
}

func (s *Server) handlePlain(client net.Conn, br *bufio.Reader, method, target, proto string, headerLines []string, contentLength int, chunked bool) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		writeSimpleResponse(client, "400 Bad Request")
		return
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	upstream, err := s.Dial(ctx, "tcp", host)
	if err != nil {
		s.Log.Debug("HTTP dial failed", "target", host, "err", err)
		writeSimpleResponse(client, "502 Bad Gateway")
		return
	}
	defer upstream.Close()

	var req bytes.Buffer
	fmt.Fprintf(&req, "%s %s %s\r\n", method, u.RequestURI(), proto)
	wroteHost := false
	for _, h := range headerLines {
		if idx := strings.Index(h, ":"); idx > 0 && hopHeaders[strings.ToLower(strings.TrimSpace(h[:idx]))] {
			continue
		}
		if strings.HasPrefix(strings.ToLower(h), "host:") {
			wroteHost = true
		}
		if chunked && strings.HasPrefix(strings.ToLower(h), "content-length:") {
			// Chunked framing wins over Content-Length (RFC 7230
			// §3.3.3); strip it so the upstream never sees both.
			continue
		}
		req.WriteString(h + "\r\n")
	}
	if !wroteHost {
		fmt.Fprintf(&req, "Host: %s\r\n", u.Host)
	}
	req.WriteString("Connection: close\r\n\r\n")
	if _, err := upstream.Write(req.Bytes()); err != nil {
		return
	}
	switch {
	case chunked:
		if err := forwardChunkedBody(upstream, br); err != nil {
			return
		}
	case contentLength > 0:
		if _, err := io.CopyN(upstream, br, int64(contentLength)); err != nil {
			return
		}
	}
	_ = client.SetDeadline(time.Time{})
	s.Log.Debug("HTTP forward", "from", client.RemoteAddr(), "method", method, "url", target)
	// Stream the response with an idle read deadline on the upstream:
	// silence longer than the idle timeout aborts the copy, so a
	// stalled upstream cannot park this goroutine forever. A live but
	// slow upstream refreshes the deadline on every Read and is
	// unaffected.
	_, _ = io.Copy(client, &idleDeadlineReader{conn: upstream, timeout: s.idleTimeout()})
}

// forwardChunkedBody streams a chunked request body from br to dst
// byte-for-byte: chunk-size lines (extensions included), chunk data with
// its trailing CRLF, the terminating zero chunk, and any trailers. It
// returns when the terminating chunk and trailers have been forwarded,
// or on the first framing or I/O error.
func forwardChunkedBody(dst io.Writer, br *bufio.Reader) error {
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if _, err := dst.Write([]byte(line)); err != nil {
			return err
		}
		sizeStr := strings.TrimSpace(line)
		if i := strings.IndexByte(sizeStr, ';'); i >= 0 {
			sizeStr = sizeStr[:i] // chunk extension
		}
		n, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("httpproxy: invalid chunk size %q", sizeStr)
		}
		if n == 0 {
			// Terminating chunk: forward trailer lines up to and
			// including the blank line that ends them.
			for {
				tline, err := br.ReadString('\n')
				if err != nil {
					return err
				}
				if _, err := dst.Write([]byte(tline)); err != nil {
					return err
				}
				if strings.TrimRight(tline, "\r\n") == "" {
					return nil
				}
			}
		}
		// Chunk data plus its trailing CRLF.
		if _, err := io.CopyN(dst, br, n+2); err != nil {
			return err
		}
	}
}

// idleTimer tracks the last activity across both directions of one
// relay, so the idle timeout means whole-relay silence: traffic in
// either direction keeps the relay alive (a one-way upload with a
// silent upstream must not be cut off), and only silence in both
// directions for the full timeout aborts it.
type idleTimer struct {
	last    atomic.Int64 // UnixNano of the last byte read
	timeout time.Duration
}

func newIdleTimer(timeout time.Duration) *idleTimer {
	t := &idleTimer{timeout: timeout}
	t.last.Store(time.Now().UnixNano())
	return t
}

func (t *idleTimer) mark() { t.last.Store(time.Now().UnixNano()) }

func (t *idleTimer) deadline() time.Time {
	return time.Unix(0, t.last.Load()).Add(t.timeout)
}

// idleConn refreshes the read deadline from the relay's shared idle
// timer on every Read, so a relay that goes silent in both
// directions for the timeout is aborted instead of parking the
// handler goroutine (and both connections) forever. A live relay
// refreshes the deadline on every read and is unaffected. CloseWrite
// is forwarded so relay.Relay can still half-close the underlying
// connection.
type idleConn struct {
	net.Conn
	timer *idleTimer
}

func (c *idleConn) Read(b []byte) (int, error) {
	// A blocked Read holds the deadline set when it started, so a
	// mark from the other direction cannot extend it: on a timeout,
	// re-check the shared timer and retry with a fresh deadline
	// when the relay has been active since, and only report the
	// timeout once the whole relay has been silent for the full
	// timeout.
	for {
		_ = c.Conn.SetReadDeadline(c.timer.deadline())
		n, err := c.Conn.Read(b)
		if n > 0 {
			c.timer.mark()
			return n, err
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Now().Before(c.timer.deadline()) {
				continue
			}
			return n, err
		}
		return n, err
	}
}

func (c *idleConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// idleDeadlineReader refreshes the read deadline on conn before every
// Read. A peer that stays silent for timeout aborts the read with a
// timeout error; a peer that keeps sending never trips it. If the
// connection does not support deadlines, SetReadDeadline fails and reads
// proceed without a timeout, as before.
type idleDeadlineReader struct {
	conn    net.Conn
	timeout time.Duration
}

func (r *idleDeadlineReader) Read(p []byte) (int, error) {
	_ = r.conn.SetReadDeadline(time.Now().Add(r.timeout))
	return r.conn.Read(p)
}
