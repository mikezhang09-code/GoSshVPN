// Package httpproxy implements a local HTTP proxy that forwards requests
// through a dial function — normally the SSH tunnel pool. It handles
// CONNECT (for HTTPS) and plain absolute-URI HTTP requests.
package httpproxy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/log"
	"sshvpn/internal/relay"
)

// DialFunc dials an address through the tunnel pool.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Server is an HTTP proxy listener.
type Server struct {
	Addr string
	Dial DialFunc
	Log  *log.Logger

	ln   net.Listener
	done chan struct{}
	wg   sync.WaitGroup
}

// Start begins listening and accepting connections.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.done = make(chan struct{})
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
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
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
	contentLength := 0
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
		lower := strings.ToLower(hline)
		if strings.HasPrefix(lower, "content-length:") {
			fmt.Sscanf(hline, "Content-Length: %d", &contentLength)
		}
	}

	if method == "CONNECT" {
		s.handleConnect(client, br, target)
		return
	}
	s.handlePlain(client, br, method, target, proto, headerLines, contentLength)
}

func (s *Server) handleConnect(client net.Conn, br *bufio.Reader, target string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	upstream, err := s.Dial(ctx, "tcp", target)
	if err != nil {
		s.Log.Debug("HTTP CONNECT dial failed", "target", target, "err", err)
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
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
	relay.Relay(client, upstream)
}

func (s *Server) handlePlain(client net.Conn, br *bufio.Reader, method, target, proto string, headerLines []string, contentLength int) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		_, _ = client.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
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
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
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
		req.WriteString(h + "\r\n")
	}
	if !wroteHost {
		fmt.Fprintf(&req, "Host: %s\r\n", u.Host)
	}
	req.WriteString("Connection: close\r\n\r\n")
	if _, err := upstream.Write(req.Bytes()); err != nil {
		return
	}
	if contentLength > 0 {
		if _, err := io.CopyN(upstream, br, int64(contentLength)); err != nil {
			return
		}
	}
	_ = client.SetDeadline(time.Time{})
	s.Log.Debug("HTTP forward", "from", client.RemoteAddr(), "method", method, "url", target)
	_, _ = io.Copy(client, upstream)
}
