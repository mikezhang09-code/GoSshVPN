// Package socks5 implements a local SOCKS5 server (RFC 1928) that forwards
// CONNECT requests through a dial function — normally the SSH tunnel pool.
// Only no-auth and CONNECT are supported; UDP ASSOCIATE is refused because
// UDP is handled by the DNS-over-TCP service instead.
package socks5

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"sshvpn/internal/log"
	"sshvpn/internal/relay"
)

// DialFunc dials an address through the tunnel pool.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Server is a SOCKS5 proxy listener.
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
	s.Log.Info("SOCKS5 listening", "addr", s.Addr)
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
				s.Log.Debug("SOCKS5 accept error", "err", err)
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

func (s *Server) handle(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(client)

	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nmethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// No-auth only.
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	cmd := hdr[1]
	atyp := hdr[3]
	var host string
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, l)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(br, portBytes); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	if cmd == 0x03 { // UDP ASSOCIATE: not supported in Phase 1.
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		s.Log.Debug("SOCKS5 UDP ASSOCIATE rejected", "from", client.RemoteAddr())
		return
	}
	if cmd != 0x01 { // only CONNECT
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	upstream, err := s.Dial(ctx, "tcp", target)
	if err != nil {
		s.Log.Debug("SOCKS5 dial failed", "target", target, "err", err)
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	_ = client.SetDeadline(time.Time{})
	if _, err := client.Write(buildReply(upstream.LocalAddr())); err != nil {
		return
	}
	// Forward any bytes the client already sent (buffered in br)
	// before the raw relay takes over the connection: the request
	// was read through br, so bytes pipelined after it in the same
	// segment sit in br's buffer, and relay reads from the raw
	// connection — without this flush they would be silently dropped.
	if br.Buffered() > 0 {
		buf := make([]byte, br.Buffered())
		if _, err := io.ReadFull(br, buf); err == nil {
			if _, err := upstream.Write(buf); err != nil {
				return
			}
		}
	}
	s.Log.Debug("SOCKS5 CONNECT", "from", client.RemoteAddr(), "target", target)
	relay.Relay(client, upstream)
}

// buildReply renders a SOCKS5 success reply using the upstream local address.
func buildReply(local net.Addr) []byte {
	if ta, ok := local.(*net.TCPAddr); ok {
		if v4 := ta.IP.To4(); v4 != nil {
			rep := []byte{0x05, 0x00, 0x00, 0x01}
			rep = append(rep, v4...)
			rep = append(rep, byte(ta.Port>>8), byte(ta.Port))
			return rep
		}
	}
	return []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
}
