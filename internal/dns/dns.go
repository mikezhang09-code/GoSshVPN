// Package dns implements a local DNS service that defeats DNS leaks: it
// listens for UDP DNS queries on localhost and forwards each query over
// TCP through the SSH tunnel pool to a configurable upstream resolver.
// Answers are cached honoring TTL.
package dns

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/log"
)

// DialFunc dials an address through the tunnel pool.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Server is a UDP DNS listener that forwards over TCP.
type Server struct {
	Addr      string
	Upstreams []string
	Dial      DialFunc
	CacheSize int
	Log       *log.Logger

	mu    sync.RWMutex
	cache map[string]*entry
	order []string // FIFO eviction order
	conn  *net.UDPConn
	done  chan struct{}
	wg    sync.WaitGroup
}

type entry struct {
	resp    []byte
	expires time.Time
}

// Start begins listening for UDP DNS queries.
func (s *Server) Start() error {
	ua, err := net.ResolveUDPAddr("udp", s.Addr)
	if err != nil {
		return err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	s.conn = c
	s.cache = make(map[string]*entry)
	s.done = make(chan struct{})
	s.wg.Add(1)
	go s.loop()
	s.Log.Info("DNS listening", "addr", s.Addr, "upstreams", s.Upstreams)
	return nil
}

// ResolvePacket resolves a raw DNS query packet through the tunnel
// (cache + upstream over TCP) and returns the raw response packet, or nil.
// It is used by TUN mode for UDP/53 packets arriving on the TUN device.
func (s *Server) ResolvePacket(pkt []byte) []byte {
	s.wg.Add(1)
	defer s.wg.Done()
	return s.handle(pkt)
}

// Stop closes the listener and waits for in-flight queries to finish.
func (s *Server) Stop() {
	close(s.done)
	if s.conn != nil {
		s.conn.Close()
	}
	s.wg.Wait()
}

func (s *Server) loop() {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.done:
				return
			default:
				s.Log.Debug("DNS read error", "err", err)
				continue
			}
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			resp := s.handle(pkt)
			if resp != nil {
				_, _ = s.conn.WriteToUDP(resp, addr)
			}
		}()
	}
}

func (s *Server) handle(pkt []byte) []byte {
	if len(pkt) < 12 {
		return nil
	}
	if int(binary.BigEndian.Uint16(pkt[4:6])) == 0 {
		return nil
	}
	_, key, ednsSize, err := parseQuestions(pkt)
	if err != nil {
		return nil
	}
	if resp, ok := s.cacheGet(key); ok {
		out := make([]byte, len(resp))
		copy(out, resp)
		out[0] = pkt[0]
		out[1] = pkt[1]
		s.Log.Debug("DNS cache hit", "q", questionSummary(pkt))
		return truncate(out, ednsSize)
	}
	resp, err := s.queryUpstream(pkt)
	if err != nil {
		s.Log.Warn("DNS upstream query failed", "err", err)
		return servFail(pkt)
	}
	if ttl := minTTL(resp); ttl > 0 {
		s.cachePut(key, resp, ttl)
	}
	return truncate(resp, ednsSize)
}

// queryUpstream tries each upstream in order over TCP through the pool.
func (s *Server) queryUpstream(query []byte) ([]byte, error) {
	var lastErr error
	for _, up := range s.Upstreams {
		resp, err := s.queryOne(up, query)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		s.Log.Debug("DNS upstream failed", "upstream", up, "err", err)
	}
	return nil, lastErr
}

func (s *Server) queryOne(upstream string, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := s.Dial(ctx, "tcp", upstream)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(query)))
	if _, err := c.Write(hdr[:]); err != nil {
		return nil, err
	}
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n <= 0 || n > 65535 {
		return nil, fmt.Errorf("bad response length %d", n)
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Server) cacheGet(key string) ([]byte, bool) {
	s.mu.RLock()
	e, ok := s.cache[key]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if time.Now().After(e.expires) {
		s.mu.Lock()
		delete(s.cache, key)
		s.order = removeFromOrder(s.order, key)
		s.mu.Unlock()
		return nil, false
	}
	return e.resp, true
}

func (s *Server) cachePut(key string, resp []byte, ttl time.Duration) {
	if s.CacheSize <= 0 {
		return
	}
	cp := make([]byte, len(resp))
	copy(cp, resp)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.cache[key]; !exists {
		for len(s.cache) >= s.CacheSize {
			oldest := s.order[0]
			s.order = s.order[1:]
			delete(s.cache, oldest)
		}
		s.order = append(s.order, key)
	}
	s.cache[key] = &entry{resp: cp, expires: time.Now().Add(ttl)}
}

func removeFromOrder(order []string, key string) []string {
	for i, k := range order {
		if k == key {
			return append(order[:i], order[i+1:]...)
		}
	}
	return order
}

// truncate limits a response to the client's advertised UDP size,
// setting the TC bit when truncation happens.
func truncate(resp []byte, ednsSize int) []byte {
	limit := 512
	if ednsSize > 512 {
		limit = ednsSize
	}
	if len(resp) <= limit {
		return resp
	}
	out := make([]byte, limit)
	copy(out, resp[:limit])
	out[2] |= 0x02 // TC bit
	return out
}

// servFail builds a minimal SERVFAIL response for the query.
func servFail(pkt []byte) []byte {
	qEnd, _, _, err := parseQuestions(pkt)
	if err != nil {
		return nil
	}
	resp := make([]byte, qEnd)
	copy(resp, pkt[:qEnd])
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x82 // RA=1, RCODE=2 (SERVFAIL)
	resp[6], resp[7] = 0, 0
	resp[8], resp[9] = 0, 0
	resp[10], resp[11] = 0, 0
	return resp
}

// questionSummary renders "name TYPE" for logging, so log files stay
// plain text (the raw question bytes contain NULs).
func questionSummary(msg []byte) string {
	if len(msg) < 12 {
		return "?"
	}
	off := 12
	var labels []string
	for {
		if off >= len(msg) {
			return "?"
		}
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 != 0 {
			return "?"
		}
		if off+1+l > len(msg) {
			return "?"
		}
		labels = append(labels, string(msg[off+1:off+1+l]))
		off += 1 + l
	}
	if off+4 > len(msg) {
		return "?"
	}
	qtype := binary.BigEndian.Uint16(msg[off : off+2])
	return fmt.Sprintf("%s %s", strings.Join(labels, "."), qtypeName(qtype))
}

func qtypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 28:
		return "AAAA"
	case 5:
		return "CNAME"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 2:
		return "NS"
	case 6:
		return "SOA"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

// parseQuestions returns the end offset of the question section, a cache
// key (the raw question bytes), and the EDNS UDP payload size (0 if the
// query carries no OPT record).
func parseQuestions(msg []byte) (int, string, int, error) {
	if len(msg) < 12 {
		return 0, "", 0, fmt.Errorf("short message")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	qStart := off
	for i := 0; i < qd; i++ {
		var err error
		off, err = skipName(msg, off)
		if err != nil {
			return 0, "", 0, err
		}
		if off+4 > len(msg) {
			return 0, "", 0, fmt.Errorf("truncated question")
		}
		off += 4
	}
	qEnd := off
	key := string(msg[qStart:qEnd])
	for i := 0; i < an+ns; i++ {
		var err error
		off, err = skipRR(msg, off)
		if err != nil {
			return 0, "", 0, err
		}
	}
	edns := 0
	for i := 0; i < ar; i++ {
		nameEnd, err := skipName(msg, off)
		if err != nil {
			return 0, "", 0, err
		}
		if nameEnd+10 > len(msg) {
			return 0, "", 0, fmt.Errorf("truncated additional")
		}
		typ := binary.BigEndian.Uint16(msg[nameEnd : nameEnd+2])
		rdlen := int(binary.BigEndian.Uint16(msg[nameEnd+8 : nameEnd+10]))
		if typ == 41 {
			edns = int(binary.BigEndian.Uint16(msg[nameEnd+2 : nameEnd+4]))
		}
		off = nameEnd + 10 + rdlen
		if off > len(msg) {
			return 0, "", 0, fmt.Errorf("truncated rdata")
		}
	}
	return qEnd, key, edns, nil
}

// minTTL returns the smallest TTL among answer and authority records,
// capped at one hour. Zero means "do not cache".
func minTTL(msg []byte) time.Duration {
	if len(msg) < 12 {
		return 0
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		off, err = skipName(msg, off)
		if err != nil {
			return 0
		}
		off += 4
		if off > len(msg) {
			return 0
		}
	}
	min := -1
	for i := 0; i < an+ns; i++ {
		nameEnd, err := skipName(msg, off)
		if err != nil {
			return 0
		}
		if nameEnd+10 > len(msg) {
			return 0
		}
		ttl := int(binary.BigEndian.Uint32(msg[nameEnd+4 : nameEnd+8]))
		rdlen := int(binary.BigEndian.Uint16(msg[nameEnd+8 : nameEnd+10]))
		if min < 0 || ttl < min {
			min = ttl
		}
		off = nameEnd + 10 + rdlen
		if off > len(msg) {
			return 0
		}
	}
	if min <= 0 {
		return 0
	}
	if min > 3600 {
		min = 3600
	}
	return time.Duration(min) * time.Second
}

// skipName returns the offset just past a DNS name, following compression
// pointers without following them.
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, fmt.Errorf("name out of bounds")
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return 0, fmt.Errorf("bad pointer")
			}
			return off + 2, nil
		}
		if l&0xC0 != 0 {
			return 0, fmt.Errorf("bad label")
		}
		off += 1 + l
	}
}

// skipRR returns the offset just past one resource record.
func skipRR(msg []byte, off int) (int, error) {
	var err error
	off, err = skipName(msg, off)
	if err != nil {
		return 0, err
	}
	if off+10 > len(msg) {
		return 0, fmt.Errorf("truncated RR")
	}
	rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
	off += 10 + rdlen
	if off > len(msg) {
		return 0, fmt.Errorf("truncated RR rdata")
	}
	return off, nil
}
