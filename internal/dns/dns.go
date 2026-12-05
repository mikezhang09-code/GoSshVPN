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
	"os"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/log"
)

// DialFunc dials an address through the tunnel pool.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DNS limits (Swift Sprint 5, plan N2 — same numbers). They bound the
// forwarder so a flood or a dead upstream cannot wedge it: without
// bounds, silent drops make clients retry from new source ports, and
// each retry is a new upstream session.
const (
	maxOutstanding      = 256             // outstanding distinct questions
	maxWaiters          = 32              // waiters coalesced onto one question
	maxConnsPerResolver = 2               // reused TCP connections per upstream
	maxTotalConns       = 6               // reused TCP connections in total
	maxQueriesPerConn   = 64              // queries per reused connection, then rotate
	queryTimeout        = 5 * time.Second // ONE deadline per query, covering queueing + all upstream attempts
	resolverFailStreak  = 3               // consecutive timeout/conn failures before an upstream is rested
	resolverRestFor     = 30 * time.Second
)

// failClass classifies why a DNS query failed. Only timedOut and
// failed connections (failUpstream with countAgainstHealth) count
// against a resolver's health — a cancelled or overloaded query says
// nothing about the upstream.
type failClass string

const (
	failCancelled  failClass = "cancelled"
	failOverloaded failClass = "overloaded"
	failTimedOut   failClass = "timed_out"
	failUpstream   failClass = "upstream_failed"
	failNoWorker   failClass = "no_worker"
)

// Stats is a snapshot of forwarder counters.
type Stats struct {
	Queries          uint64
	CacheHits        uint64
	UpstreamFailures uint64
	Overloads        uint64
	Timeouts         uint64
	ServFail         uint64
	Cancelled        uint64
	Outstanding      int
	OldestPendingAge time.Duration
}

// pendingQuery is one in-flight upstream question. Duplicate queries
// for the same question wait on done instead of opening another
// upstream connection (coalescing).
type pendingQuery struct {
	done    chan struct{}
	resp    []byte
	err     error
	class   failClass
	waiters int
	created time.Time
}

// pooledConn is one reused TCP connection to an upstream resolver.
type pooledConn struct {
	conn   net.Conn
	used   int // queries served on this connection
	inUse  bool
	closed bool
}

// resolverState is the per-upstream connection pool + health.
type resolverState struct {
	mu             sync.Mutex
	conns          []*pooledConn
	consecFails    int
	unhealthyUntil time.Time
}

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

	pendingMu sync.Mutex
	pending   map[string]*pendingQuery

	resolversMu sync.Mutex
	resolvers   map[string]*resolverState
	totalConns  int

	statsMu sync.Mutex
	stats   Stats
}

// Stats returns a snapshot of the forwarder counters, including how
// many questions are outstanding and how old the oldest one is.
func (s *Server) Stats() Stats {
	s.statsMu.Lock()
	st := s.stats
	s.statsMu.Unlock()
	s.pendingMu.Lock()
	st.Outstanding = len(s.pending)
	oldest := time.Now()
	for _, pq := range s.pending {
		if pq.created.Before(oldest) {
			oldest = pq.created
		}
	}
	s.pendingMu.Unlock()
	if st.Outstanding > 0 {
		st.OldestPendingAge = time.Since(oldest)
	}
	return st
}

func (s *Server) count(f func(*Stats)) {
	s.statsMu.Lock()
	f(&s.stats)
	s.statsMu.Unlock()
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
	s.pending = make(map[string]*pendingQuery)
	s.resolvers = make(map[string]*resolverState)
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
	st := s.Stats()
	s.Log.Info("DNS stopped", "queries", st.Queries, "cache_hits", st.CacheHits,
		"upstream_failures", st.UpstreamFailures, "overloads", st.Overloads,
		"timeouts", st.Timeouts, "servfail", st.ServFail, "cancelled", st.Cancelled)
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
		s.count(func(st *Stats) { st.CacheHits++ })
		out := make([]byte, len(resp))
		copy(out, resp)
		out[0] = pkt[0]
		out[1] = pkt[1]
		s.Log.Debug("DNS cache hit", "q", questionSummary(pkt))
		return truncate(out, ednsSize)
	}
	s.count(func(st *Stats) { st.Queries++ })
	// One deadline per query, covering queueing, coalescing and all
	// upstream attempts — not one deadline per attempt (the old code
	// gave two upstreams 5s each, so a query could take 10s+ while
	// the client had long given up and retried).
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	resp, err, class := s.forward(ctx, pkt, key)
	if err != nil {
		s.count(func(st *Stats) {
			st.ServFail++
			switch class {
			case failOverloaded, failNoWorker:
				st.Overloads++
			case failTimedOut:
				st.Timeouts++
			case failCancelled:
				st.Cancelled++
			}
		})
		s.Log.Warn("DNS upstream query failed", "err", err, "class", string(class), "q", questionSummary(pkt))
		return servFail(pkt)
	}
	// Every caller gets its own Transaction ID back. The response
	// carries the ID the upstream saw — for a coalesced query that is
	// the leader's ID, and a waiter returning it verbatim would have
	// its reply dropped by its stub resolver (verified live on
	// Tencent: waiter 0xBBBB got the leader 0xAAAA's response). Copy
	// first: the shared pq.resp slice must never be mutated in place.
	// The cached copy is stored with this caller's ID; the cache-hit
	// path rewrites the ID again on the next hit, so any one stored
	// ID is fine.
	out := make([]byte, len(resp))
	copy(out, resp)
	out[0], out[1] = pkt[0], pkt[1]
	if ttl := minTTL(out); ttl > 0 {
		s.cachePut(key, out, ttl)
	}
	return truncate(out, ednsSize)
}

// forward resolves a query with bounds and coalescing. Identical
// questions in flight share one upstream query: the first caller is
// the leader and the rest wait on its result (cap maxWaiters). Over
// either cap the client gets SERVFAIL at once instead of queueing
// behind a flood.
func (s *Server) forward(ctx context.Context, pkt []byte, key string) ([]byte, error, failClass) {
	s.pendingMu.Lock()
	if pq, ok := s.pending[key]; ok {
		if pq.waiters >= maxWaiters {
			s.pendingMu.Unlock()
			return nil, fmt.Errorf("too many waiters for question"), failOverloaded
		}
		pq.waiters++
		s.pendingMu.Unlock()
		select {
		case <-pq.done:
			return pq.resp, pq.err, pq.class
		case <-ctx.Done():
			return nil, ctx.Err(), failCancelled
		}
	}
	if len(s.pending) >= maxOutstanding {
		s.pendingMu.Unlock()
		return nil, fmt.Errorf("too many outstanding questions"), failOverloaded
	}
	pq := &pendingQuery{done: make(chan struct{}), created: time.Now()}
	s.pending[key] = pq
	s.pendingMu.Unlock()

	resp, err, class := s.queryUpstream(ctx, pkt)
	s.pendingMu.Lock()
	pq.resp, pq.err, pq.class = resp, err, class
	delete(s.pending, key)
	s.pendingMu.Unlock()
	close(pq.done)
	return resp, err, class
}

// queryUpstream tries each upstream in order over reused TCP
// connections through the pool. Upstreams resting after repeated
// timeout/connection failures are skipped.
func (s *Server) queryUpstream(ctx context.Context, query []byte) ([]byte, error, failClass) {
	var lastErr error
	lastClass := failUpstream
	for _, up := range s.Upstreams {
		if s.resolverResting(up) {
			s.Log.Debug("DNS upstream resting after failures", "upstream", up)
			continue
		}
		resp, err, class, health := s.queryOne(ctx, up, query)
		if err == nil {
			s.resolverOK(up)
			return resp, nil, ""
		}
		lastErr, lastClass = err, class
		if health {
			s.count(func(st *Stats) { st.UpstreamFailures++ })
			s.resolverFailed(up)
		}
		s.Log.Debug("DNS upstream failed", "upstream", up, "err", err, "class", string(class))
		select {
		case <-ctx.Done():
			// The query's deadline fired. Report the attempt's
			// own class (usually timed_out) rather than
			// "cancelled": the timeout is the informative cause,
			// and it is what counts against resolver health.
			if lastClass == failTimedOut {
				return nil, lastErr, lastClass
			}
			return nil, ctx.Err(), failCancelled
		default:
		}
	}
	if lastErr == nil {
		return nil, fmt.Errorf("no upstream available (all resting)"), failNoWorker
	}
	return nil, lastErr, lastClass
}

func (s *Server) resolverState(up string) *resolverState {
	s.resolversMu.Lock()
	defer s.resolversMu.Unlock()
	rs, ok := s.resolvers[up]
	if !ok {
		rs = &resolverState{}
		s.resolvers[up] = rs
	}
	return rs
}

func (s *Server) resolverResting(up string) bool {
	rs := s.resolverState(up)
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return time.Now().Before(rs.unhealthyUntil)
}

// resolverFailed records a timeout / failed connection against an
// upstream's health. After resolverFailStreak in a row the upstream
// rests for resolverRestFor. Other failure kinds (bad response, no
// worker) do not count — they say nothing about reachability.
func (s *Server) resolverFailed(up string) {
	rs := s.resolverState(up)
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.consecFails++
	if rs.consecFails >= resolverFailStreak {
		rs.unhealthyUntil = time.Now().Add(resolverRestFor)
		rs.consecFails = 0
		s.Log.Warn("DNS upstream resting", "upstream", up, "rest_for", resolverRestFor)
	}
}

func (s *Server) resolverOK(up string) {
	rs := s.resolverState(up)
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.consecFails = 0
	rs.unhealthyUntil = time.Time{}
}

// queryOne sends one query over a reused TCP connection to an upstream.
// It returns the response, or an error with its failure class and
// whether the failure counts against the resolver's health.
func (s *Server) queryOne(ctx context.Context, upstream string, query []byte) ([]byte, error, failClass, bool) {
	pc, err, class := s.getConn(ctx, upstream)
	if err != nil {
		// A failed dial is a failed connection and counts against
		// health; only cancellation and pool exhaustion do not.
		health := class != failCancelled && class != failNoWorker
		return nil, err, class, health
	}
	c := pc.conn
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(queryTimeout))
	}
	fail := func(err error, class failClass, health bool) ([]byte, error, failClass, bool) {
		s.dropConn(upstream, pc)
		return nil, err, class, health
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(query)))
	if _, err := c.Write(hdr[:]); err != nil {
		return fail(err, classifyConnErr(ctx, err), true)
	}
	if _, err := c.Write(query); err != nil {
		return fail(err, classifyConnErr(ctx, err), true)
	}
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return fail(err, classifyConnErr(ctx, err), true)
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n <= 0 || n > 65535 {
		// A malformed reply is an upstream failure, but it does not
		// count against health: the connection itself worked.
		s.dropConn(upstream, pc)
		return nil, fmt.Errorf("bad response length %d", n), failUpstream, false
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(c, resp); err != nil {
		return fail(err, classifyConnErr(ctx, err), true)
	}
	_ = c.SetDeadline(time.Time{})
	s.releaseConn(upstream, pc)
	return resp, nil, "", false
}

// classifyConnErr maps a connection error to a failure class: a
// deadline that fired (ours or the socket's) is a timeout; anything
// else on an established connection is a failed connection.
func classifyConnErr(ctx context.Context, err error) failClass {
	if ctx.Err() == context.DeadlineExceeded || os.IsTimeout(err) {
		return failTimedOut
	}
	if ctx.Err() != nil {
		return failCancelled
	}
	return failUpstream
}

// getConn returns a reusable connection to an upstream, dialing a new
// one when the pool has room (maxConnsPerResolver per resolver,
// maxTotalConns overall). The returned connection is marked in-use
// until releaseConn or dropConn.
func (s *Server) getConn(ctx context.Context, upstream string) (*pooledConn, error, failClass) {
	rs := s.resolverState(upstream)
	rs.mu.Lock()
	for _, pc := range rs.conns {
		if !pc.inUse && !pc.closed && pc.used < maxQueriesPerConn {
			pc.inUse = true
			rs.mu.Unlock()
			return pc, nil, ""
		}
	}
	if len(rs.conns) >= maxConnsPerResolver {
		rs.mu.Unlock()
		return nil, fmt.Errorf("no worker connection for %s", upstream), failNoWorker
	}
	rs.mu.Unlock()

	// Reserve a slot in the global pool before dialing.
	s.resolversMu.Lock()
	if s.totalConns >= maxTotalConns {
		s.resolversMu.Unlock()
		return nil, fmt.Errorf("connection pool exhausted"), failNoWorker
	}
	s.totalConns++
	s.resolversMu.Unlock()

	// Dial with the query deadline enforced: pool.DialContext only
	// applies the context to the local TCP dial, while the SOCKS
	// handshake that follows has its own (longer) deadline — without
	// this wrapper a blackholed upstream could keep a query waiting
	// ~10s, past the 5s deadline the client was promised. A dial
	// that finishes after the deadline has its connection closed by
	// the dial goroutine; nothing leaks past the handshake.
	type dialResult struct {
		c   net.Conn
		err error
	}
	ch := make(chan dialResult, 1)
	go func() {
		c, err := s.Dial(ctx, "tcp", upstream)
		if err == nil && ctx.Err() != nil {
			c.Close()
			return
		}
		ch <- dialResult{c, err}
	}()
	var c net.Conn
	select {
	case r := <-ch:
		if r.err != nil {
			s.resolversMu.Lock()
			s.totalConns--
			s.resolversMu.Unlock()
			return nil, r.err, classifyConnErr(ctx, r.err)
		}
		c = r.c
	case <-ctx.Done():
		s.resolversMu.Lock()
		s.totalConns--
		s.resolversMu.Unlock()
		return nil, ctx.Err(), failTimedOut
	}
	pc := &pooledConn{conn: c, inUse: true}
	rs.mu.Lock()
	rs.conns = append(rs.conns, pc)
	rs.mu.Unlock()
	return pc, nil, ""
}

// releaseConn returns a connection to the pool after a successful
// query. Connections that served maxQueriesPerConn are closed and
// rotated out.
func (s *Server) releaseConn(upstream string, pc *pooledConn) {
	pc.used++
	rs := s.resolverState(upstream)
	rs.mu.Lock()
	defer rs.mu.Unlock()
	pc.inUse = false
	if pc.used >= maxQueriesPerConn || pc.closed {
		s.removeConnLocked(rs, pc)
		_ = pc.conn.Close()
		s.resolversMu.Lock()
		s.totalConns--
		s.resolversMu.Unlock()
	}
}

// dropConn removes a broken connection from the pool and closes it.
func (s *Server) dropConn(upstream string, pc *pooledConn) {
	rs := s.resolverState(upstream)
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if pc.closed {
		return
	}
	s.removeConnLocked(rs, pc)
	_ = pc.conn.Close()
	s.resolversMu.Lock()
	s.totalConns--
	s.resolversMu.Unlock()
}

func (s *Server) removeConnLocked(rs *resolverState, pc *pooledConn) {
	pc.closed = true
	for i, c := range rs.conns {
		if c == pc {
			rs.conns = append(rs.conns[:i], rs.conns[i+1:]...)
			return
		}
	}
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

// lowerQuestionKey copies the question section msg[qStart:qEnd]
// with QNAME ASCII label bytes lowercased. The section was already
// validated by the caller's skipName loop, so the walk below cannot
// run past qEnd on well-formed input; bounds are still checked.
func lowerQuestionKey(msg []byte, qStart, qEnd, qd int) string {
	key := make([]byte, qEnd-qStart)
	copy(key, msg[qStart:qEnd])
	off := qStart
	for i := 0; i < qd && off < qEnd; i++ {
		for off < qEnd {
			l := int(msg[off])
			if l == 0 {
				off++
				break
			}
			if l&0xC0 == 0xC0 {
				// Compression pointer: no literal label bytes
				// follow in this name; stop lowercasing it.
				off += 2
				break
			}
			for j := 1; j <= l && off+j < qEnd; j++ {
				b := key[off-qStart+j]
				if b >= 'A' && b <= 'Z' {
					key[off-qStart+j] = b + ('a' - 'A')
				}
			}
			off += 1 + l
		}
		off += 4 // QTYPE + QCLASS
	}
	return string(key)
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
	// The cache/coalescing key is the question section with QNAME
	// label bytes lowercased: DNS names are case-insensitive
	// (RFC 1035 §2.3.3), so Example.COM and example.com must share
	// cache entries and coalescing. Only label bytes are touched —
	// the 2-byte type/class after each name are left alone (QTYPE 65
	// is 0x0041, which would otherwise be corrupted). The response
	// itself is never modified, only the key.
	key := lowerQuestionKey(msg, qStart, qEnd, qd)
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
