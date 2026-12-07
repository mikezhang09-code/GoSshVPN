// Package dns implements a local DNS service that defeats DNS leaks: it
// listens for UDP DNS queries on localhost and forwards each query over
// TCP through the SSH tunnel pool to a configurable upstream resolver.
// Answers are cached honoring TTL.
package dns

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"sshvpn/internal/log"
)

// DialFunc dials an address through the tunnel pool.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DNS limits (Swift Sprint 5, plan N2 — same numbers). They bound the
// forwarder so a flood or a dead upstream cannot wedge it: without
// bounds, silent drops make clients retry from new source ports, and
// each retry is a new upstream session.
//
// MaxOutstanding is exported because TUN mode's async DNS pool
// (internal/tunmode) bounds its in-flight resolutions to the same
// number: a query TUN mode accepts must have a slot here too.
const (
	MaxOutstanding      = 256             // outstanding distinct questions
	maxWaiters          = 32              // waiters coalesced onto one question
	maxConnsPerResolver = 2               // reused TCP connections per upstream
	maxTotalConns       = 6               // reused TCP connections in total
	maxQueriesPerConn   = 64              // queries per reused connection, then rotate
	queryTimeout        = 5 * time.Second // ONE deadline per query, covering queueing + all upstream attempts
	// maxConnWait bounds how long getConn waits for a per-resolver
	// pool slot to free up when the resolver is at its cap
	// (maxConnsPerResolver) with no reusable connection, instead of
	// failing at once with failNoWorker. A burst of parallel queries
	// against a slow upstream used to SERVFAIL all but
	// maxConnsPerResolver of them immediately (measured live: 6 of
	// 60 answered); the queries already in flight free their
	// connections within milliseconds, so a short wait lets the
	// burst drain through the 2 connections. The wait never runs
	// past the query's own context deadline (the 5s single deadline
	// in handlePacket) — whichever comes first ends it.
	maxConnWait        = 1 * time.Second
	resolverFailStreak = 3 // consecutive timeout/conn failures before an upstream is rested
	resolverRestFor    = 30 * time.Second
	// pooledConnIdleTimeout is how long a reused TCP connection may sit
	// idle in the pool before it is closed instead of handed out again.
	// Tencent (Dec 2026) showed connections idle 30s+ on the lossy
	// China–Seoul link go stale — the first query after the idle gap
	// gets EOF → SERVFAIL — so the timeout is set to half the observed
	// stale age. Idle eviction is lazy (checked at hand-out time);
	// a connection that is never handed out again costs one idle fd.
	pooledConnIdleTimeout = 15 * time.Second
)

// failClass classifies why a DNS query failed. Only failures on an
// established connection count against a resolver's health — a
// cancelled or overloaded query says nothing about the upstream, and
// neither does a dial error: the dial never reached the upstream, so
// a refused connection, "no SSH tunnels", or a slow tunnel is the
// tunnel's fault, not the resolver's. failDialTimedOut is a dial-phase
// timeout (the query deadline fired while dialing); it is distinct
// from failTimedOut, which is a timeout on an established connection.
type failClass string

const (
	failCancelled    failClass = "cancelled"
	failOverloaded   failClass = "overloaded"
	failTimedOut     failClass = "timed_out"
	failDialTimedOut failClass = "dial_timed_out"
	failUpstream     failClass = "upstream_failed"
	failNoWorker     failClass = "no_worker"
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
	conn     net.Conn
	used     int // queries served on this connection
	inUse    bool
	closed   bool
	lastUsed time.Time // last time a query completed on this connection
	// placeholder reserves a per-resolver slot for a dial in flight:
	// conn is nil until the dial completes. It counts in
	// len(rs.conns) for the per-resolver cap (Grok 9), is never
	// handed out (inUse is set), and is only ever removed by the
	// getConn that created it — or turned into a live connection
	// by it when the dial succeeds.
	placeholder bool
}

// resolverState is the per-upstream connection pool + health.
type resolverState struct {
	mu             sync.Mutex
	conns          []*pooledConn
	consecFails    int
	unhealthyUntil time.Time
	// notify wakes goroutines waiting for a pool slot in getConn.
	// It is closed and replaced (under mu) whenever a slot frees
	// up — a connection released back to the pool, removed, or
	// evicted — so a waiter that read the channel before the
	// release still wakes: the close lands on the channel it
	// already holds.
	notify chan struct{}
}

// notifyWaitersLocked wakes goroutines waiting for a pool slot.
// Callers hold rs.mu. It closes the current notify channel and
// replaces it, so a waiter that already read the old channel wakes
// on the close and a later waiter reads the fresh one.
func (rs *resolverState) notifyWaitersLocked() {
	if rs.notify != nil {
		close(rs.notify)
	}
	rs.notify = make(chan struct{})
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
	// lru is the eviction order for cache, front = least recently
	// used. Each entry carries its own list element (entry.elem) so
	// eviction and expiry removal are O(1). The list holds cache
	// keys; it is only touched under mu.
	lru  *list.List
	conn *net.UDPConn
	// tcpListener is the TCP/53 listener on the same address as the
	// UDP listener: a client that receives TC=1 must be able to
	// retry over TCP. tcpConns tracks live accepted connections so
	// Stop can close them and wait for their handlers to exit.
	tcpListener net.Listener
	tcpMu       sync.Mutex
	tcpConns    map[net.Conn]struct{}
	done        chan struct{}
	wg          sync.WaitGroup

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
	elem    *list.Element // position in s.lru (nil until cached)
}

// Start begins listening for UDP and TCP DNS queries.
func (s *Server) Start() error {
	ua, err := net.ResolveUDPAddr("udp", s.Addr)
	if err != nil {
		return err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	// TCP/53 on the same address: without it, a client that honors
	// TC=1 has nowhere to retry. The listener shares s.handle with
	// UDP (see serveTCPConn); only the framing differs (2-byte
	// length prefix) and the TCP path never applies UDP truncation.
	tl, err := net.Listen("tcp", s.Addr)
	if err != nil {
		c.Close()
		return err
	}
	s.conn = c
	s.tcpListener = tl
	s.tcpConns = make(map[net.Conn]struct{})
	s.cache = make(map[string]*entry)
	s.lru = list.New()
	s.pending = make(map[string]*pendingQuery)
	s.resolvers = make(map[string]*resolverState)
	s.done = make(chan struct{})
	s.wg.Add(1)
	go s.loop()
	s.wg.Add(1)
	go s.tcpLoop()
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

// Stop closes the listeners and waits for in-flight queries to finish.
func (s *Server) Stop() {
	close(s.done)
	if s.conn != nil {
		s.conn.Close()
	}
	if s.tcpListener != nil {
		s.tcpListener.Close()
	}
	// Close live TCP connections so their handlers exit instead of
	// holding Stop (and wg.Wait) open on an idle client.
	s.tcpMu.Lock()
	for c := range s.tcpConns {
		c.Close()
	}
	s.tcpMu.Unlock()
	s.wg.Wait()
	st := s.Stats()
	s.Log.Info("DNS stopped", "queries", st.Queries, "cache_hits", st.CacheHits,
		"upstream_failures", st.UpstreamFailures, "overloads", st.Overloads,
		"timeouts", st.Timeouts, "servfail", st.ServFail, "cancelled", st.Cancelled)
}

// tcpLoop accepts TCP DNS connections. One connection serves many
// queries in sequence (RFC 7766): each message is framed by a 2-byte
// big-endian length prefix, and the response is written back with
// the same framing.
func (s *Server) tcpLoop() {
	defer s.wg.Done()
	for {
		c, err := s.tcpListener.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
				s.Log.Debug("DNS TCP accept error", "err", err)
				continue
			}
		}
		s.tcpMu.Lock()
		s.tcpConns[c] = struct{}{}
		s.tcpMu.Unlock()
		s.wg.Add(1)
		go s.serveTCPConn(c)
	}
}

func (s *Server) serveTCPConn(c net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.tcpMu.Lock()
		delete(s.tcpConns, c)
		s.tcpMu.Unlock()
		c.Close()
	}()
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < 12 || n > 65535 {
			// Not a DNS message (shorter than the header, or over
			// the length-prefix maximum): drop the connection
			// rather than guessing at framing.
			return
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(c, pkt); err != nil {
			return
		}
		// TCP never applies UDP truncation: the whole answer goes
		// back, however long, with TC clear.
		resp := s.handlePacket(pkt, true)
		if resp == nil {
			continue
		}
		binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
		if _, err := c.Write(hdr[:]); err != nil {
			return
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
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
	return s.handlePacket(pkt, false)
}

// handlePacket resolves one query (cache + upstream over TCP) and
// returns the raw response packet, or nil. overTCP selects the TCP
// path: the response is returned whole, never UDP-truncated — the
// 512-byte limit and the TC bit are UDP concepts (RFC 7766), and a
// TCP client that just fell back after TC=1 must get the full
// answer. The UDP path (loop, ResolvePacket) truncates to the
// client's advertised size.
func (s *Server) handlePacket(pkt []byte, overTCP bool) []byte {
	if len(pkt) < 12 {
		return nil
	}
	if int(binary.BigEndian.Uint16(pkt[4:6])) == 0 {
		return nil
	}
	qEnd, key, ednsSize, err := parseQuestions(pkt)
	if err != nil {
		return nil
	}
	if resp, ok := s.cacheGet(key); ok {
		s.count(func(st *Stats) { st.CacheHits++ })
		out := make([]byte, len(resp))
		copy(out, resp)
		out[0] = pkt[0]
		out[1] = pkt[1]
		restoreQuestionCase(out, pkt, qEnd)
		s.Log.Debug("DNS cache hit", "q", questionSummary(pkt))
		return s.maybeTruncate(out, ednsSize, overTCP)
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
			case failTimedOut, failDialTimedOut:
				// A dial-phase timeout is still a timeout from the
				// client's point of view; it just isn't the
				// upstream's fault (see queryOne).
				st.Timeouts++
			case failCancelled:
				st.Cancelled++
			}
		})
		s.Log.Warn("DNS upstream query failed", "err", err, "class", string(class), "q", questionSummary(pkt))
		return servFail(pkt)
	}
	// Defensive: exchange rejects lengths < 12, but never index the
	// response header on trust — a short packet (1 byte) here would
	// panic the UDP goroutine / TUN ResolvePacket caller and take
	// the process down. Treat it as a failed upstream query.
	if len(resp) < 12 {
		s.count(func(st *Stats) { st.ServFail++ })
		s.Log.Warn("DNS upstream response too short", "len", len(resp), "q", questionSummary(pkt))
		return servFail(pkt)
	}
	// Every caller gets its own Transaction ID back, and its own
	// QNAME case back. The response carries the ID the upstream saw —
	// for a coalesced query that is the leader's ID, and a waiter
	// returning it verbatim would have its reply dropped by its stub
	// resolver (verified live on Tencent: waiter 0xBBBB got the leader
	// 0xAAAA's response). The same holds for QNAME case: the cache key
	// and the coalescing key fold case (RFC 1035 §2.3.3), so a response
	// cached or coalesced under another caller's spelling carries that
	// caller's case, and a stub doing 0x20 case checks (or a binary
	// comparison, as systemd-resolved does) drops a reply whose QNAME
	// case differs from the query it sent. Copy first: the shared
	// pq.resp slice must never be mutated in place. The cache stores
	// the upstream's original bytes; every return path overwrites the
	// question section with the current caller's own bytes.
	out := make([]byte, len(resp))
	copy(out, resp)
	out[0], out[1] = pkt[0], pkt[1]
	restoreQuestionCase(out, pkt, qEnd)
	if ttl := minTTL(out); ttl > 0 {
		s.cachePut(key, resp, ttl)
	}
	return s.maybeTruncate(out, ednsSize, overTCP)
}

// maybeTruncate applies the UDP size limit, except on the TCP path
// where the full response is returned untouched.
func (s *Server) maybeTruncate(out []byte, ednsSize int, overTCP bool) []byte {
	if overTCP {
		return out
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
	if len(s.pending) >= MaxOutstanding {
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
			// "cancelled": the timeout is the informative cause.
			// Whether it counts against resolver health was
			// already decided in queryOne — a dial-phase timeout
			// (failDialTimedOut) never does.
			if lastClass == failTimedOut || lastClass == failDialTimedOut {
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
		rs = &resolverState{notify: make(chan struct{})}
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

// resolverFailed records a timeout / failed connection on an
// established connection against an upstream's health. After
// resolverFailStreak in a row the upstream rests for resolverRestFor.
// Other failure kinds (bad response, no worker, and any dial error —
// the dial never reached the upstream) do not count: they say nothing
// about the resolver's reachability.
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

// errBadResponseLength is returned by exchange when the upstream
// sends a length prefix outside 12..65535. A DNS message is at least
// 12 bytes (the header), so anything shorter is a malformed reply,
// not a failed connection, so it never counts against resolver health.
var errBadResponseLength = errors.New("bad response length")

// queryOne sends one query over a reused TCP connection to an upstream.
// It returns the response, or an error with its failure class and
// whether the failure counts against the resolver's health.
//
// Only failures on an established connection count against health.
// A dial error never reached the upstream, so it never counts —
// including a dial-phase timeout (failDialTimedOut), which may just
// be a slow tunnel. A stale pooled connection gets exactly one retry:
// if the exchange fails with EOF/reset on a connection that already
// served queries, the dead connection is dropped and the query is
// sent again on a freshly dialed connection, inside the same
// per-query deadline. The stale failure itself never counts against
// resolver health — only the retry's outcome does (a fresh connection
// failing is a genuine upstream failure). A fresh connection's EOF
// still counts, exactly as before.
func (s *Server) queryOne(ctx context.Context, upstream string, query []byte) ([]byte, error, failClass, bool) {
	pc, err, class := s.getConn(ctx, upstream, false)
	if err != nil {
		// A dial error never reached the upstream — the tunnel
		// (or the path to it) failed, not the resolver — so it
		// never counts against resolver health, whatever its
		// class: a refused dial or a dial-phase timeout while
		// the SOCKS tunnel is down must not rest the resolver,
		// or a brief tunnel flap would blackhole DNS for 30s
		// after the tunnel recovers. Only failures on an
		// established connection count (below).
		return nil, err, class, false
	}
	resp, err := s.exchange(ctx, pc, query)
	if err == nil {
		s.releaseConn(upstream, pc)
		return resp, nil, "", false
	}
	if errors.Is(err, errBadResponseLength) {
		// A malformed reply is an upstream failure, but it does not
		// count against health: the connection itself worked.
		s.dropConn(upstream, pc)
		return nil, err, failUpstream, false
	}
	if pc.used > 0 && isStaleConnErr(err) && ctx.Err() == nil {
		s.dropConn(upstream, pc)
		pc2, err2, class2 := s.getConn(ctx, upstream, true)
		if err2 != nil {
			// As above: the retry dial never reached the
			// upstream, so it does not count against health
			// either. The original stale failure already didn't.
			return nil, err2, class2, false
		}
		resp2, err2 := s.exchange(ctx, pc2, query)
		if err2 == nil {
			s.releaseConn(upstream, pc2)
			return resp2, nil, "", false
		}
		s.dropConn(upstream, pc2)
		if errors.Is(err2, errBadResponseLength) {
			return nil, err2, failUpstream, false
		}
		return nil, err2, classifyConnErr(ctx, err2), true
	}
	s.dropConn(upstream, pc)
	return nil, err, classifyConnErr(ctx, err), true
}

// exchange sends one query over pc and reads the response. It neither
// releases nor drops the connection; the caller decides based on the
// outcome (release on success, drop + maybe retry on failure).
func (s *Server) exchange(ctx context.Context, pc *pooledConn, query []byte) ([]byte, error) {
	c := pc.conn
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(queryTimeout))
	}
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
	if n < 12 || n > 65535 {
		return nil, fmt.Errorf("%w: %d", errBadResponseLength, n)
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return resp, nil
}

// isStaleConnErr reports whether err looks like a dead idle
// connection: the peer (or a middlebox on the path) closed it while
// it sat unused. Timeouts are deliberately excluded — a read that
// blocks until the deadline is a slow/blackholed upstream, not a
// stale connection, and must not trigger a retry.
func isStaleConnErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection reset by peer") || strings.Contains(msg, "broken pipe")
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

// classifyDialErr maps a dial error to a failure class. A dial that
// ran into the query deadline (or timed out on its own) is a
// dial-phase timeout, distinct from a timeout on an established
// connection: the dial never reached the upstream, so the slowness
// may be the tunnel's, not the resolver's. Any other dial error
// (refused, no tunnels, ...) is reported as an upstream failure for
// the client's SERVFAIL; like every dial error it never counts
// against resolver health (see queryOne).
func classifyDialErr(ctx context.Context, err error) failClass {
	if ctx.Err() == context.DeadlineExceeded || os.IsTimeout(err) {
		return failDialTimedOut
	}
	if ctx.Err() != nil {
		return failCancelled
	}
	return failUpstream
}

// getConn returns a reusable connection to an upstream, dialing a new
// one when the pool has room (maxConnsPerResolver per resolver,
// maxTotalConns overall). The returned connection is marked in-use
// until releaseConn or dropConn. With fresh=true the reuse scan is
// skipped and a new connection is always dialed (used for the retry
// after a stale pooled connection: handing out another idle pooled
// connection could hit the same dead link again).
// Idle connections past pooledConnIdleTimeout are closed and dropped
// instead of handed out — a connection that sat unused that long on
// a lossy path is likely already dead at the far end.
//
// Slot accounting (Grok 9): a dial reserves its per-resolver slot
// BEFORE dialing, as a placeholder in rs.conns under rs.mu, so N
// concurrent dials cannot all see room and all pile onto one
// upstream while another starves for the whole deadline. The
// placeholder counts in len(rs.conns) for the cap check and is
// never handed out. On dial success it becomes the live
// connection; on dial failure or deadline it is removed and its
// global slot released. With fresh=true and the resolver at its
// cap, an idle connection is evicted to make room instead of
// refusing the dial: the stale retry must not fail for lack of a
// slot while an idle connection sits in the pool.
//
// When the resolver is at its cap with no reusable connection,
// getConn waits a bounded time (maxConnWait, never past the query's
// own context deadline) for a slot to free up — a connection
// released by another query, or a placeholder removed — instead of
// failing at once with failNoWorker. A burst of parallel queries
// against a slow upstream used to SERVFAIL all but
// maxConnsPerResolver of them immediately; the wait lets the burst
// drain through the 2 connections. Waiters sleep on rs.notify (see
// notifyWaitersLocked): releaseConn, dropConn, eviction and stale
// drops all wake them, and the loop re-scans on every wake, so a
// missed or spurious wakeup only costs one more check. The fresh
// path waits too, and re-attempts its idle eviction on each wake:
// the retry still dials a fresh connection (never reuses), it just
// waits briefly for an evictable slot instead of failing at once,
// inside the same per-query deadline.
func (s *Server) getConn(ctx context.Context, upstream string, fresh bool) (*pooledConn, error, failClass) {
	rs := s.resolverState(upstream)
	// How long a caller at the per-resolver cap waits for a slot to
	// free up: maxConnWait, but never past the query's own
	// deadline — a query that is already nearly expired must fail
	// fast instead of waiting out the full second.
	waitDeadline := time.Now().Add(maxConnWait)
	if dl, ok := ctx.Deadline(); ok && dl.Before(waitDeadline) {
		waitDeadline = dl
	}
	waitTimer := time.NewTimer(time.Until(waitDeadline))
	defer waitTimer.Stop()
	var ph *pooledConn
	for {
		rs.mu.Lock()
		if !fresh {
			var reuse *pooledConn
			var stale []*pooledConn
			for _, pc := range rs.conns {
				if pc.inUse || pc.closed {
					continue
				}
				if !pc.lastUsed.IsZero() && time.Since(pc.lastUsed) > pooledConnIdleTimeout {
					stale = append(stale, pc)
					continue
				}
				if pc.used < maxQueriesPerConn && reuse == nil {
					reuse = pc
				}
			}
			// Drop the stale ones while still holding the lock, so no
			// other goroutine can pick one up in between.
			for _, dead := range stale {
				s.removeConnLocked(rs, dead)
				_ = dead.conn.Close()
				s.releaseGlobal()
			}
			if reuse != nil {
				reuse.inUse = true
				rs.mu.Unlock()
				return reuse, nil, ""
			}
		}
		if len(rs.conns) < maxConnsPerResolver {
			// Reserve the per-resolver slot before dialing (see
			// below).
			ph = &pooledConn{inUse: true, placeholder: true}
			rs.conns = append(rs.conns, ph)
			rs.mu.Unlock()
			break
		}
		// At the cap with no reusable connection.
		if fresh {
			// fresh=true: evict one idle connection to make room
			// for the retry dial instead of refusing it. Only an
			// idle connection may be evicted — one in use belongs
			// to a query still running, and a placeholder belongs
			// to a dial still running (and has no conn to close).
			var evict *pooledConn
			for _, pc := range rs.conns {
				if pc.inUse || pc.closed || pc.placeholder {
					continue
				}
				evict = pc
				break
			}
			if evict != nil {
				s.removeConnLocked(rs, evict)
				_ = evict.conn.Close()
				s.releaseGlobal()
				rs.mu.Unlock()
				continue // a slot is free now; re-check above
			}
			// No idle connection to evict: wait for one below,
			// like the normal path, and re-attempt the eviction
			// on each wake. The retry still dials fresh once a
			// slot frees up — waiting only delays the dial, it
			// never turns the retry into a reuse.
		}
		// Wait for a slot to free up (a connection released by
		// another query, or a placeholder removed) instead of
		// failing at once: a burst against a slow upstream
		// SERVFAILed all but maxConnsPerResolver queries before
		// this wait existed.
		if !time.Now().Before(waitDeadline) || ctx.Err() != nil {
			rs.mu.Unlock()
			return nil, fmt.Errorf("no worker connection for %s", upstream), failNoWorker
		}
		ch := rs.notify
		rs.mu.Unlock()
		select {
		case <-ch:
		case <-waitTimer.C:
		case <-ctx.Done():
		}
	}

	// Reserve a slot in the global pool before dialing.
	if !s.reserveGlobal() {
		// The dial never started: give the per-resolver slot back.
		// (No global slot was reserved, so only the placeholder
		// goes back — discardSlot would release one too many.)
		s.discardPlaceholder(rs, ph)
		return nil, fmt.Errorf("connection pool exhausted"), failNoWorker
	}

	// Dial with the query deadline enforced: pool.DialContext only
	// applies the context to the local TCP dial, while the SOCKS
	// handshake that follows has its own (longer) deadline — without
	// this wrapper a blackholed upstream could keep a query waiting
	// ~10s, past the 5s deadline the client was promised.
	//
	// The dial goroutine always sends its result, even when the
	// context is already done: if the dial finishes at the same
	// moment the deadline fires, the select below may still take
	// the ctx.Done branch, and the connection would otherwise sit
	// in the buffered channel with its slots already released and
	// nothing closing it — a leaked fd on every such timeout
	// (Grok 8). The old comment here claimed the dial goroutine
	// closed a connection that finished after the deadline; that
	// was only true when ctx.Err() was already set at the instant
	// the dial returned, not when the two events raced.
	type dialResult struct {
		c   net.Conn
		err error
	}
	ch := make(chan dialResult, 1)
	go func() {
		c, err := s.Dial(ctx, "tcp", upstream)
		ch <- dialResult{c, err}
	}()
	var c net.Conn
	select {
	case r := <-ch:
		if r.err != nil {
			s.discardSlot(rs, ph)
			return nil, r.err, classifyDialErr(ctx, r.err)
		}
		c = r.c
	case <-ctx.Done():
		// Give both slots back now; a goroutine reaps the dial
		// result and closes the connection if the dial still
		// succeeds, so the fd never leaks. Waiting here for the
		// dial would stall the query past its deadline: the
		// handshake has its own (longer) deadline, and a dial
		// that ignores the context could block indefinitely.
		s.discardSlot(rs, ph)
		go func() {
			if r := <-ch; r.err == nil {
				_ = r.c.Close()
			}
		}()
		// Dial-phase timeout: the query deadline fired while
		// dialing, so this query never got a usable connection to
		// the upstream — a dial that still lands is closed by
		// the reaper above, not handed out. This is not an
		// upstream timeout (failTimedOut) — a slow tunnel, not a
		// slow resolver — and queryOne never counts it against
		// resolver health.
		return nil, ctx.Err(), failDialTimedOut
	}
	// Turn the placeholder into the live connection, under rs.mu:
	// only this getConn ever removes its own placeholder, so it is
	// still in rs.conns.
	rs.mu.Lock()
	ph.conn = c
	ph.placeholder = false
	ph.lastUsed = time.Now()
	rs.mu.Unlock()
	return ph, nil, ""
}

// reserveGlobal reserves one slot in the global connection pool;
// false means the pool is full (maxTotalConns). The caller must not
// hold resolversMu.
func (s *Server) reserveGlobal() bool {
	s.resolversMu.Lock()
	defer s.resolversMu.Unlock()
	if s.totalConns >= maxTotalConns {
		return false
	}
	s.totalConns++
	return true
}

// releaseGlobal releases one slot in the global connection pool.
// It takes resolversMu, so a caller holding rs.mu keeps the
// established lock order (rs.mu, then resolversMu).
func (s *Server) releaseGlobal() {
	s.resolversMu.Lock()
	s.totalConns--
	s.resolversMu.Unlock()
}

// discardPlaceholder removes a placeholder dial slot from its
// resolver. The caller must not hold rs.mu.
func (s *Server) discardPlaceholder(rs *resolverState, ph *pooledConn) {
	rs.mu.Lock()
	s.removeConnLocked(rs, ph)
	rs.mu.Unlock()
}

// discardSlot removes a placeholder dial slot from its resolver and
// releases its global pool slot. Called when the dial fails or the
// query deadline fires before the dial completes; the global slot
// was already reserved, so both go back. The caller must not hold
// rs.mu or resolversMu.
func (s *Server) discardSlot(rs *resolverState, ph *pooledConn) {
	s.discardPlaceholder(rs, ph)
	s.releaseGlobal()
}

// releaseConn returns a connection to the pool after a successful
// query. Connections that served maxQueriesPerConn are closed and
// rotated out. used and lastUsed are updated under the resolver lock:
// getConn reads both under the same lock when deciding reuse and
// staleness (the old code incremented used before taking the lock).
func (s *Server) releaseConn(upstream string, pc *pooledConn) {
	rs := s.resolverState(upstream)
	rs.mu.Lock()
	defer rs.mu.Unlock()
	pc.used++
	pc.lastUsed = time.Now()
	pc.inUse = false
	if pc.used >= maxQueriesPerConn || pc.closed {
		s.removeConnLocked(rs, pc)
		_ = pc.conn.Close()
		s.resolversMu.Lock()
		s.totalConns--
		s.resolversMu.Unlock()
	}
	// A released connection is a reusable slot even when it stays
	// in the pool (no removal above): wake any getConn waiting for
	// one. removeConnLocked already wakes on the rotation path; a
	// second wake here is harmless (a fresh channel each time).
	rs.notifyWaitersLocked()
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
			break
		}
	}
	// Removing a connection frees a per-resolver slot: wake any
	// getConn waiting for one.
	rs.notifyWaitersLocked()
}

func (s *Server) cacheGet(key string) ([]byte, bool) {
	s.mu.RLock()
	e, ok := s.cache[key]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	// From here on, never touch e without holding the write lock
	// and re-validating that the map still holds it: a concurrent
	// cachePut refreshes an entry in place (same pointer, new
	// expiry and response), so reading e.expires or e.resp
	// unlocked would race that write.
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.cache[key]
	if !ok {
		return nil, false
	}
	if cur != e {
		// Replaced since the read above (evicted and re-put):
		// serve the current entry if it is still fresh. A stale
		// current entry is left for the next lookup to clean up.
		if time.Now().After(cur.expires) {
			return nil, false
		}
		s.lru.MoveToBack(cur.elem)
		return cur.resp, true
	}
	if time.Now().After(e.expires) {
		// Expired, and the map still holds this exact entry
		// (Grok 10): only now is it safe to delete. A cachePut
		// that refreshed the key in between either refreshed
		// this entry in place — in which case the expiry check
		// above already sees the fresh deadline — or replaced
		// it, in which case cur != e above.
		delete(s.cache, key)
		s.lruRemove(e)
		return nil, false
	}
	s.lru.MoveToBack(e.elem)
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
	s.lruInitLocked()
	if e, exists := s.cache[key]; exists {
		// Refresh in place: same entry, same list element, moved
		// to the back as most recently used.
		e.resp = cp
		e.expires = time.Now().Add(ttl)
		s.lru.MoveToBack(e.elem)
		return
	}
	// Evict least recently used entries from the front until there
	// is room. Each eviction is O(1): the front element carries
	// its key.
	for len(s.cache) >= s.CacheSize {
		front := s.lru.Front()
		if front == nil {
			break // defensive: map and list out of sync
		}
		s.lru.Remove(front)
		delete(s.cache, front.Value.(string))
	}
	e := &entry{resp: cp, expires: time.Now().Add(ttl)}
	e.elem = s.lru.PushBack(key)
	s.cache[key] = e
}

// lruInitLocked creates the eviction list on first use. Servers built
// by Start get one there; servers built directly (tests, TUN mode
// stubs) get one lazily so cachePut/cacheGet never touch a nil list.
func (s *Server) lruInitLocked() {
	if s.lru == nil {
		s.lru = list.New()
	}
}

// lruRemove drops e's element from the eviction list, if present.
// Callers hold s.mu and have already verified e is the cached entry.
func (s *Server) lruRemove(e *entry) {
	s.lruInitLocked()
	if e.elem != nil {
		s.lru.Remove(e.elem)
		e.elem = nil
	}
}

// restoreQuestionCase overwrites the question section of resp with
// the caller's own question bytes (pkt[12:qEnd]). The two sections
// are the same length — only ASCII label case differs, because the
// cache/coalescing key folds case — so the caller's bytes can be
// copied over directly. The length check guards against a malformed
// upstream reply whose question section is shorter than the query's.
func restoreQuestionCase(resp, pkt []byte, qEnd int) {
	if len(resp) >= qEnd && qEnd > 12 {
		copy(resp[12:qEnd], pkt[12:qEnd])
	}
}

// truncate limits a response to the client's advertised UDP size,
// cutting only on RR boundaries so the result stays a parseable DNS
// message: header + question + whole RRs that fit, TC=1, and the
// section counts rewritten to what was actually kept. The walk stops
// at the first RR that would overflow the limit (or is malformed);
// later RRs are dropped even if a smaller one would fit, matching
// how truncating resolvers behave. If even the question section does
// not fit the limit, the fallback is header + question with TC=1
// and all counts zeroed — the client still gets a well-formed reply
// it can retry over TCP. A message whose question section cannot be
// walked at all is malformed; it falls back to a plain byte cut so
// truncate never indexes past the buffer.
func truncate(resp []byte, ednsSize int) []byte {
	limit := 512
	if ednsSize > 512 {
		limit = ednsSize
	}
	if len(resp) <= limit {
		return resp
	}
	if len(resp) < 12 {
		return resp
	}
	// Find the end of the question section without trusting the rest
	// of the message: only the header counts and the question walk
	// are needed.
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		off, err = skipName(resp, off)
		if err != nil || off+4 > len(resp) {
			return byteCut(resp, limit)
		}
		off += 4
	}
	qEnd := off
	if qEnd > limit {
		out := make([]byte, qEnd)
		copy(out, resp[:qEnd])
		out[2] |= 0x02 // TC bit
		out[6], out[7] = 0, 0
		out[8], out[9] = 0, 0
		out[10], out[11] = 0, 0
		return out
	}
	out := make([]byte, 0, limit)
	out = append(out, resp[:qEnd]...)
	off = qEnd
	// Section counts, in header order: answer, authority,
	// additional. counts[i] is rewritten below to what was kept.
	counts := [3]int{
		int(binary.BigEndian.Uint16(resp[6:8])),
		int(binary.BigEndian.Uint16(resp[8:10])),
		int(binary.BigEndian.Uint16(resp[10:12])),
	}
	kept := [3]int{}
walk:
	for i := 0; i < 3; i++ {
		for j := 0; j < counts[i]; j++ {
			end, err := skipRR(resp, off)
			if err != nil || end > limit {
				break walk
			}
			out = append(out, resp[off:end]...)
			kept[i]++
			off = end
		}
	}
	for i := 0; i < 3; i++ {
		binary.BigEndian.PutUint16(out[6+i*2:8+i*2], uint16(kept[i]))
	}
	out[2] |= 0x02 // TC bit
	return out
}

// byteCut is truncate's fallback for a message too malformed to walk:
// the first limit bytes with TC set. It can cut mid-RR, but there is
// no RR boundary to cut on in a message that cannot be parsed.
func byteCut(resp []byte, limit int) []byte {
	if limit > len(resp) {
		limit = len(resp)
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
