// Tests for the bounded DNS forwarder (Phase 3, Item 2), mirroring
// Swift's DnsForwarderLimitTests: coalescing, waiter/outstanding caps,
// a single 5s deadline per query, connection reuse/rotation, and
// resolver resting after repeated failures.
package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sshvpn/internal/log"
)

func testLogger() *log.Logger { return log.New(log.ParseLevel("error")) }

// buildQuery builds a minimal DNS query for <name> A.
func buildQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	return buildQueryType(t, id, name, 1)
}

// buildQueryType builds a minimal DNS query for <name> of qtype.
func buildQueryType(t *testing.T, id uint16, name string, qtype uint16) []byte {
	t.Helper()
	var pkt []byte
	pkt = append(pkt, byte(id>>8), byte(id))
	pkt = append(pkt, 0x01, 0x00) // RD
	pkt = append(pkt, 0x00, 0x01) // QDCOUNT=1
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range splitLabels(name) {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00)
	pkt = append(pkt, byte(qtype>>8), byte(qtype), 0x00, 0x01) // qtype IN
	return pkt
}

// questionSection returns the raw question section (msg[12:qEnd]) of
// a query or response, for byte-exact comparisons of QNAME case.
func questionSection(t *testing.T, msg []byte) []byte {
	t.Helper()
	qEnd, _, _, err := parseQuestions(msg)
	if err != nil {
		t.Fatalf("parseQuestions: %v", err)
	}
	return msg[12:qEnd]
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return append(out, name[start:])
}

// buildResponse builds a minimal A answer (93.184.216.34, TTL 60) for q.
func buildResponse(q []byte) []byte {
	resp := make([]byte, len(q))
	copy(resp, q)
	resp[2] = 0x81
	resp[3] = 0x80
	resp[6], resp[7] = 0x00, 0x01               // ANCOUNT=1
	resp = append(resp, 0xc0, 0x0c)             // pointer to QNAME
	resp = append(resp, 0x00, 0x01)             // A
	resp = append(resp, 0x00, 0x01)             // IN
	resp = append(resp, 0x00, 0x00, 0x00, 0x3c) // TTL 60
	resp = append(resp, 0x00, 0x04)             // RDLEN 4
	resp = append(resp, 93, 184, 216, 34)
	return resp
}

func rcode(resp []byte) int {
	if len(resp) < 4 {
		return -1
	}
	return int(resp[3] & 0x0f)
}

// fakeUpstream is a DNS-over-TCP server speaking over net.Pipe.
// handler is called per query; it returns the response bytes (nil to
// never answer) and may block to simulate a slow upstream.
type fakeUpstream struct {
	dials    atomic.Int32
	requests atomic.Int32
	handler  func(q []byte) []byte
}

func (f *fakeUpstream) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.dials.Add(1)
	client, server := net.Pipe()
	go f.serve(server)
	return client, nil
}

func (f *fakeUpstream) serve(c net.Conn) {
	defer c.Close()
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n <= 0 || n > 65535 {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		f.requests.Add(1)
		resp := f.handler(q)
		if resp == nil {
			// Never answer: block until the client gives up (deadline).
			time.Sleep(30 * time.Second)
			return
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

func newTestServer(upstreams []string, dial DialFunc) *Server {
	return &Server{
		Addr:      "127.0.0.1:0",
		Upstreams: upstreams,
		Dial:      dial,
		CacheSize: 1024,
		Log:       testLogger(),
		cache:     make(map[string]*entry),
		pending:   make(map[string]*pendingQuery),
		resolvers: make(map[string]*resolverState),
	}
}

func TestCoalescing(t *testing.T) {
	up := &fakeUpstream{handler: func(q []byte) []byte {
		time.Sleep(100 * time.Millisecond)
		return buildResponse(q)
	}}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	q := buildQuery(t, 0x1234, "example.com")
	const n = 20
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([][]byte, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = s.handle(q)
		}(i)
	}
	close(start)
	wg.Wait()
	if got := up.requests.Load(); got != 1 {
		t.Fatalf("duplicate queries: upstream requests = %d, want 1 (coalesced)", got)
	}
	for i, r := range results {
		if rcode(r) != 0 {
			t.Fatalf("result %d: rcode = %d, want 0", i, rcode(r))
		}
	}
}

func TestCoalescingDistinctTxIDs(t *testing.T) {
	// Two concurrent queries for the same question with different
	// Transaction IDs must each get their own ID back. Before the
	// fix, the waiter received the leader's response slice verbatim
	// (leader 0xAAAA, waiter 0xBBBB → waiter got 0xAAAA) and its stub
	// resolver dropped the reply.
	up := &fakeUpstream{handler: func(q []byte) []byte {
		time.Sleep(100 * time.Millisecond)
		return buildResponse(q)
	}}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	ids := []uint16{0xAAAA, 0xBBBB}
	results := make([][]byte, 2)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id uint16) {
			defer wg.Done()
			<-start
			results[i] = s.handle(buildQuery(t, id, "example.com"))
		}(i, id)
	}
	close(start)
	wg.Wait()
	if got := up.requests.Load(); got != 1 {
		t.Fatalf("upstream requests = %d, want 1 (coalesced)", got)
	}
	for i, r := range results {
		if rcode(r) != 0 {
			t.Fatalf("result %d: rcode = %d, want 0", i, rcode(r))
		}
		gotID := binary.BigEndian.Uint16(r[0:2])
		if gotID != ids[i] {
			t.Fatalf("result %d: TXID = 0x%04X, want 0x%04X (caller's own)", i, gotID, ids[i])
		}
	}
}

func TestCacheHitRewritesTxID(t *testing.T) {
	up := &fakeUpstream{handler: func(q []byte) []byte { return buildResponse(q) }}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	if r := s.handle(buildQuery(t, 0x1111, "example.com")); rcode(r) != 0 {
		t.Fatalf("first query: rcode = %d, want 0", rcode(r))
	}
	r := s.handle(buildQuery(t, 0x2222, "example.com"))
	if rcode(r) != 0 {
		t.Fatalf("second query: rcode = %d, want 0", rcode(r))
	}
	if got := binary.BigEndian.Uint16(r[0:2]); got != 0x2222 {
		t.Fatalf("cache hit: TXID = 0x%04X, want 0x2222", got)
	}
	if got := s.Stats().CacheHits; got != 1 {
		t.Fatalf("CacheHits = %d, want 1", got)
	}
}

func TestCacheKeyCaseInsensitive(t *testing.T) {
	// DNS names are case-insensitive: Example.COM and example.com
	// must share the cache entry (and coalescing). Only the key is
	// normalised — the response itself is untouched.
	up := &fakeUpstream{handler: func(q []byte) []byte { return buildResponse(q) }}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	if r := s.handle(buildQuery(t, 0x1111, "Example.COM")); rcode(r) != 0 {
		t.Fatalf("first query: rcode = %d, want 0", rcode(r))
	}
	if r := s.handle(buildQuery(t, 0x2222, "example.com")); rcode(r) != 0 {
		t.Fatalf("second query: rcode = %d, want 0", rcode(r))
	}
	if got := up.requests.Load(); got != 1 {
		t.Fatalf("upstream requests = %d, want 1 (second query served from cache)", got)
	}
	if got := s.Stats().CacheHits; got != 1 {
		t.Fatalf("CacheHits = %d, want 1", got)
	}
}

func TestCacheHitRestoresQNameCase(t *testing.T) {
	// Example.COM and example.com share one cache entry, but each
	// caller must get its own QNAME case back in the response: a
	// stub doing 0x20 case checks (or a binary comparison, as
	// systemd-resolved does) drops a reply whose QNAME case differs
	// from the query it sent. The cache itself keeps the upstream's
	// original bytes (the first caller's case).
	up := &fakeUpstream{handler: func(q []byte) []byte { return buildResponse(q) }}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	q1 := buildQuery(t, 0x1111, "Example.COM")
	r1 := s.handle(q1)
	if rcode(r1) != 0 {
		t.Fatalf("first query: rcode = %d, want 0", rcode(r1))
	}
	if !bytes.Equal(questionSection(t, r1), questionSection(t, q1)) {
		t.Fatalf("first response question section = %q, want %q (caller's own case)", questionSection(t, r1), questionSection(t, q1))
	}
	q2 := buildQuery(t, 0x2222, "example.com")
	r2 := s.handle(q2)
	if rcode(r2) != 0 {
		t.Fatalf("second query: rcode = %d, want 0", rcode(r2))
	}
	if got := up.requests.Load(); got != 1 {
		t.Fatalf("upstream requests = %d, want 1 (second query served from cache)", got)
	}
	if got := s.Stats().CacheHits; got != 1 {
		t.Fatalf("CacheHits = %d, want 1", got)
	}
	if !bytes.Equal(questionSection(t, r2), questionSection(t, q2)) {
		t.Fatalf("cache-hit response question section = %q, want %q (second caller's case, not the cached first caller's)", questionSection(t, r2), questionSection(t, q2))
	}
	// A third spelling hits the same entry and gets its own case too.
	q3 := buildQuery(t, 0x3333, "ExAmPle.CoM")
	r3 := s.handle(q3)
	if !bytes.Equal(questionSection(t, r3), questionSection(t, q3)) {
		t.Fatalf("third response question section = %q, want %q", questionSection(t, r3), questionSection(t, q3))
	}
	// The cached bytes still carry the upstream's original (first
	// caller's) case — only the returned copy is rewritten.
	_, key, _, err := parseQuestions(q1)
	if err != nil {
		t.Fatalf("parseQuestions: %v", err)
	}
	cached, ok := s.cacheGet(key)
	if !ok {
		t.Fatalf("cache entry missing for key")
	}
	if !bytes.Equal(questionSection(t, cached), questionSection(t, q1)) {
		t.Fatalf("cached response question section = %q, want %q (upstream original bytes)", questionSection(t, cached), questionSection(t, q1))
	}
}

func TestCoalescedWaitersRestoreQNameCase(t *testing.T) {
	// Concurrent queries for the same question in different casings
	// coalesce onto one upstream query, but each waiter must get its
	// own TXID and its own QNAME case back — not the leader's.
	up := &fakeUpstream{handler: func(q []byte) []byte {
		time.Sleep(100 * time.Millisecond)
		return buildResponse(q)
	}}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	names := []string{"Example.COM", "example.com", "eXaMpLe.CoM"}
	ids := []uint16{0xAAAA, 0xBBBB, 0xCCCC}
	results := make([][]byte, len(names))
	queries := make([][]byte, len(names))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, name := range names {
		queries[i] = buildQuery(t, ids[i], name)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = s.handle(queries[i])
		}(i)
	}
	close(start)
	wg.Wait()
	if got := up.requests.Load(); got != 1 {
		t.Fatalf("upstream requests = %d, want 1 (coalesced)", got)
	}
	for i, r := range results {
		if rcode(r) != 0 {
			t.Fatalf("result %d: rcode = %d, want 0", i, rcode(r))
		}
		if gotID := binary.BigEndian.Uint16(r[0:2]); gotID != ids[i] {
			t.Fatalf("result %d: TXID = 0x%04X, want 0x%04X (caller's own)", i, gotID, ids[i])
		}
		if !bytes.Equal(questionSection(t, r), questionSection(t, queries[i])) {
			t.Fatalf("result %d: question section = %q, want %q (waiter's own case, not the leader's)", i, questionSection(t, r), questionSection(t, queries[i]))
		}
	}
}

func TestQType65UnaffectedByCaseFolding(t *testing.T) {
	// The cache key folds only QNAME label bytes: QTYPE 65 (HTTPS,
	// 0x0041) must not be lowercased into 0x0061. HTTPS queries in
	// different casings must share one cache entry, and both
	// responses must still carry QTYPE 65 with the caller's own case.
	up := &fakeUpstream{handler: func(q []byte) []byte { return buildResponse(q) }}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	q1 := buildQueryType(t, 0x1111, "Example.COM", 65)
	r1 := s.handle(q1)
	if rcode(r1) != 0 {
		t.Fatalf("first query: rcode = %d, want 0", rcode(r1))
	}
	q2 := buildQueryType(t, 0x2222, "example.com", 65)
	r2 := s.handle(q2)
	if rcode(r2) != 0 {
		t.Fatalf("second query: rcode = %d, want 0", rcode(r2))
	}
	if got := up.requests.Load(); got != 1 {
		t.Fatalf("upstream requests = %d, want 1 (HTTPS queries share the cache entry)", got)
	}
	if got := s.Stats().CacheHits; got != 1 {
		t.Fatalf("CacheHits = %d, want 1", got)
	}
	for i, r := range [][]byte{r1, r2} {
		qs := questionSection(t, r)
		if got := binary.BigEndian.Uint16(qs[len(qs)-4:]); got != 65 {
			t.Fatalf("response %d: QTYPE = %d, want 65 (HTTPS must survive case folding)", i, got)
		}
	}
	if !bytes.Equal(questionSection(t, r1), questionSection(t, q1)) {
		t.Fatalf("first response question section = %q, want %q", questionSection(t, r1), questionSection(t, q1))
	}
	if !bytes.Equal(questionSection(t, r2), questionSection(t, q2)) {
		t.Fatalf("cache-hit response question section = %q, want %q (second caller's case)", questionSection(t, r2), questionSection(t, q2))
	}
}

// killableUpstream is a fake upstream whose server-side connections
// the test can close, simulating a middlebox killing idle pooled
// TCP connections on a lossy path.
type killableUpstream struct {
	mu       sync.Mutex
	servers  []net.Conn
	dials    atomic.Int32
	requests atomic.Int32
}

func (f *killableUpstream) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.dials.Add(1)
	client, server := net.Pipe()
	f.mu.Lock()
	f.servers = append(f.servers, server)
	f.mu.Unlock()
	go f.serve(server)
	return client, nil
}

func (f *killableUpstream) serve(c net.Conn) {
	defer c.Close()
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n <= 0 || n > 65535 {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		f.requests.Add(1)
		resp := buildResponse(q)
		binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
		if _, err := c.Write(hdr[:]); err != nil {
			return
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

func (f *killableUpstream) killAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.servers {
		c.Close()
	}
	f.servers = nil
}

func TestStalePooledConnRetriesOnce(t *testing.T) {
	// Query 1 succeeds on a pooled connection; the test then kills
	// that connection server-side (idle-kill on a lossy path).
	// Query 2 must succeed via exactly one retry on a fresh
	// connection — no SERVFAIL, no rest recorded for the upstream.
	up := &killableUpstream{}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	if r := s.handle(buildQuery(t, 0x0001, "stale1.example.com")); rcode(r) != 0 {
		t.Fatalf("query 1: rcode = %d, want 0", rcode(r))
	}
	up.killAll()
	start := time.Now()
	r := s.handle(buildQuery(t, 0x0002, "stale2.example.com"))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("query 2 took %v, want < 2s (one fast retry, not a 5s deadline)", elapsed)
	}
	if rcode(r) != 0 {
		t.Fatalf("query 2: rcode = %d, want 0 (retry on fresh connection)", rcode(r))
	}
	if got := up.dials.Load(); got != 2 {
		t.Fatalf("dials = %d, want 2 (original + one retry dial)", got)
	}
	if got := up.requests.Load(); got != 2 {
		t.Fatalf("upstream requests = %d, want 2 (query 1 + retried query 2)", got)
	}
	st := s.Stats()
	if st.UpstreamFailures != 0 {
		t.Fatalf("UpstreamFailures = %d, want 0 (stale EOF must not count against health)", st.UpstreamFailures)
	}
	if st.ServFail != 0 {
		t.Fatalf("ServFail = %d, want 0", st.ServFail)
	}
}

func TestIdlePooledConnNotReused(t *testing.T) {
	// A pooled connection idle past pooledConnIdleTimeout must be
	// closed at hand-out time, not reused: the next query dials
	// fresh. lastUsed is wound back directly (white-box) instead of
	// waiting out the 15s timeout.
	up := &fakeUpstream{handler: func(q []byte) []byte { return buildResponse(q) }}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	if r := s.handle(buildQuery(t, 0x0001, "idle1.example.com")); rcode(r) != 0 {
		t.Fatalf("query 1: rcode = %d, want 0", rcode(r))
	}
	rs := s.resolverState("1.1.1.1:53")
	rs.mu.Lock()
	for _, pc := range rs.conns {
		pc.lastUsed = time.Now().Add(-(pooledConnIdleTimeout + time.Second))
	}
	rs.mu.Unlock()
	if r := s.handle(buildQuery(t, 0x0002, "idle2.example.com")); rcode(r) != 0 {
		t.Fatalf("query 2: rcode = %d, want 0", rcode(r))
	}
	if got := up.dials.Load(); got != 2 {
		t.Fatalf("dials = %d, want 2 (idle connection closed, fresh dial)", got)
	}
}

func TestFreshConnEOFCountsAgainstHealth(t *testing.T) {
	// EOF on a FRESH connection (used == 0) is a genuine upstream
	// failure: no retry, and it counts toward resting the upstream.
	dials := atomic.Int32{}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		client, server := net.Pipe()
		server.Close() // EOF immediately, no answer
		return client, nil
	}
	s := newTestServer([]string{"1.1.1.1:53"}, dial)
	for i := 0; i < resolverFailStreak; i++ {
		q := buildQuery(t, 0x1234, fmt.Sprintf("fresh%d.example.com", i))
		if r := s.handle(q); rcode(r) != 2 {
			t.Fatalf("attempt %d: rcode = %d, want 2 (SERVFAIL)", i, rcode(r))
		}
	}
	if got := s.Stats().UpstreamFailures; got != resolverFailStreak {
		t.Fatalf("UpstreamFailures = %d, want %d", got, resolverFailStreak)
	}
	if got := dials.Load(); got != resolverFailStreak {
		t.Fatalf("dials = %d, want %d (no retry on fresh-conn EOF)", got, resolverFailStreak)
	}
	// Next query must not dial at all: the upstream is resting.
	if r := s.handle(buildQuery(t, 0x1234, "fresh-rest.example.com")); rcode(r) != 2 {
		t.Fatalf("resting query: rcode = %d, want 2", rcode(r))
	}
	if got := dials.Load(); got != resolverFailStreak {
		t.Fatalf("dials after rest = %d, want %d (no new dial)", got, resolverFailStreak)
	}
}

func TestWaiterCap(t *testing.T) {
	up := &fakeUpstream{handler: func(q []byte) []byte {
		time.Sleep(200 * time.Millisecond)
		return buildResponse(q)
	}}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	q := buildQuery(t, 0x1234, "example.com")
	const n = 40 // 1 leader + 32 waiters max; the rest get SERVFAIL at once
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([][]byte, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = s.handle(q)
		}(i)
	}
	close(start)
	wg.Wait()
	if got := up.requests.Load(); got != 1 {
		t.Fatalf("upstream requests = %d, want 1", got)
	}
	ok, fail := 0, 0
	for _, r := range results {
		if rcode(r) == 0 {
			ok++
		} else if rcode(r) == 2 {
			fail++
		}
	}
	if ok != 1+maxWaiters {
		t.Fatalf("successful = %d, want %d (1 leader + %d waiters)", ok, 1+maxWaiters, maxWaiters)
	}
	if fail == 0 {
		t.Fatalf("expected some SERVFAIL answers over the waiter cap, got none")
	}
}

func TestSingleDeadline(t *testing.T) {
	// Upstream never answers: one query must SERVFAIL in ~5s, not
	// 10s+ (the old per-attempt timeouts across two upstreams).
	up := &fakeUpstream{handler: func(q []byte) []byte { return nil }}
	s := newTestServer([]string{"1.1.1.1:53", "8.8.8.8:53"}, up.Dial)
	q := buildQuery(t, 0x1234, "example.com")
	start := time.Now()
	resp := s.handle(q)
	elapsed := time.Since(start)
	if rcode(resp) != 2 {
		t.Fatalf("rcode = %d, want 2 (SERVFAIL)", rcode(resp))
	}
	if elapsed < 4*time.Second || elapsed > 7*time.Second {
		t.Fatalf("dead upstream answered in %v, want ~5s (single deadline)", elapsed)
	}
	if got := s.Stats().Timeouts; got == 0 {
		t.Fatalf("Timeouts counter = 0, want > 0")
	}
}

func TestDialRespectsDeadline(t *testing.T) {
	// A Dial that blocks (SOCKS handshake to a blackholed upstream)
	// must not stretch the query past its single 5s deadline.
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case <-time.After(30 * time.Second):
			return nil, fmt.Errorf("too slow")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s := newTestServer([]string{"192.0.2.1:53"}, dial)
	q := buildQuery(t, 0x1234, "example.com")
	start := time.Now()
	resp := s.handle(q)
	elapsed := time.Since(start)
	if rcode(resp) != 2 {
		t.Fatalf("rcode = %d, want 2 (SERVFAIL)", rcode(resp))
	}
	if elapsed < 4*time.Second || elapsed > 7*time.Second {
		t.Fatalf("blocking dial answered in %v, want ~5s", elapsed)
	}
}

func TestDialRefusedFastSERVFAIL(t *testing.T) {
	// A refused dial never reaches the upstream: the client still
	// gets a fast SERVFAIL, but the failure must not count against
	// resolver health (see TestDialRefusedDoesNotRestResolver).
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, fmt.Errorf("connection refused")
	}
	s := newTestServer([]string{"1.1.1.1:53", "8.8.8.8:53"}, dial)
	q := buildQuery(t, 0x1234, "example.com")
	start := time.Now()
	resp := s.handle(q)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("dead upstream took %v, want < 2s", elapsed)
	}
	if rcode(resp) != 2 {
		t.Fatalf("rcode = %d, want 2 (SERVFAIL)", rcode(resp))
	}
	if got := s.Stats().UpstreamFailures; got != 0 {
		t.Fatalf("UpstreamFailures = %d, want 0 (dial errors never reach the upstream)", got)
	}
}

func TestFloodUniqueQueries(t *testing.T) {
	// 300 distinct questions against a never-answering upstream: every
	// client must get SERVFAIL (at once over a cap, or at the 5s
	// deadline) and the forwarder must not wedge.
	up := &fakeUpstream{handler: func(q []byte) []byte { return nil }}
	s := newTestServer([]string{"1.1.1.1:53", "8.8.8.8:53"}, up.Dial)
	const n = 300
	var wg sync.WaitGroup
	results := make([][]byte, n)
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q := buildQuery(t, uint16(i), fmt.Sprintf("n%d.example.com", i))
			results[i] = s.handle(q)
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)
	for i, r := range results {
		if rcode(r) != 2 {
			t.Fatalf("result %d: rcode = %d, want 2 (SERVFAIL)", i, rcode(r))
		}
	}
	if elapsed > 8*time.Second {
		t.Fatalf("flood took %v, want < 8s", elapsed)
	}
	if got := s.Stats().Outstanding; got != 0 {
		t.Fatalf("Outstanding = %d after flood, want 0", got)
	}
}

func TestConnReuseAndRotation(t *testing.T) {
	up := &fakeUpstream{handler: func(q []byte) []byte { return buildResponse(q) }}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	for i := 0; i < 2; i++ {
		q := buildQuery(t, uint16(i), fmt.Sprintf("reuse%d.example.com", i))
		if r := s.handle(q); rcode(r) != 0 {
			t.Fatalf("query %d: rcode = %d, want 0", i, rcode(r))
		}
	}
	if got := up.dials.Load(); got != 1 {
		t.Fatalf("dials after 2 queries = %d, want 1 (connection reused)", got)
	}
	for i := 2; i < maxQueriesPerConn+2; i++ {
		q := buildQuery(t, uint16(i), fmt.Sprintf("reuse%d.example.com", i))
		if r := s.handle(q); rcode(r) != 0 {
			t.Fatalf("query %d: rcode = %d, want 0", i, rcode(r))
		}
	}
	if got := up.dials.Load(); got != 2 {
		t.Fatalf("dials after %d queries = %d, want 2 (rotated after %d)", maxQueriesPerConn+2, got, maxQueriesPerConn)
	}
}

// closingUpstream accepts the TCP connection, reads one query, then
// closes without answering: the client sees EOF on an established
// connection — a genuine upstream failure (unlike a refused dial,
// which never reaches the upstream).
type closingUpstream struct {
	dials atomic.Int32
}

func (f *closingUpstream) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.dials.Add(1)
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(server, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n <= 0 || n > 65535 {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(server, q); err != nil {
			return
		}
		// Close without answering.
	}()
	return client, nil
}

func TestResolverRestsAfterFailures(t *testing.T) {
	// A genuine upstream failure — EOF on an established connection
	// — still rests the upstream after resolverFailStreak in a row.
	// (A refused dial does not: see
	// TestDialRefusedDoesNotRestResolver. The old version of this
	// test used a refused dial and asserted a rest; that was the
	// bug — a dead tunnel is not a dead resolver.)
	up := &closingUpstream{}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	q := buildQuery(t, 0x1234, "example.com")
	for i := 0; i < resolverFailStreak; i++ {
		// Distinct questions: identical ones would coalesce, and the
		// cache is empty, so vary the id... note the cache key is the
		// question section only (id excluded), so vary the name.
		qq := buildQuery(t, 0x1234, fmt.Sprintf("fail%d.example.com", i))
		if r := s.handle(qq); rcode(r) != 2 {
			t.Fatalf("attempt %d: rcode = %d, want 2", i, rcode(r))
		}
	}
	if got := up.dials.Load(); got != resolverFailStreak {
		t.Fatalf("dials = %d, want %d", got, resolverFailStreak)
	}
	if got := s.Stats().UpstreamFailures; got != resolverFailStreak {
		t.Fatalf("UpstreamFailures = %d, want %d (genuine failures count)", got, resolverFailStreak)
	}
	// Next query must not dial at all: the upstream is resting.
	start := time.Now()
	resp := s.handle(q)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("resting upstream query took %v, want < 1s", elapsed)
	}
	if rcode(resp) != 2 {
		t.Fatalf("rcode = %d, want 2 (SERVFAIL)", rcode(resp))
	}
	if got := up.dials.Load(); got != resolverFailStreak {
		t.Fatalf("dials after rest = %d, want %d (no new dial)", got, resolverFailStreak)
	}
}

// TestExchangeShortResponseLength covers the upstream TCP short-packet
// fix (Sprint A, A1): a DNS message is at least 12 bytes (the header),
// so exchange must reject length prefixes 0..11 with
// errBadResponseLength instead of handing a short packet to handle,
// where rewriting the Transaction ID would index out of range and
// panic the UDP goroutine / TUN ResolvePacket caller. 12 bytes is the
// boundary: a header-only message is accepted.
func TestExchangeShortResponseLength(t *testing.T) {
	cases := []struct {
		n       int
		wantErr bool
	}{
		{0, true},
		{1, true},
		{11, true},
		{12, false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("len=%d", tc.n), func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go func() {
				defer server.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(server, hdr[:]); err != nil {
					return
				}
				qlen := int(binary.BigEndian.Uint16(hdr[:]))
				if _, err := io.ReadFull(server, make([]byte, qlen)); err != nil {
					return
				}
				binary.BigEndian.PutUint16(hdr[:], uint16(tc.n))
				if _, err := server.Write(hdr[:]); err != nil {
					return
				}
				if tc.n > 0 {
					_, _ = server.Write(make([]byte, tc.n))
				}
			}()
			s := newTestServer(nil, nil)
			pc := &pooledConn{conn: client}
			q := buildQuery(t, 0x1234, "example.com")
			resp, err := s.exchange(context.Background(), pc, q)
			if tc.wantErr {
				if !errors.Is(err, errBadResponseLength) {
					t.Fatalf("exchange: err = %v, want errBadResponseLength", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("exchange: err = %v, want nil (12-byte response)", err)
			}
			if len(resp) != 12 {
				t.Fatalf("len(resp) = %d, want 12", len(resp))
			}
		})
	}
}

// TestHandleShortUpstreamResponseServFail is the end-to-end half of the
// short-packet fix: a malicious or broken upstream answering 1 or 11
// bytes must yield SERVFAIL, never a panic. Before the fix the 1-byte
// answer panicked in handle while rewriting the Transaction ID
// (out[0], out[1] = pkt[0], pkt[1]).
func TestHandleShortUpstreamResponseServFail(t *testing.T) {
	for _, n := range []int{1, 11} {
		t.Run(fmt.Sprintf("len=%d", n), func(t *testing.T) {
			up := &fakeUpstream{handler: func(q []byte) []byte {
				return make([]byte, n)
			}}
			s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
			resp := s.handle(buildQuery(t, 0x1234, fmt.Sprintf("short%d.example.com", n)))
			if rcode(resp) != 2 {
				t.Fatalf("rcode = %d, want 2 (SERVFAIL)", rcode(resp))
			}
			if got := s.Stats().UpstreamFailures; got != 0 {
				t.Fatalf("UpstreamFailures = %d, want 0 (malformed reply is not a health failure)", got)
			}
			if got := s.Stats().ServFail; got != 1 {
				t.Fatalf("ServFail = %d, want 1", got)
			}
		})
	}
}

// TestHandleTwelveByteUpstreamResponse is the end-to-end boundary: a
// 12-byte (header-only) upstream answer is accepted, not SERVFAIL.
func TestHandleTwelveByteUpstreamResponse(t *testing.T) {
	up := &fakeUpstream{handler: func(q []byte) []byte {
		resp := make([]byte, 12)
		copy(resp, q[:12])
		resp[2] = 0x81 // QR=1
		resp[3] = 0x80 // RA=1, RCODE=0
		return resp
	}}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	resp := s.handle(buildQuery(t, 0x1234, "twelve.example.com"))
	if rcode(resp) != 0 {
		t.Fatalf("rcode = %d, want 0 (12-byte header-only answer accepted)", rcode(resp))
	}
	if len(resp) != 12 {
		t.Fatalf("len(resp) = %d, want 12", len(resp))
	}
}

func TestDialRefusedDoesNotRestResolver(t *testing.T) {
	// SOCKS down (connection refused on 127.0.0.1, or "no SSH
	// tunnels"): every dial fails before reaching any upstream.
	// Before the fix, resolverFailStreak queries were enough to rest
	// both upstreams (resolverFailStreak failures each), so DNS
	// stayed blackholed for 30s after the tunnel recovered. Dial
	// errors never count against resolver health now: no rest, and
	// the first query after the tunnel recovers succeeds at once.
	for _, dialErr := range []string{"connection refused", "no SSH tunnels"} {
		t.Run(dialErr, func(t *testing.T) {
			up := &fakeUpstream{handler: func(q []byte) []byte { return buildResponse(q) }}
			var down atomic.Bool
			down.Store(true)
			var attempts atomic.Int32
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				attempts.Add(1)
				if down.Load() {
					return nil, fmt.Errorf("%s", dialErr)
				}
				return up.Dial(ctx, network, address)
			}
			s := newTestServer([]string{"1.1.1.1:53", "8.8.8.8:53"}, dial)
			// resolverFailStreak queries while the tunnel is down:
			// each tries both upstreams, so each upstream sees
			// resolverFailStreak dial failures — exactly the
			// pre-fix rest trigger.
			for i := 0; i < resolverFailStreak; i++ {
				q := buildQuery(t, 0x1234, fmt.Sprintf("down%d.example.com", i))
				if r := s.handle(q); rcode(r) != 2 {
					t.Fatalf("down query %d: rcode = %d, want 2 (SERVFAIL)", i, rcode(r))
				}
			}
			if got := attempts.Load(); got != resolverFailStreak*2 {
				t.Fatalf("dial attempts while down = %d, want %d (both upstreams tried per query)", got, resolverFailStreak*2)
			}
			if got := s.Stats().UpstreamFailures; got != 0 {
				t.Fatalf("UpstreamFailures = %d, want 0 (dial errors never count)", got)
			}
			for _, u := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
				if s.resolverResting(u) {
					t.Fatalf("upstream %s is resting after dial failures, want it live", u)
				}
			}
			// Tunnel recovers: the next query must succeed at once —
			// no 30s blackhole — and must dial (not skip a resting
			// upstream).
			down.Store(false)
			start := time.Now()
			if r := s.handle(buildQuery(t, 0x1234, "recovered.example.com")); rcode(r) != 0 {
				t.Fatalf("recovered query: rcode = %d, want 0", rcode(r))
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("recovered query took %v, want < 2s (no rest to wait out)", elapsed)
			}
			if got := attempts.Load(); got != resolverFailStreak*2+1 {
				t.Fatalf("dial attempts after recovery = %d, want %d (recovery query dialed)", got, resolverFailStreak*2+1)
			}
		})
	}
}

func TestSlowDialDoesNotRestResolver(t *testing.T) {
	// A dial that blocks until the query deadline (SOCKS handshake
	// to a slow tunnel) is a dial-phase timeout, not an upstream
	// timeout: it must be reported as failDialTimedOut and must not
	// count against resolver health. queryUpstream is called
	// directly with a short deadline so the test stays fast (handle
	// would impose the 5s per-query deadline).
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case <-time.After(30 * time.Second):
			return nil, fmt.Errorf("too slow")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s := newTestServer([]string{"1.1.1.1:53"}, dial)
	q := buildQuery(t, 0x1234, "slow.example.com")
	for i := 0; i < resolverFailStreak; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err, class := s.queryUpstream(ctx, q)
		cancel()
		if err == nil {
			t.Fatalf("attempt %d: unexpected success", i)
		}
		if class != failDialTimedOut {
			t.Fatalf("attempt %d: class = %q, want %q (dial-phase timeout)", i, class, failDialTimedOut)
		}
	}
	if got := s.Stats().UpstreamFailures; got != 0 {
		t.Fatalf("UpstreamFailures = %d, want 0 (dial-phase timeouts never count)", got)
	}
	if s.resolverResting("1.1.1.1:53") {
		t.Fatalf("upstream is resting after dial-phase timeouts, want it live")
	}
}

func TestTruncateCutsOnRRBoundary(t *testing.T) {
	// A 40-record A answer (669 bytes) must truncate to whole RRs
	// only: header + question (29 bytes) + 30 RRs of 16 bytes =
	// 509 bytes, ANCOUNT=30, TC=1. Before the fix, truncate cut at
	// byte 512 — mid-RR — producing a message no stub could parse.
	q := buildQuery(t, 0x1234, "example.com")
	resp := buildLongResponse(q, 40)
	if len(resp) <= 512 {
		t.Fatalf("test setup: len(resp) = %d, want > 512", len(resp))
	}
	out := truncate(resp, 0)
	if len(out) > 512 {
		t.Fatalf("len(out) = %d, want <= 512", len(out))
	}
	if out[2]&0x02 == 0 {
		t.Fatalf("TC bit not set on truncated response")
	}
	if got := binary.BigEndian.Uint16(out[6:8]); got != 30 {
		t.Fatalf("ANCOUNT = %d, want 30 (whole RRs that fit in 512)", got)
	}
	if got := binary.BigEndian.Uint16(out[8:10]); got != 0 {
		t.Fatalf("NSCOUNT = %d, want 0", got)
	}
	if got := binary.BigEndian.Uint16(out[10:12]); got != 0 {
		t.Fatalf("ARCOUNT = %d, want 0", got)
	}
	// The question section is untouched.
	qEnd, _, _, err := parseQuestions(out)
	if err != nil {
		t.Fatalf("parseQuestions(truncated): %v (truncated message is not parseable)", err)
	}
	if !bytes.Equal(out[12:qEnd], resp[12:qEnd]) {
		t.Fatalf("truncated question section differs from the original")
	}
	// Walking the kept RRs must end exactly at the end of the
	// message: no partial RR survives.
	off := qEnd
	for i := 0; i < 30; i++ {
		var err error
		off, err = skipRR(out, off)
		if err != nil {
			t.Fatalf("skipRR %d: %v (kept RR %d is truncated)", i, err, i)
		}
	}
	if off != len(out) {
		t.Fatalf("RR walk ended at %d, want %d (message end)", off, len(out))
	}
}

func TestTruncateRespectsEDNSLimit(t *testing.T) {
	// A client advertising 600 bytes gets 35 whole RRs (29 + 35*16
	// = 589), and a client advertising 4096 gets the whole answer.
	q := buildQuery(t, 0x1234, "example.com")
	resp := buildLongResponse(q, 40)
	out := truncate(resp, 600)
	if len(out) != 589 {
		t.Fatalf("len(out) = %d, want 589 (29 + 35*16)", len(out))
	}
	if got := binary.BigEndian.Uint16(out[6:8]); got != 35 {
		t.Fatalf("ANCOUNT = %d, want 35", got)
	}
	if out[2]&0x02 == 0 {
		t.Fatalf("TC bit not set on truncated response")
	}
	if whole := truncate(resp, 4096); !bytes.Equal(whole, resp) {
		t.Fatalf("EDNS 4096 response was truncated, want the whole answer")
	}
}

func TestTruncateQuestionTooLongFallback(t *testing.T) {
	// A question section larger than the limit cannot be trimmed by
	// dropping RRs: the fallback is header + question with TC=1 and
	// all counts zeroed — still a well-formed reply the client can
	// retry over TCP. Two questions with 63-byte labels give qEnd =
	// 534 > 512.
	q := buildTwoLongQuestions(t, 0x1234)
	resp := make([]byte, len(q))
	copy(resp, q)
	resp[2] = 0x81
	resp[3] = 0x80
	resp[6], resp[7] = 0x00, 0x01 // ANCOUNT=1
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34)
	out := truncate(resp, 0)
	if len(out) != 534 {
		t.Fatalf("len(out) = %d, want 534 (header + question only)", len(out))
	}
	if out[2]&0x02 == 0 {
		t.Fatalf("TC bit not set on question-too-long fallback")
	}
	for i, name := range []string{"ANCOUNT", "NSCOUNT", "ARCOUNT"} {
		if got := binary.BigEndian.Uint16(out[6+i*2 : 8+i*2]); got != 0 {
			t.Fatalf("%s = %d, want 0", name, got)
		}
	}
	want := make([]byte, 534)
	copy(want, resp[:534])
	want[2] |= 0x02
	want[6], want[7] = 0, 0
	want[8], want[9] = 0, 0
	want[10], want[11] = 0, 0
	if !bytes.Equal(out, want) {
		t.Fatalf("fallback is not header + question verbatim")
	}
}

// buildLongResponse builds an A answer with n identical records
// (93.184.216.34, TTL 60) for q. Each record is 16 bytes on the wire
// (compression pointer + type/class/TTL/rdlen + 4-byte rdata).
func buildLongResponse(q []byte, n int) []byte {
	resp := buildResponse(q) // 1 RR, ANCOUNT=1
	rr := resp[len(q):]
	for i := 1; i < n; i++ {
		resp = append(resp, rr...)
	}
	resp[6], resp[7] = byte(n>>8), byte(n)
	return resp
}

// buildTwoLongQuestions builds a query with QDCOUNT=2 whose question
// section is 534 bytes: two questions, each with four 63-byte labels
// (257-byte name + 4-byte type/class = 261 bytes per question).
func buildTwoLongQuestions(t *testing.T, id uint16) []byte {
	t.Helper()
	var pkt []byte
	pkt = append(pkt, byte(id>>8), byte(id))
	pkt = append(pkt, 0x01, 0x00) // RD
	pkt = append(pkt, 0x00, 0x02) // QDCOUNT=2
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for qi := 0; qi < 2; qi++ {
		for li := 0; li < 4; li++ {
			pkt = append(pkt, 63)
			for i := 0; i < 63; i++ {
				pkt = append(pkt, 'a'+byte(qi))
			}
		}
		pkt = append(pkt, 0x00)
		pkt = append(pkt, 0x00, 0x01, 0x00, 0x01) // A IN
	}
	return pkt
}

func TestTCPQuery(t *testing.T) {
	// TCP/53 on dns.listen: a query over TCP gets the full answer
	// (40 RRs, 669 bytes) with TC clear — no UDP truncation on the
	// TCP path — and a second query on the same connection works.
	// The same server still truncates over UDP (TC=1, <= 512).
	up := &fakeUpstream{handler: func(q []byte) []byte { return buildLongResponse(q, 40) }}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer s.Stop()

	conn, err := net.Dial("tcp", s.tcpListener.Addr().String())
	if err != nil {
		t.Fatalf("TCP dial to dns.listen: %v (no TCP/53 listener?)", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	queryTCP := func(id uint16, name string) []byte {
		t.Helper()
		q := buildQuery(t, id, name)
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(q)))
		if _, err := conn.Write(hdr[:]); err != nil {
			t.Fatalf("TCP write length: %v", err)
		}
		if _, err := conn.Write(q); err != nil {
			t.Fatalf("TCP write query: %v", err)
		}
		// The response is framed the same way: 2-byte length
		// prefix, then the message.
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			t.Fatalf("TCP read length: %v", err)
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		resp := make([]byte, n)
		if _, err := io.ReadFull(conn, resp); err != nil {
			t.Fatalf("TCP read response: %v", err)
		}
		return resp
	}
	resp := queryTCP(0x4321, "example.com")
	if len(resp) != len(buildLongResponse(buildQuery(t, 0x4321, "example.com"), 40)) {
		t.Fatalf("TCP response len = %d, want the full 669-byte answer (no UDP truncation)", len(resp))
	}
	if resp[2]&0x02 != 0 {
		t.Fatalf("TC bit set on TCP response, want it clear")
	}
	if rcode(resp) != 0 {
		t.Fatalf("TCP rcode = %d, want 0", rcode(resp))
	}
	if got := binary.BigEndian.Uint16(resp[0:2]); got != 0x4321 {
		t.Fatalf("TCP TXID = 0x%04X, want 0x4321", got)
	}
	if got := binary.BigEndian.Uint16(resp[6:8]); got != 40 {
		t.Fatalf("TCP ANCOUNT = %d, want 40 (whole answer)", got)
	}
	// A second query on the same connection: TCP is not one-shot.
	resp2 := queryTCP(0x4322, "example.org")
	if rcode(resp2) != 0 {
		t.Fatalf("second TCP query: rcode = %d, want 0", rcode(resp2))
	}
	if got := binary.BigEndian.Uint16(resp2[0:2]); got != 0x4322 {
		t.Fatalf("second TCP query: TXID = 0x%04X, want 0x4322", got)
	}

	// UDP on the same server still truncates the same answer. This
	// is checked through handle directly (the exact bytes loop()
	// would WriteToUDP): a UDP socket round-trip cannot run in this
	// sandbox — loopback UDP replies are dropped by the environment
	// (verified with a raw ListenPacket/Dial program, and the same
	// failure reproduces on the pristine base commit), while TCP
	// loopback above works.
	q := buildQuery(t, 0x5555, "example.com")
	uresp := s.handle(q)
	if len(uresp) > 512 {
		t.Fatalf("UDP response len = %d, want <= 512", len(uresp))
	}
	if uresp[2]&0x02 == 0 {
		t.Fatalf("TC bit not set on truncated UDP response")
	}
	if got := binary.BigEndian.Uint16(uresp[6:8]); got != 30 {
		t.Fatalf("UDP ANCOUNT = %d, want 30 (whole RRs that fit in 512)", got)
	}
}

func TestLRUEviction(t *testing.T) {
	// container/list LRU: touching an entry makes it most recently
	// used, so the next eviction takes the least recently used key
	// — not the oldest inserted (FIFO would evict k0 here).
	s := newTestServer(nil, nil)
	s.CacheSize = 3
	keys := make([]string, 5)
	for i := 0; i < 5; i++ {
		q := buildQuery(t, 0x1234, fmt.Sprintf("lru%d.example.com", i))
		_, key, _, err := parseQuestions(q)
		if err != nil {
			t.Fatalf("parseQuestions: %v", err)
		}
		keys[i] = key
	}
	for i := 0; i < 3; i++ {
		s.cachePut(keys[i], []byte{byte(i)}, time.Minute)
	}
	// Touch k0: it becomes most recently used.
	if _, ok := s.cacheGet(keys[0]); !ok {
		t.Fatalf("k0 missing after put")
	}
	// Adding k3 must evict k1 (least recently used), not k0.
	s.cachePut(keys[3], []byte{3}, time.Minute)
	if _, ok := s.cacheGet(keys[1]); ok {
		t.Fatalf("k1 still cached, want it evicted as least recently used")
	}
	for _, i := range []int{0, 2, 3} {
		if _, ok := s.cacheGet(keys[i]); !ok {
			t.Fatalf("k%d evicted, want it retained", i)
		}
	}
	// Refreshing k2 in place moves it to the back: the next
	// eviction must take k0, not k2.
	s.cachePut(keys[2], []byte{22}, time.Minute)
	s.cachePut(keys[4], []byte{4}, time.Minute)
	if _, ok := s.cacheGet(keys[0]); ok {
		t.Fatalf("k0 still cached, want it evicted as least recently used after k2 refresh")
	}
	if _, ok := s.cacheGet(keys[2]); !ok {
		t.Fatalf("k2 evicted, want it retained after refresh")
	}
	if _, ok := s.cacheGet(keys[4]); !ok {
		t.Fatalf("k4 missing after put")
	}
}

func TestExpiredCacheDeleteDoesNotDropFreshEntry(t *testing.T) {
	// Grok 10: cacheGet's expired-entry cleanup deleted by key
	// without checking the map still held that entry. If a cachePut
	// refreshed the key in between, the fresh entry was deleted
	// (and the eviction order lost the key, so a later put that saw
	// "exists" never re-queued it). Race the two paths and require
	// the fresh entry to survive every iteration.
	s := newTestServer(nil, nil)
	s.CacheSize = 16
	q := buildQuery(t, 0x1234, "race.example.com")
	_, key, _, err := parseQuestions(q)
	if err != nil {
		t.Fatalf("parseQuestions: %v", err)
	}
	for i := 0; i < 500; i++ {
		s.cachePut(key, []byte{1}, time.Millisecond)
		time.Sleep(2 * time.Millisecond) // let it expire
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			s.cacheGet(key) // expired-entry cleanup path
		}()
		go func() {
			defer wg.Done()
			<-start
			s.cachePut(key, []byte{2}, time.Minute) // fresh entry
		}()
		close(start)
		wg.Wait()
		if _, ok := s.cacheGet(key); !ok {
			t.Fatalf("iteration %d: fresh entry deleted by expired-entry cleanup", i)
		}
	}
}

func TestGenuineUpstreamTimeoutRestsResolver(t *testing.T) {
	// A genuine upstream timeout — connection established, resolver
	// never answers — must still rest the upstream after
	// resolverFailStreak in a row: the circuit breaker is preserved
	// for real upstream faults. queryUpstream is called directly
	// with a short deadline so the test stays fast (handle would
	// impose the 5s per-query deadline).
	up := &fakeUpstream{handler: func(q []byte) []byte { return nil }}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	q := buildQuery(t, 0x1234, "slow-upstream.example.com")
	for i := 0; i < resolverFailStreak; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err, class := s.queryUpstream(ctx, q)
		cancel()
		if err == nil {
			t.Fatalf("attempt %d: unexpected success", i)
		}
		if class != failTimedOut {
			t.Fatalf("attempt %d: class = %q, want %q (established-connection timeout)", i, class, failTimedOut)
		}
	}
	if got := s.Stats().UpstreamFailures; got != resolverFailStreak {
		t.Fatalf("UpstreamFailures = %d, want %d", got, resolverFailStreak)
	}
	if !s.resolverResting("1.1.1.1:53") {
		t.Fatalf("upstream is not resting after %d genuine timeouts, want it resting", resolverFailStreak)
	}
	// While resting, a query must not dial at all: fast SERVFAIL.
	dialsBefore := up.dials.Load()
	start := time.Now()
	if r := s.handle(q); rcode(r) != 2 {
		t.Fatalf("resting query: rcode = %d, want 2 (SERVFAIL)", rcode(r))
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("resting query took %v, want < 1s", elapsed)
	}
	if got := up.dials.Load(); got != dialsBefore {
		t.Fatalf("dials after rest = %d, want %d (no new dial)", got, dialsBefore)
	}
}

// --- Grok 8 / Grok 9 (Sprint C, C3): DNS connection-pool slot fixes ---

// trackConn is a net.Conn wrapper that records Close, so tests can
// tell whether a dialed connection was closed (fd reclaimed) or
// leaked.
type trackConn struct {
	net.Conn
	closed  atomic.Bool
	onClose func()
}

func (c *trackConn) Close() error {
	if c.closed.CompareAndSwap(false, true) && c.onClose != nil {
		c.onClose()
	}
	return c.Conn.Close()
}

// connTracker counts dialed and live (dialed, not yet closed)
// connections per upstream address and records the peak live count,
// so tests can assert the per-resolver cap was never exceeded.
type connTracker struct {
	mu     sync.Mutex
	dialed map[string]int
	live   map[string]int
	peak   map[string]int
}

func newConnTracker() *connTracker {
	return &connTracker{
		dialed: make(map[string]int),
		live:   make(map[string]int),
		peak:   make(map[string]int),
	}
}

func (t *connTracker) dial(address string) net.Conn {
	client, server := net.Pipe()
	server.Close() // the test never does I/O; only Close is observed
	t.mu.Lock()
	t.dialed[address]++
	t.live[address]++
	if t.live[address] > t.peak[address] {
		t.peak[address] = t.live[address]
	}
	t.mu.Unlock()
	return &trackConn{Conn: client, onClose: func() {
		t.mu.Lock()
		t.live[address]--
		t.mu.Unlock()
	}}
}

func (t *connTracker) dialedCount(address string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dialed[address]
}

func (t *connTracker) liveCount(address string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.live[address]
}

func (t *connTracker) peakCount(address string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.peak[address]
}

// totalLiveConns returns the server's global connection count.
func totalLiveConns(s *Server) int {
	s.resolversMu.Lock()
	defer s.resolversMu.Unlock()
	return s.totalConns
}

// waitUntil polls cond until it is true or timeout elapses.
func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestGetConnDialTimeoutClosesLateConn(t *testing.T) {
	// Grok 8: a dial that completes AFTER the query deadline must
	// still have its connection closed. The old code only closed it
	// when ctx.Err() was already set at the instant the dial
	// returned; here the dial is still in flight when the deadline
	// fires, so the reaper on the ctx.Done path must close it once
	// the dial lands.
	tr := newConnTracker()
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		// Ignores ctx on purpose: a slow SOCKS handshake keeps
		// going after the query deadline.
		time.Sleep(100 * time.Millisecond)
		return tr.dial(address), nil
	}
	s := newTestServer([]string{"1.1.1.1:53"}, dial)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err, class := s.getConn(ctx, "1.1.1.1:53", false)
	if err == nil {
		t.Fatalf("getConn: unexpected success, want dial-phase timeout")
	}
	if class != failDialTimedOut {
		t.Fatalf("getConn: class = %q, want %q", class, failDialTimedOut)
	}
	// The slot accounting is released synchronously.
	if got := totalLiveConns(s); got != 0 {
		t.Fatalf("totalConns = %d after timeout, want 0", got)
	}
	if rs := s.resolverState("1.1.1.1:53"); len(rs.conns) != 0 {
		t.Fatalf("pooled conns = %d after timeout, want 0", len(rs.conns))
	}
	// The late connection must be closed once the dial lands.
	waitUntil(t, 2*time.Second, func() bool { return tr.dialedCount("1.1.1.1:53") == 1 }, "the late dial to land")
	waitUntil(t, 2*time.Second, func() bool { return tr.liveCount("1.1.1.1:53") == 0 }, "the late dialed connection to be closed")
}

func TestGetConnTimeoutRaceDoesNotLeakConn(t *testing.T) {
	// Grok 8, the race itself: the dial finishes at the same moment
	// the query deadline fires, so the dial goroutine's ctx.Err()
	// check may run before the deadline is visible, the result is
	// sent to the buffered channel, and the select may still take
	// ctx.Done. Before the fix that connection sat in the channel
	// unclosed (totalConns already released).
	//
	// The race is forced, not left to timer jitter: a spinner
	// goroutine busy-waits on a flag the dial sets just before
	// returning, and cancels the context the instant it sees the
	// flag. A scheduler wakeup (~µs) is too slow — the main
	// goroutine is woken last by the channel send but runs first
	// (runnext) and always takes the result branch — but the
	// spinner reacts in ~100ns, so the cancel lands between the
	// goroutine's ctx.Err() check (which then sees nil and sends
	// the result) and the select evaluation, and a fair share of
	// iterations take ctx.Done with a live connection in the
	// channel. With the fix every dialed connection is closed
	// either by the caller (the result branch wins, and the test
	// drops it) or by the reaper (the ctx.Done branch wins).
	// Reverse-checked: on the unfixed code this test fails with
	// 30+ leaked connections out of 100 iterations.
	tr := newConnTracker()
	var curFlag atomic.Value // *atomic.Int32, set per iteration
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		// Capture this iteration's flag at dial entry: the dial
		// may still be in flight when getConn returns on the
		// ctx.Done branch, and the next iteration replaces
		// curFlag — the flag must belong to this iteration's
		// spinner, never the next one's.
		flag, _ := curFlag.Load().(*atomic.Int32)
		time.Sleep(5 * time.Millisecond)
		// Build the connection first, then set the flag last: the
		// flag must be the final act before returning, so the
		// dial goroutine's ctx.Err() check runs nanoseconds
		// later — before the spinner reacts — and the result is
		// always sent.
		c := tr.dial(address)
		if flag != nil {
			flag.Store(1)
		}
		return c, nil
	}
	s := newTestServer([]string{"1.1.1.1:53"}, dial)
	const n = 100
	for i := 0; i < n; i++ {
		flag := &atomic.Int32{}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(4 * time.Millisecond)
			for flag.Load() == 0 {
			}
			cancel()
		}()
		curFlag.Store(flag)
		pc, err, class := s.getConn(ctx, "1.1.1.1:53", false)
		cancel()
		if err == nil {
			// The result branch won: the caller owns the
			// connection and must drop it.
			s.dropConn("1.1.1.1:53", pc)
			continue
		}
		if class != failDialTimedOut {
			t.Fatalf("iteration %d: class = %q, want %q", i, class, failDialTimedOut)
		}
	}
	// Every dial has landed by now (each took 5ms); any connection
	// the reaper missed would still be live.
	waitUntil(t, 2*time.Second, func() bool { return tr.dialedCount("1.1.1.1:53") == n }, "all dials to land")
	waitUntil(t, 2*time.Second, func() bool { return tr.liveCount("1.1.1.1:53") == 0 }, "all dialed connections to be closed")
	if got := totalLiveConns(s); got != 0 {
		t.Fatalf("totalConns = %d after %d raced timeouts, want 0", got, n)
	}
	if rs := s.resolverState("1.1.1.1:53"); len(rs.conns) != 0 {
		t.Fatalf("pooled conns = %d, want 0", len(rs.conns))
	}
}

func TestGetConnPerResolverSlotsReservedBeforeDial(t *testing.T) {
	// Grok 9: concurrent dials must not all pile onto one upstream.
	// Six callers race getConn on up1 while two race it on up2,
	// with up1's dial slow (300ms). Before the fix every up1 caller
	// saw an empty pool (connections are only appended after the
	// dial) and all six reserved global slots, so up2 got
	// failNoWorker for the whole deadline. With the placeholder
	// reserved under rs.mu before dialing, at most
	// maxConnsPerResolver dials to up1 are ever in flight and up2
	// keeps its slots.
	tr := newConnTracker()
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "1.1.1.1:53" {
			time.Sleep(300 * time.Millisecond)
		}
		return tr.dial(address), nil
	}
	s := newTestServer([]string{"1.1.1.1:53", "8.8.8.8:53"}, dial)
	const up1 = "1.1.1.1:53"
	const up2 = "8.8.8.8:53"
	type outcome struct {
		pc    *pooledConn
		err   error
		class failClass
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	res1 := make([]outcome, 6)
	res2 := make([]outcome, 2)
	for i := range res1 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			pc, err, class := s.getConn(ctx, up1, false)
			res1[i] = outcome{pc, err, class}
		}(i)
	}
	for i := range res2 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			pc, err, class := s.getConn(ctx, up2, false)
			res2[i] = outcome{pc, err, class}
		}(i)
	}
	close(start)
	wg.Wait()

	if got := tr.peakCount(up1); got > maxConnsPerResolver {
		t.Fatalf("peak live conns on %s = %d, want <= %d (per-resolver cap)", up1, got, maxConnsPerResolver)
	}
	ok1 := 0
	for i, r := range res1 {
		if r.err == nil {
			ok1++
			continue
		}
		if r.class != failNoWorker {
			t.Fatalf("up1 call %d: class = %q, want %q (excess dials refused, not failed)", i, r.class, failNoWorker)
		}
	}
	if ok1 != maxConnsPerResolver {
		t.Fatalf("up1 successes = %d, want %d (cap, the rest refused)", ok1, maxConnsPerResolver)
	}
	for i, r := range res2 {
		if r.err != nil {
			t.Fatalf("up2 call %d: err = %v (class %q), want success (up1 must not starve up2)", i, r.err, r.class)
		}
	}
	if got := totalLiveConns(s); got != maxConnsPerResolver+2 {
		t.Fatalf("totalConns = %d, want %d (2 up1 + 2 up2 live)", got, maxConnsPerResolver+2)
	}
	// Cleanup: drop every connection handed out, then the pool must
	// be empty and the global count back to zero.
	for _, r := range res1 {
		if r.pc != nil {
			s.dropConn(up1, r.pc)
		}
	}
	for _, r := range res2 {
		if r.pc != nil {
			s.dropConn(up2, r.pc)
		}
	}
	if got := totalLiveConns(s); got != 0 {
		t.Fatalf("totalConns after cleanup = %d, want 0", got)
	}
}

func TestGetConnFreshEvictsIdleConn(t *testing.T) {
	// Grok 9: with fresh=true and the resolver at its cap, an idle
	// connection must be evicted to make room for the retry dial
	// instead of refusing it. Before the fix the stale retry got
	// failNoWorker while an idle connection sat in the pool.
	tr := newConnTracker()
	s := newTestServer([]string{"1.1.1.1:53"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		return tr.dial(address), nil
	})
	const up = "1.1.1.1:53"
	ctx := context.Background()
	pcA, err, _ := s.getConn(ctx, up, false)
	if err != nil {
		t.Fatalf("first getConn: err = %v", err)
	}
	s.releaseConn(up, pcA) // A sits idle in the pool.
	pcB, err, _ := s.getConn(ctx, up, true)
	if err != nil {
		t.Fatalf("second getConn (fresh): err = %v", err)
	}
	s.releaseConn(up, pcB) // A and B both idle; pool is at its cap.
	if rs := s.resolverState(up); len(rs.conns) != maxConnsPerResolver {
		t.Fatalf("pooled conns = %d, want %d (setup: pool at cap)", len(rs.conns), maxConnsPerResolver)
	}
	pcC, err, class := s.getConn(ctx, up, true)
	if err != nil {
		t.Fatalf("third getConn (fresh, pool at cap): err = %v (class %q), want success via idle eviction", err, class)
	}
	// Exactly one of A/B was evicted (closed) to make room for C.
	evicted := 0
	for _, pc := range []*pooledConn{pcA, pcB} {
		if pc.conn.(*trackConn).closed.Load() {
			evicted++
		}
	}
	if evicted != 1 {
		t.Fatalf("evicted idle conns = %d, want 1", evicted)
	}
	if got := totalLiveConns(s); got != maxConnsPerResolver {
		t.Fatalf("totalConns = %d, want %d (eviction frees one slot, the dial takes it)", got, maxConnsPerResolver)
	}
	if rs := s.resolverState(up); len(rs.conns) != maxConnsPerResolver {
		t.Fatalf("pooled conns = %d, want %d", len(rs.conns), maxConnsPerResolver)
	}
	s.dropConn(up, pcA)
	s.dropConn(up, pcB)
	s.dropConn(up, pcC)
	if got := totalLiveConns(s); got != 0 {
		t.Fatalf("totalConns after cleanup = %d, want 0", got)
	}
}

func TestGetConnFreshRefusesWhenAllInUse(t *testing.T) {
	// The eviction in the fresh path must only take idle
	// connections: with both pooled connections in use by other
	// queries, a fresh dial still gets failNoWorker — an in-use
	// connection belongs to a running query and must never be
	// closed out from under it.
	tr := newConnTracker()
	s := newTestServer([]string{"1.1.1.1:53"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		return tr.dial(address), nil
	})
	const up = "1.1.1.1:53"
	ctx := context.Background()
	pcA, err, _ := s.getConn(ctx, up, false)
	if err != nil {
		t.Fatalf("first getConn: err = %v", err)
	}
	pcB, err, _ := s.getConn(ctx, up, true)
	if err != nil {
		t.Fatalf("second getConn (fresh): err = %v", err)
	}
	// Both A and B are in use (held by this test); nothing idle.
	_, err, class := s.getConn(ctx, up, true)
	if err == nil {
		t.Fatalf("third getConn (fresh, all in use): unexpected success, want failNoWorker")
	}
	if class != failNoWorker {
		t.Fatalf("third getConn: class = %q, want %q", class, failNoWorker)
	}
	if got := tr.dialedCount(up); got != 2 {
		t.Fatalf("dials = %d, want 2 (no third dial)", got)
	}
	s.dropConn(up, pcA)
	s.dropConn(up, pcB)
	if got := totalLiveConns(s); got != 0 {
		t.Fatalf("totalConns after cleanup = %d, want 0", got)
	}
}

// --- Sprint D, D4-1: bounded wait for a per-resolver pool slot ---

func TestBurstWaitsForPoolSlot(t *testing.T) {
	// D4-1: a burst of parallel queries against a slow-but-answering
	// upstream used to SERVFAIL all but maxConnsPerResolver of them
	// at once — getConn failed immediately when the 2-conn pool was
	// full (measured live: 6 of 60 answered). With the bounded
	// wait, the burst drains through the 2 connections instead:
	// most queries succeed.
	//
	// Timing: 30 queries x 25ms upstream delay / 2 connections =
	// ~375ms of connection time against the 1s wait — roughly 3x
	// headroom. The floor is 2/3, not all 30: on a slow box (1.5
	// CPUs, -race) scheduling stagger stretches the drain, and the
	// point of the test is the contrast with the old behaviour (2
	// successes), not a performance target — the same lesson as
	// the 2e6b1ce fix for TestSocks5DialAfterFuncRace. Handlers run
	// in-process (s.handle): this sandbox's UDP loopback is one-way
	// broken, so no socket round-trip is attempted (see TestTCPQuery).
	up := &fakeUpstream{handler: func(q []byte) []byte {
		time.Sleep(25 * time.Millisecond)
		return buildResponse(q)
	}}
	s := newTestServer([]string{"1.1.1.1:53"}, up.Dial)
	const n = 30
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([][]byte, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			q := buildQuery(t, uint16(i), fmt.Sprintf("burst%d.example.com", i))
			results[i] = s.handle(q)
		}(i)
	}
	close(start)
	wg.Wait()
	ok := 0
	for _, r := range results {
		if rcode(r) == 0 {
			ok++
		}
	}
	t.Logf("burst: %d/%d succeeded (upstream 25ms, 2-conn pool)", ok, n)
	if ok < 2*n/3 {
		t.Fatalf("burst successes = %d/%d, want >= %d (most queries should drain through the wait, not SERVFAIL at once)", ok, n, 2*n/3)
	}
}

func TestGetConnWaitRespectsContextDeadline(t *testing.T) {
	// D4-1: the wait for a pool slot must never run past the
	// query's own deadline. With both pooled connections held by
	// other queries and only 200ms left on the context, getConn
	// must fail at ~200ms — not after the full 1s maxConnWait.
	tr := newConnTracker()
	s := newTestServer([]string{"1.1.1.1:53"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		return tr.dial(address), nil
	})
	const up = "1.1.1.1:53"
	ctx := context.Background()
	pcA, err, _ := s.getConn(ctx, up, false)
	if err != nil {
		t.Fatalf("first getConn: err = %v", err)
	}
	pcB, err, _ := s.getConn(ctx, up, true)
	if err != nil {
		t.Fatalf("second getConn (fresh): err = %v", err)
	}
	// Both pooled connections are in use (held by this test); the
	// third caller has nowhere to go but the wait.
	wctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err, class := s.getConn(wctx, up, false)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("third getConn: unexpected success, want failNoWorker at the deadline")
	}
	if class != failNoWorker {
		t.Fatalf("third getConn: class = %q, want %q", class, failNoWorker)
	}
	// It waited for the deadline (~200ms), not the full 1s
	// maxConnWait — and it did not fail at once either (the old
	// behaviour, which this lower bound rules out).
	if elapsed < 150*time.Millisecond {
		t.Fatalf("getConn failed after %v, want ~200ms (the context deadline, not an instant fail)", elapsed)
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("getConn failed after %v, want < 900ms (must not wait out the full 1s maxConnWait past a 200ms deadline)", elapsed)
	}
	s.dropConn(up, pcA)
	s.dropConn(up, pcB)
	if got := totalLiveConns(s); got != 0 {
		t.Fatalf("totalConns after cleanup = %d, want 0", got)
	}
}

func TestGetConnWaitsForReleasedConn(t *testing.T) {
	// D4-1: a caller waiting for a pool slot must wake when another
	// query releases its connection, and reuse it — no new dial.
	tr := newConnTracker()
	s := newTestServer([]string{"1.1.1.1:53"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		return tr.dial(address), nil
	})
	const up = "1.1.1.1:53"
	ctx := context.Background()
	pcA, err, _ := s.getConn(ctx, up, false)
	if err != nil {
		t.Fatalf("first getConn: err = %v", err)
	}
	pcB, err, _ := s.getConn(ctx, up, true)
	if err != nil {
		t.Fatalf("second getConn (fresh): err = %v", err)
	}
	// Both connections in use; the waiter below has no slot until
	// one is released.
	type result struct {
		pc    *pooledConn
		err   error
		class failClass
	}
	res := make(chan result, 1)
	go func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		pc, err, class := s.getConn(c, up, false)
		res <- result{pc, err, class}
	}()
	// Let the waiter reach the wait (it must not fail at once: the
	// old code returned failNoWorker immediately).
	time.Sleep(100 * time.Millisecond)
	// Release one connection: the waiter must wake and reuse it.
	s.releaseConn(up, pcA)
	select {
	case r := <-res:
		if r.err != nil {
			t.Fatalf("waiter: err = %v (class %q), want success on the released connection", r.err, r.class)
		}
		if r.pc != pcA {
			t.Fatalf("waiter: got connection %p, want the released one %p (reuse, not a new dial)", r.pc, pcA)
		}
		s.dropConn(up, r.pc)
		s.dropConn(up, pcB)
	case <-time.After(2 * time.Second):
		t.Fatalf("waiter did not return within 2s of the release (wake missed?)")
	}
	if got := tr.dialedCount(up); got != 2 {
		t.Fatalf("dials = %d, want 2 (waiter reused the released connection, no new dial)", got)
	}
	if got := totalLiveConns(s); got != 0 {
		t.Fatalf("totalConns after cleanup = %d, want 0", got)
	}
}

func TestGetConnFreshWaitsForEvictableSlot(t *testing.T) {
	// D4-1: the fresh (stale-retry) path waits too — briefly — for
	// an evictable slot instead of failing at once when every
	// pooled connection is in use. When a connection is released
	// mid-wait, the retry evicts it and dials fresh: the retry
	// still never reuses an idle connection.
	tr := newConnTracker()
	s := newTestServer([]string{"1.1.1.1:53"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		return tr.dial(address), nil
	})
	const up = "1.1.1.1:53"
	ctx := context.Background()
	pcA, err, _ := s.getConn(ctx, up, false)
	if err != nil {
		t.Fatalf("first getConn: err = %v", err)
	}
	pcB, err, _ := s.getConn(ctx, up, true)
	if err != nil {
		t.Fatalf("second getConn (fresh): err = %v", err)
	}
	type result struct {
		pc    *pooledConn
		err   error
		class failClass
	}
	res := make(chan result, 1)
	go func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		pc, err, class := s.getConn(c, up, true)
		res <- result{pc, err, class}
	}()
	time.Sleep(100 * time.Millisecond)
	s.releaseConn(up, pcA)
	select {
	case r := <-res:
		if r.err != nil {
			t.Fatalf("fresh waiter: err = %v (class %q), want success via eviction", r.err, r.class)
		}
		if r.pc == pcA {
			t.Fatalf("fresh waiter got the released connection itself, want a freshly dialed one (evict, not reuse)")
		}
		if !pcA.conn.(*trackConn).closed.Load() {
			t.Fatalf("released connection was not closed (evicted) for the fresh dial")
		}
		s.dropConn(up, r.pc)
		s.dropConn(up, pcB)
	case <-time.After(2 * time.Second):
		t.Fatalf("fresh waiter did not return within 2s of the release")
	}
	if got := tr.dialedCount(up); got != 3 {
		t.Fatalf("dials = %d, want 3 (A, B, plus the fresh retry dial)", got)
	}
	if got := totalLiveConns(s); got != 0 {
		t.Fatalf("totalConns after cleanup = %d, want 0", got)
	}
}
