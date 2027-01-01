// Tests for the udpgw client (Gemini plan Item 7 + the async Send from
// Item 1): message encode/decode, flow reuse and connID allocation,
// idle sweep and the flow cap, reconnect, IPv6-flagged replies, the
// write deadline, and a non-blocking Send during a stalled dial.
// Run with -race: Send, the read loop, the sweep and Stop all touch
// the flow table concurrently by design.
package udpgw

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"sshvpn/internal/log"
)

func testLogger() *log.Logger { return log.New(log.ParseLevel("error")) }

func testKey(srcPort, dstPort uint16) FlowKey {
	return FlowKey{
		SrcIP:   [4]byte{10, 0, 0, 2},
		SrcPort: srcPort,
		DstIP:   [4]byte{93, 184, 216, 34},
		DstPort: dstPort,
	}
}

// serverMsg is one message the fake relay received.
type serverMsg struct {
	id      uint16
	flags   byte
	dst     net.IP
	port    uint16
	payload []byte
}

// fakeRelay is a udpgw server speaking over net.Pipe. reply, when set,
// returns the response payload for a received message (nil = no reply).
// replyRaw, when set, returns the complete message body to send back
// instead (used for malformed/IPv6-flagged replies). closeAfter closes
// the connection after that many non-keepalive messages (0 = never).
type fakeRelay struct {
	mu         sync.Mutex
	dials      int
	received   []serverMsg
	reply      func(m serverMsg) []byte
	replyRaw   func(id uint16) []byte
	closeAfter int
	onMsg      chan serverMsg
}

func (f *fakeRelay) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	f.dials++
	f.mu.Unlock()
	client, server := net.Pipe()
	go f.serve(server)
	return client, nil
}

func (f *fakeRelay) dialsCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials
}

func (f *fakeRelay) receivedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.received)
}

func (f *fakeRelay) lastReceived() (serverMsg, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.received) == 0 {
		return serverMsg{}, false
	}
	return f.received[len(f.received)-1], true
}

func (f *fakeRelay) serve(c net.Conn) {
	defer c.Close()
	for {
		var sz [2]byte
		if _, err := io.ReadFull(c, sz[:]); err != nil {
			return
		}
		size := int(binary.LittleEndian.Uint16(sz[:]))
		if size < 3 || size > maxMessage {
			return
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		flags := body[0]
		if flags&flagKeepalive != 0 {
			continue
		}
		id := binary.LittleEndian.Uint16(body[1:3])
		if len(body) < 3+4+2 {
			return
		}
		m := serverMsg{
			id:      id,
			flags:   flags,
			dst:     net.IP(append([]byte(nil), body[3:7]...)),
			port:    binary.BigEndian.Uint16(body[7:9]),
			payload: append([]byte(nil), body[9:]...),
		}
		f.mu.Lock()
		f.received = append(f.received, m)
		count := len(f.received)
		f.mu.Unlock()
		if f.onMsg != nil {
			select {
			case f.onMsg <- m:
			default:
			}
		}
		var out []byte
		if f.replyRaw != nil {
			out = f.replyRaw(id)
		} else if f.reply != nil {
			if resp := f.reply(m); resp != nil {
				// flags(1) + connID(2) + IPv4 addr(4) + port(2) + payload
				out = make([]byte, 1+2+4+2+len(resp))
				out[0] = 0
				binary.LittleEndian.PutUint16(out[1:3], id)
				copy(out[3:7], m.dst.To4())
				binary.BigEndian.PutUint16(out[7:9], m.port)
				copy(out[9:], resp)
			}
		}
		if out != nil {
			var hdr [2]byte
			binary.LittleEndian.PutUint16(hdr[:], uint16(len(out)))
			if _, err := c.Write(hdr[:]); err != nil {
				return
			}
			if _, err := c.Write(out); err != nil {
				return
			}
		}
		// Close only after the reply (if any) was written, so the
		// client can still read it before seeing EOF.
		if f.closeAfter > 0 && count >= f.closeAfter {
			return
		}
	}
}

// waitFor polls cond until it is true or the deadline passes.
func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (c *Client) flowCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.flows)
}

func (c *Client) isRunning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

func TestSendEchoRoundTrip(t *testing.T) {
	relay := &fakeRelay{reply: func(m serverMsg) []byte { return m.payload }}
	got := make(chan []byte, 1)
	var gotKey FlowKey
	c := New(relay.Dial, "127.0.0.1:7300", func(key FlowKey, payload []byte) {
		gotKey = key
		got <- payload
	}, testLogger())
	defer c.Stop()

	key := testKey(12345, 53)
	if err := c.Send(key, []byte("hello")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	select {
	case p := <-got:
		if string(p) != "hello" {
			t.Fatalf("response payload = %q, want hello", p)
		}
		if gotKey != key {
			t.Fatalf("response key = %+v, want %+v", gotKey, key)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no response received")
	}
	if m, ok := relay.lastReceived(); !ok || m.id == 0 {
		t.Fatalf("server saw no message (or id 0): %+v ok=%v", m, ok)
	}
}

func TestFlowReuseRebindOnlyFirst(t *testing.T) {
	relay := &fakeRelay{onMsg: make(chan serverMsg, 10)}
	c := New(relay.Dial, "127.0.0.1:7300", nil, testLogger())
	defer c.Stop()

	key := testKey(1111, 53)
	if err := c.Send(key, []byte("one")); err != nil {
		t.Fatalf("Send 1: %v", err)
	}
	if err := c.Send(key, []byte("two")); err != nil {
		t.Fatalf("Send 2: %v", err)
	}
	waitFor(t, "two messages at server", 5*time.Second, func() bool {
		return relay.receivedCount() == 2
	})
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if relay.received[0].id != relay.received[1].id {
		t.Fatalf("same flow got different connIDs: %d vs %d", relay.received[0].id, relay.received[1].id)
	}
	if relay.received[0].flags&flagRebind == 0 {
		t.Fatal("first packet of a flow must carry the rebind flag")
	}
	if relay.received[1].flags&flagRebind != 0 {
		t.Fatal("second packet of a flow must not carry the rebind flag")
	}
}

func TestConnIDWraparoundSkipsOccupied(t *testing.T) {
	relay := &fakeRelay{}
	c := New(relay.Dial, "127.0.0.1:7300", nil, testLogger())
	defer c.Stop()

	// Occupy the IDs the allocator would land on after wraparound.
	c.mu.Lock()
	c.nextID = 65534
	c.flows[65535] = &flow{key: testKey(1, 1), id: 65535, lastSeen: time.Now()}
	c.flows[1] = &flow{key: testKey(2, 2), id: 1, lastSeen: time.Now()}
	c.mu.Unlock()

	if err := c.Send(testKey(3, 3), []byte("x")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	c.mu.Lock()
	id, ok := c.byKey[testKey(3, 3)]
	c.mu.Unlock()
	if !ok {
		t.Fatal("new flow was not registered")
	}
	if id == 0 || id == 65535 || id == 1 {
		t.Fatalf("allocated connID %d collides with an occupied ID", id)
	}
	if id != 2 {
		t.Fatalf("allocated connID = %d, want 2 (first free after wrap)", id)
	}
}

func TestSweepRemovesIdleFlows(t *testing.T) {
	relay := &fakeRelay{}
	c := New(relay.Dial, "127.0.0.1:7300", nil, testLogger())
	defer c.Stop()

	key := testKey(2222, 53)
	if err := c.Send(key, []byte("x")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	waitFor(t, "flow registered", 5*time.Second, func() bool { return c.flowCount() == 1 })

	// Age the flow past flowIdle and sweep: it must be forgotten, so
	// the next Send re-registers it with the rebind flag.
	c.mu.Lock()
	for _, f := range c.flows {
		f.lastSeen = time.Now().Add(-2 * flowIdle)
	}
	c.mu.Unlock()
	c.sweep()
	if n := c.flowCount(); n != 0 {
		t.Fatalf("flowCount after sweep = %d, want 0", n)
	}
	if err := c.Send(key, []byte("y")); err != nil {
		t.Fatalf("Send after sweep: %v", err)
	}
	waitFor(t, "two messages at server", 5*time.Second, func() bool {
		return relay.receivedCount() == 2
	})
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if relay.received[1].flags&flagRebind == 0 {
		t.Fatal("re-registered flow must carry the rebind flag")
	}
}

func TestFlowCapEvictsOldestIdle(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Flows created in one burst can share a timestamp at
		// Windows clock resolution; udpgw serves TUN mode, which
		// is Linux-only.
		t.Skip("udpgw is TUN-only (Linux)")
	}
	relay := &fakeRelay{}
	c := New(relay.Dial, "127.0.0.1:7300", nil, testLogger())
	defer c.Stop()

	// maxFlows+1 distinct flows: the table must stay capped and the
	// oldest-idle flow must be the one evicted. Sends may drop
	// datagrams when the queue fills (this loop enqueues faster than
	// the sender drains) — that is fine: the flow is registered in
	// Send before enqueueing, so the cap is exercised either way,
	// and registration itself is synchronous.
	for i := 0; i < maxFlows+1; i++ {
		_ = c.Send(testKey(uint16(1000+i), 53), []byte("x"))
	}
	if n := c.flowCount(); n != maxFlows {
		t.Fatalf("flowCount = %d, want cap %d", n, maxFlows)
	}
	c.mu.Lock()
	_, stillThere := c.byKey[testKey(1000, 53)]
	c.mu.Unlock()
	if stillThere {
		t.Fatal("oldest flow (first created) should have been evicted at the cap")
	}
}

func TestReconnectAfterServerClose(t *testing.T) {
	relay := &fakeRelay{
		reply:      func(m serverMsg) []byte { return m.payload },
		closeAfter: 1, // drop the TCP connection after the first message
	}
	got := make(chan []byte, 2)
	c := New(relay.Dial, "127.0.0.1:7300", func(key FlowKey, payload []byte) {
		got <- payload
	}, testLogger())
	defer c.Stop()

	key := testKey(3333, 53)
	if err := c.Send(key, []byte("first")); err != nil {
		t.Fatalf("Send 1: %v", err)
	}
	select {
	case p := <-got:
		if string(p) != "first" {
			t.Fatalf("response 1 = %q, want first", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no response to first datagram")
	}
	// The server closed the connection; the client must notice and
	// reconnect on the next Send instead of writing to the dead conn.
	waitFor(t, "client to notice the dead connection", 5*time.Second, func() bool {
		return !c.isRunning()
	})
	if err := c.Send(key, []byte("second")); err != nil {
		t.Fatalf("Send 2: %v", err)
	}
	select {
	case p := <-got:
		if string(p) != "second" {
			t.Fatalf("response 2 = %q, want second", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no response to second datagram after reconnect")
	}
	if n := relay.dialsCount(); n != 2 {
		t.Fatalf("dial count = %d, want 2 (initial + reconnect)", n)
	}
}

func TestIPv6FlaggedReply(t *testing.T) {
	relay := &fakeRelay{}
	// Reply with the IPv6 flag set and a 16-byte address: the client
	// must slice the payload at 3+16+2, not 3+4+2.
	relay.replyRaw = func(id uint16) []byte {
		payload := []byte("v6-payload")
		body := make([]byte, 1+2+16+2+len(payload))
		body[0] = flagIPv6
		binary.LittleEndian.PutUint16(body[1:3], id)
		copy(body[3:19], net.ParseIP("2001:db8::1").To16())
		binary.BigEndian.PutUint16(body[19:21], 53)
		copy(body[21:], payload)
		return body
	}
	got := make(chan []byte, 1)
	c := New(relay.Dial, "127.0.0.1:7300", func(key FlowKey, payload []byte) {
		got <- payload
	}, testLogger())
	defer c.Stop()

	if err := c.Send(testKey(4444, 53), []byte("q")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	select {
	case p := <-got:
		if string(p) != "v6-payload" {
			t.Fatalf("IPv6-flagged reply payload = %q, want v6-payload", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no response to IPv6-flagged reply (payload mis-sliced or dropped)")
	}
}

func TestIPv6FlaggedReplyTruncatedIgnored(t *testing.T) {
	relay := &fakeRelay{}
	// IPv6 flag but a body too short for a 16-byte address: must be
	// ignored cleanly (no panic, no response delivered).
	relay.replyRaw = func(id uint16) []byte {
		body := make([]byte, 1+2+10)
		body[0] = flagIPv6
		binary.LittleEndian.PutUint16(body[1:3], id)
		return body
	}
	got := make(chan []byte, 1)
	c := New(relay.Dial, "127.0.0.1:7300", func(key FlowKey, payload []byte) {
		got <- payload
	}, testLogger())
	defer c.Stop()

	if err := c.Send(testKey(5555, 53), []byte("q")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	select {
	case p := <-got:
		t.Fatalf("truncated IPv6 reply was delivered as %q, want it ignored", p)
	case <-time.After(500 * time.Millisecond):
		// Expected: ignored.
	}
}

func TestWriteDeadlineFailsFast(t *testing.T) {
	old := writeTimeout
	writeTimeout = 100 * time.Millisecond
	defer func() { writeTimeout = old }()

	// Dial a server that accepts the connection but never reads: the
	// write must fail at the deadline instead of blocking forever.
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	c := New(nil, "unused", nil, testLogger())
	defer c.Stop()
	c.mu.Lock()
	c.conn = client
	c.running = true
	c.mu.Unlock()

	start := time.Now()
	err := c.writeMessage(1, 0, net.ParseIP("93.184.216.34"), 53, make([]byte, 1024))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("write to a non-reading relay succeeded, want a deadline error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("write took %v, want it to fail fast at ~%v", elapsed, writeTimeout)
	}
	if c.isRunning() {
		t.Fatal("failed write must drop the connection")
	}
}

func TestSendDoesNotBlockOnStalledDial(t *testing.T) {
	release := make(chan struct{})
	dialing := make(chan struct{}, 1)
	var once sync.Once
	stalledDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		once.Do(func() { close(dialing) })
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		client, server := net.Pipe()
		go func() {
			// A real relay: read and discard whole messages, and
			// hold the connection open until the client closes it.
			defer server.Close()
			for {
				var sz [2]byte
				if _, err := io.ReadFull(server, sz[:]); err != nil {
					return
				}
				n := int(binary.LittleEndian.Uint16(sz[:]))
				if n <= 0 || n > maxMessage {
					return
				}
				body := make([]byte, n)
				if _, err := io.ReadFull(server, body); err != nil {
					return
				}
			}
		}()
		return client, nil
	}
	c := New(stalledDial, "127.0.0.1:7300", nil, testLogger())
	// Stop cancels the dial context, so it unblocks even if the test
	// fails before release is closed.
	defer c.Stop()

	// The first Send triggers a dial that blocks until release; Send
	// itself must return immediately.
	start := time.Now()
	if err := c.Send(testKey(6666, 53), []byte("queued")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Send blocked %v on a stalled dial, want it to return at once", elapsed)
	}
	// The dial really is in progress (not failed fast).
	select {
	case <-dialing:
	case <-time.After(5 * time.Second):
		t.Fatal("sender never started dialling")
	}
	// Release the dial: the queued datagram must then be written.
	close(release)
	waitFor(t, "queued datagram written after dial completes", 5*time.Second, func() bool {
		return c.isRunning()
	})
}

func TestSendQueueFullDrops(t *testing.T) {
	// A dial that never completes: the sender blocks on the first
	// queued datagram, so the bounded queue must fill up and further
	// Sends must fail fast instead of blocking the caller.
	blocked := make(chan struct{})
	neverDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		<-blocked
		return nil, errors.New("unblocked in test teardown")
	}
	c := New(neverDial, "127.0.0.1:7300", nil, testLogger())
	defer func() {
		close(blocked)
		c.Stop()
	}()

	// Fill the queue: one datagram is being dialled for, the rest sit
	// in the channel. maxSendQueue+2 Sends must all return promptly,
	// and at least one must fail: with one slot consumed by the
	// in-progress dial, only maxSendQueue of them can fit.
	failed := 0
	for i := 0; i < maxSendQueue+2; i++ {
		start := time.Now()
		err := c.Send(testKey(uint16(7000+i), 53), []byte("x"))
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("Send %d blocked %v with a stalled dial", i, elapsed)
		}
		if err != nil {
			failed++
		}
	}
	if failed == 0 {
		t.Fatalf("no Send failed with a stalled dial and %d queued, want the queue-full drop", maxSendQueue+2)
	}
}

func TestConcurrentSendAndSweepRace(t *testing.T) {
	relay := &fakeRelay{reply: func(m serverMsg) []byte { return m.payload }}
	c := New(relay.Dial, "127.0.0.1:7300", nil, testLogger())
	defer c.Stop()

	// Hammer Send from many goroutines while the sweep runs: with
	// -race this must report no data race on flows/byKey/lastSeen.
	// The sweep goroutine has its own done channel: it must be
	// stopped before waiting, or the wait would deadlock.
	stop := make(chan struct{})
	sweepDone := make(chan struct{})
	go func() {
		defer close(sweepDone)
		for {
			select {
			case <-stop:
				return
			default:
				c.sweep()
				time.Sleep(time.Millisecond)
			}
		}
	}()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_ = c.Send(testKey(uint16(8000+g), uint16(53+i%10)), []byte("x"))
			}
		}(g)
	}
	wg.Wait()
	close(stop)
	<-sweepDone
	if n := c.flowCount(); n > maxFlows {
		t.Fatalf("flowCount = %d, exceeds cap %d", n, maxFlows)
	}
}

func TestStopWhileDialStalled(t *testing.T) {
	blocked := make(chan struct{})
	neverDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case <-blocked:
			return nil, errors.New("unblocked")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := New(neverDial, "127.0.0.1:7300", nil, testLogger())
	_ = c.Send(testKey(9999, 53), []byte("x"))
	// Stop must not wait out the 10s dial timeout.
	done := make(chan struct{})
	go func() {
		c.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(blocked)
		t.Fatal("Stop blocked on a stalled dial")
	}
}
