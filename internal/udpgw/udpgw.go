// Package udpgw implements the badvpn-udpgw client protocol: multiplexed
// UDP forwarding over a single TCP connection to a udpgw server (usually
// 127.0.0.1:7300 on the remote host, reached through the SSH tunnel).
//
// Wire format (per message):
//
//	2-byte little-endian size (everything after this field)
//	1-byte flags, 2-byte little-endian connID
//	address: IPv4 4-byte IP + 2-byte big-endian port
//	         (IPv6: 16-byte IP + 2-byte port, flag 0x08)
//	payload: raw UDP datagram (max 32768 bytes)
//
// Flags: 0x01 keepalive, 0x02 rebind, 0x04 DNS, 0x08 IPv6.
//
// A flow is one UDP 4-tuple from the TUN side, identified by a connID.
// Responses arrive on the same TCP connection with the same connID.
package udpgw

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"sshvpn/internal/log"
)

// DialFunc dials an address through the tunnel pool.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

const (
	flagKeepalive = 0x01
	flagRebind    = 0x02
	flagDNS       = 0x04
	flagIPv6      = 0x08

	maxPayload = 32768
	maxMessage = 32791
	flowIdle   = 120 * time.Second
	keepalive  = 30 * time.Second

	// maxFlows caps the flow table. Without a cap a UDP flood from the
	// TUN side could grow the maps without bound (the idle sweep only
	// removes flows after 120s of silence). Past the cap the
	// oldest-idle flow is evicted to make room for the new one.
	maxFlows = 1024
	// maxSendQueue bounds the datagrams waiting for the relay. Send
	// never blocks the caller on a TCP dial: it enqueues (or drops
	// when full) and a single sender goroutine owns connecting and
	// writing. A FIFO queue also preserves per-flow datagram order.
	maxSendQueue = 256
	// connectBackoff is the pause between dial attempts when the
	// relay is down, so a burst of queued datagrams cannot turn into
	// a dial storm (one dial per queued datagram with no pause).
	connectBackoff = 200 * time.Millisecond
)

// writeTimeout bounds one TCP write to the relay. A dead relay must
// fail fast (and trigger a reconnect) instead of wedging the sender
// goroutine on a write that never completes. It is a variable, not a
// constant, so tests can shrink it without waiting out the real value.
var writeTimeout = 5 * time.Second

// FlowKey identifies a UDP flow from the TUN side.
type FlowKey struct {
	SrcIP   [4]byte
	SrcPort uint16
	DstIP   [4]byte
	DstPort uint16
}

// ResponseHandler receives a UDP payload that came back through the relay.
// The reply belongs to the flow identified by key; the caller writes it
// back to the TUN device with source/destination swapped.
type ResponseHandler func(key FlowKey, payload []byte)

// Client multiplexes UDP flows over one TCP connection to a udpgw server.
type Client struct {
	dial    DialFunc
	addr    string
	onResp  ResponseHandler
	log     *log.Logger
	mu      sync.Mutex // guards conn, running, nextID, flows, byKey
	conn    net.Conn
	writeMu sync.Mutex // serialises conn.Write (and its deadline)
	nextID  uint16
	flows   map[uint16]*flow
	byKey   map[FlowKey]uint16
	sendQ   chan queuedMsg
	ctx     context.Context // cancelled by Stop; bounds sender dials
	cancel  context.CancelFunc
	stopCh  chan struct{}
	wg      sync.WaitGroup
	running bool
}

// queuedMsg is one datagram waiting for the sender goroutine. dst is a
// value copy of the destination address: the payload slice is copied in
// Send, so nothing here aliases a buffer the caller may reuse.
type queuedMsg struct {
	id      uint16
	flags   byte
	dst     [4]byte
	dstPort uint16
	payload []byte
}

type flow struct {
	key      FlowKey
	id       uint16
	lastSeen time.Time
	rebind   bool // first packet of this flow carries the rebind flag
}

// Probe dials the udpgw address through the tunnel. A successful TCP
// connect means a udpgw server is listening there.
func Probe(ctx context.Context, dial DialFunc, addr string) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := dial(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// New returns a Client that is not yet connected. It starts the sender
// and keepalive goroutines; the TCP connection itself is established
// lazily by the sender on the first Send, so construction never blocks
// on a dial. Call Stop to shut the goroutines down.
func New(dial DialFunc, addr string, onResp ResponseHandler, logger *log.Logger) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		dial:   dial,
		addr:   addr,
		onResp: onResp,
		log:    logger,
		flows:  make(map[uint16]*flow),
		byKey:  make(map[FlowKey]uint16),
		sendQ:  make(chan queuedMsg, maxSendQueue),
		ctx:    ctx,
		cancel: cancel,
		stopCh: make(chan struct{}),
	}
	c.wg.Add(1)
	go c.senderLoop()
	c.wg.Add(1)
	go c.keepaliveLoop()
	return c
}

// Send forwards one UDP payload to dst through the relay. It never
// blocks on the network: it registers the flow and enqueues the
// datagram for the sender goroutine, which owns (re)connecting. When
// the queue is full the datagram is dropped (UDP is lossy; the
// alternative — blocking the TUN read loop — stalls all traffic).
// The signature and call-site contract are unchanged from the old
// synchronous version.
func (c *Client) Send(key FlowKey, payload []byte) error {
	if len(payload) > maxPayload {
		return fmt.Errorf("udpgw: payload too large (%d bytes)", len(payload))
	}
	c.mu.Lock()
	id, ok := c.byKey[key]
	var f *flow
	if !ok {
		if len(c.flows) >= maxFlows {
			c.evictOldestLocked()
		}
		id = c.allocIDLocked()
		if id == 0 {
			c.mu.Unlock()
			return fmt.Errorf("udpgw: no free connection id")
		}
		f = &flow{key: key, id: id, lastSeen: time.Now(), rebind: true}
		c.flows[id] = f
		c.byKey[key] = id
	} else {
		f = c.flows[id]
		f.lastSeen = time.Now()
	}
	// Read and clear the rebind flag under c.mu: the old code did
	// this after unlocking, racing the read loop's flow lookup and
	// a concurrent Send for the same flow (two packets could both
	// carry rebind, or neither).
	var flags byte
	if f.rebind {
		flags |= flagRebind
		f.rebind = false
	}
	c.mu.Unlock()

	cp := make([]byte, len(payload))
	copy(cp, payload)
	msg := queuedMsg{id: id, flags: flags, dst: key.DstIP, dstPort: key.DstPort, payload: cp}
	select {
	case c.sendQ <- msg:
		return nil
	default:
		return fmt.Errorf("udpgw: send queue full (%d), dropping datagram", maxSendQueue)
	}
}

// allocIDLocked returns an unused connID, skipping 0 and IDs already
// in use. The old code only skipped 0, so after 16-bit wraparound a
// new flow could silently steal the connID of a live flow and its
// replies would be delivered to the wrong 4-tuple. Caller holds c.mu.
func (c *Client) allocIDLocked() uint16 {
	for i := 0; i < 65535; i++ {
		c.nextID++
		if c.nextID == 0 {
			continue
		}
		if _, used := c.flows[c.nextID]; !used {
			return c.nextID
		}
	}
	return 0 // every ID taken; only possible if maxFlows >= 65535
}

// evictOldestLocked drops the least-recently-seen flow to make room
// for a new one at the flow cap. Caller holds c.mu.
func (c *Client) evictOldestLocked() {
	var oldestID uint16
	var oldest time.Time
	first := true
	for id, f := range c.flows {
		if first || f.lastSeen.Before(oldest) {
			oldestID, oldest, first = id, f.lastSeen, false
		}
	}
	if f, ok := c.flows[oldestID]; ok {
		delete(c.flows, oldestID)
		delete(c.byKey, f.key)
	}
}

// senderLoop is the only goroutine that connects and writes. It drains
// the queue in order, dialling (outside c.mu) when the relay is down,
// so a stalled dial can never block Send or the TUN read loop.
func (c *Client) senderLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.stopCh:
			return
		case msg := <-c.sendQ:
			if err := c.ensureConnected(); err != nil {
				c.log.Debug("udpgw connect failed, dropping datagram", "err", err)
				// Pause before the next queued datagram, which would
				// otherwise trigger another dial immediately: a
				// burst against a dead relay must not become a dial
				// storm. Interrupted promptly by Stop.
				select {
				case <-c.stopCh:
					return
				case <-time.After(connectBackoff):
				}
				continue
			}
			if err := c.writeMessage(msg.id, msg.flags, net.IP(msg.dst[:]), msg.dstPort, msg.payload); err != nil {
				c.log.Debug("udpgw write failed", "err", err)
			}
		}
	}
}

// ensureConnected dials the relay if it is down and starts the read
// loop. Only the sender loop calls it, so two dials can never race.
// The dial runs outside c.mu, and its context is bounded both by the
// 10s dial timeout and by Stop (c.ctx is cancelled there), so a
// shutdown never waits out a stalled dial.
func (c *Client) ensureConnected() error {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
	defer cancel()
	conn, err := c.dial(ctx, "tcp", c.addr)
	if err != nil {
		return fmt.Errorf("udpgw connect %s: %w", c.addr, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.stopCh:
		conn.Close()
		return fmt.Errorf("udpgw: stopping")
	default:
	}
	if c.running {
		// Defensive: another path connected while we dialed. Keep
		// the first connection and drop ours.
		conn.Close()
		return nil
	}
	c.conn = conn
	c.running = true
	c.wg.Add(1)
	go c.readLoop(conn)
	c.log.Info("udpgw connected", "addr", c.addr)
	return nil
}

// writeMessage serialises one udpgw message onto the TCP connection.
func (c *Client) writeMessage(id uint16, flags byte, dst net.IP, dstPort uint16, payload []byte) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return fmt.Errorf("udpgw: not connected")
	}
	v4 := dst.To4()
	if v4 == nil {
		return fmt.Errorf("udpgw: only IPv4 destinations supported")
	}
	// size = flags(1) + connID(2) + addr(4) + port(2) + payload
	size := 1 + 2 + 4 + 2 + len(payload)
	msg := make([]byte, 2+size)
	binary.LittleEndian.PutUint16(msg[0:2], uint16(size))
	msg[2] = flags
	binary.LittleEndian.PutUint16(msg[3:5], id)
	copy(msg[5:9], v4)
	binary.BigEndian.PutUint16(msg[9:11], dstPort)
	copy(msg[11:], payload)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	// Bound the write so a dead relay fails fast and the sender
	// reconnects, instead of wedging on a write that never
	// completes. The deadline is set and cleared under writeMu, so
	// it is atomic with respect to other writers; it only affects
	// writes, never the read loop's blocking reads on this conn.
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := conn.Write(msg)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.dropConnection(conn)
	}
	return err
}

// readLoop parses incoming udpgw messages and dispatches responses.
func (c *Client) readLoop(conn net.Conn) {
	defer c.wg.Done()
	defer c.dropConnection(conn)
	for {
		var sz [2]byte
		if _, err := io.ReadFull(conn, sz[:]); err != nil {
			return
		}
		size := int(binary.LittleEndian.Uint16(sz[:]))
		if size < 3 || size > maxMessage {
			c.log.Warn("udpgw: bad message size", "size", size)
			return
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		flags := body[0]
		if flags&flagKeepalive != 0 {
			continue
		}
		id := binary.LittleEndian.Uint16(body[1:3])
		// The address field is 4+2 bytes for IPv4 but 16+2 bytes
		// when flagIPv6 is set. The old code always sliced the
		// payload at 3+4+2, so an IPv6-flagged reply was mis-sliced
		// (12 address bytes delivered as payload). The address
		// itself is not used for routing — the connID demultiplexes
		// the reply to its flow, exactly as for IPv4 — but the
		// offset must match the flag, and a short body is ignored
		// instead of slicing out of bounds.
		addrLen := 4 + 2
		if flags&flagIPv6 != 0 {
			addrLen = 16 + 2
		}
		if len(body) < 3+addrLen {
			continue
		}
		payload := body[3+addrLen:]
		c.mu.Lock()
		f, ok := c.flows[id]
		if ok {
			// Update lastSeen under c.mu: the old code wrote it
			// after unlocking, racing Send's read of the same
			// flow and the sweep.
			f.lastSeen = time.Now()
		}
		c.mu.Unlock()
		if !ok {
			continue
		}
		if c.onResp != nil {
			cp := make([]byte, len(payload))
			copy(cp, payload)
			c.onResp(f.key, cp)
		}
	}
}

// keepaliveLoop sends a keepalive every interval and sweeps idle flows.
// It runs once per Client (started in New), not once per connection:
// the old code started a new one on every reconnect, so the loops
// accumulated while only the newest connection was ever written to.
func (c *Client) keepaliveLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(keepalive)
	defer ticker.Stop()
	sweep := time.NewTicker(30 * time.Second)
	defer sweep.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			_ = c.writeMessage(0, flagKeepalive, net.IPv4zero, 0, nil)
		case <-sweep.C:
			c.sweep()
		}
	}
}

func (c *Client) sweep() {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, f := range c.flows {
		if now.Sub(f.lastSeen) > flowIdle {
			delete(c.flows, id)
			delete(c.byKey, f.key)
		}
	}
}

// dropConnection marks the TCP connection dead; the next Send reconnects
// (via the sender loop). dead is the connection that observed the
// failure: if a newer connection already replaced it, the live one is
// left alone. The flow table is reset either way — relay-side flow
// state is per TCP connection, so every flow bound to the dead
// connection is stale and must re-register with the rebind flag on
// its next Send, even if the replacement is already up.
func (c *Client) dropConnection(dead net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil && dead != nil && c.conn != dead {
		// A newer connection already replaced this one.
	} else {
		if c.conn != nil {
			c.conn.Close()
			c.conn = nil
		}
		c.running = false
	}
	c.flows = make(map[uint16]*flow)
	c.byKey = make(map[FlowKey]uint16)
}

// Stop closes the client and its TCP connection.
func (c *Client) Stop() {
	close(c.stopCh)
	c.cancel()
	c.mu.Lock()
	if c.conn != nil {
		c.conn.Close()
	}
	c.mu.Unlock()
	c.wg.Wait()
}
