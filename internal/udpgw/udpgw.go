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
)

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
	mu      sync.Mutex
	conn    net.Conn
	writeMu sync.Mutex
	nextID  uint16
	flows   map[uint16]*flow
	byKey   map[FlowKey]uint16
	stopCh  chan struct{}
	wg      sync.WaitGroup
	running bool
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

// New returns a Client that is not yet connected.
func New(dial DialFunc, addr string, onResp ResponseHandler, logger *log.Logger) *Client {
	return &Client{
		dial:   dial,
		addr:   addr,
		onResp: onResp,
		log:    logger,
		flows:  make(map[uint16]*flow),
		byKey:  make(map[FlowKey]uint16),
		stopCh: make(chan struct{}),
	}
}

// Send forwards one UDP payload to dst through the relay. It establishes
// the TCP connection on first use and re-establishes it if it broke.
func (c *Client) Send(key FlowKey, payload []byte) error {
	if len(payload) > maxPayload {
		return fmt.Errorf("udpgw: payload too large (%d bytes)", len(payload))
	}
	c.mu.Lock()
	if !c.running {
		if err := c.connectLocked(); err != nil {
			c.mu.Unlock()
			return err
		}
	}
	id, ok := c.byKey[key]
	var f *flow
	if !ok {
		c.nextID++
		if c.nextID == 0 {
			c.nextID = 1
		}
		id = c.nextID
		f = &flow{key: key, id: id, lastSeen: time.Now(), rebind: true}
		c.flows[id] = f
		c.byKey[key] = id
	} else {
		f = c.flows[id]
		f.lastSeen = time.Now()
	}
	c.mu.Unlock()

	flags := byte(0)
	if f.rebind {
		flags |= flagRebind
		f.rebind = false
	}
	return c.writeMessage(id, flags, net.IP(key.DstIP[:]), key.DstPort, payload)
}

// connectLocked opens the TCP connection and starts the read loop.
// Caller holds c.mu.
func (c *Client) connectLocked() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := c.dial(ctx, "tcp", c.addr)
	if err != nil {
		return fmt.Errorf("udpgw connect %s: %w", c.addr, err)
	}
	c.conn = conn
	c.running = true
	c.wg.Add(1)
	go c.readLoop(conn)
	c.wg.Add(1)
	go c.keepaliveLoop()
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
	_, err := conn.Write(msg)
	if err != nil {
		c.dropConnection()
	}
	return err
}

// readLoop parses incoming udpgw messages and dispatches responses.
func (c *Client) readLoop(conn net.Conn) {
	defer c.wg.Done()
	defer c.dropConnection()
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
		if len(body) < 3+4+2 {
			continue
		}
		payload := body[3+4+2:]
		c.mu.Lock()
		f, ok := c.flows[id]
		c.mu.Unlock()
		if !ok {
			continue
		}
		f.lastSeen = time.Now()
		if c.onResp != nil {
			cp := make([]byte, len(payload))
			copy(cp, payload)
			c.onResp(f.key, cp)
		}
	}
}

// keepaliveLoop sends a keepalive every interval and sweeps idle flows.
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

// dropConnection marks the TCP connection dead; the next Send reconnects.
func (c *Client) dropConnection() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
	c.running = false
	c.flows = make(map[uint16]*flow)
	c.byKey = make(map[FlowKey]uint16)
}

// Stop closes the client and its TCP connection.
func (c *Client) Stop() {
	close(c.stopCh)
	c.mu.Lock()
	if c.conn != nil {
		c.conn.Close()
	}
	c.mu.Unlock()
	c.wg.Wait()
}
