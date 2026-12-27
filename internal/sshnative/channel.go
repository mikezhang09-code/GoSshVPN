package sshnative

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// OpenError is the server refusing a channel (e.g. the target port is
// closed, or forwarding is disabled).
type OpenError struct {
	Reason uint32
	Msg    string
}

func (e *OpenError) Error() string {
	return fmt.Sprintf("sshnative: channel open refused (reason %d): %s", e.Reason, e.Msg)
}

// Channel open failure reasons (RFC 4254 section 5.1).
const (
	OpenAdministrativelyProhibited = 1
	OpenConnectFailed              = 2
	OpenUnknownChannelType         = 3
	OpenResourceShortage           = 4
)

// channel is one direct-tcpip stream; it implements net.Conn.
type channel struct {
	c        *Client
	localID  uint32
	remoteID uint32
	target   string

	opened chan error // open result, buffered
	reqOK  chan bool  // replies to our want-reply channel requests, buffered

	mu   sync.Mutex
	cond *sync.Cond
	// receive side
	buf        [][]byte
	bufLen     int
	eof        bool   // peer sent EOF (or CLOSE)
	recvWindow uint32 // bytes the peer may still send
	windowSize uint32 // current target window
	consumed   uint32 // read since the last WINDOW_ADJUST
	lastAdjust time.Time
	released   bool // windowSize returned to the connection budget
	// send side
	sendWindow    uint32
	maxPacket     uint32
	eofSent       bool
	closeSent     bool
	closeReceived bool
	err           error // terminal error (connection failure)
	localClosed   bool  // Close called
	abandoned     bool  // open cancelled by the caller

	readDeadline  time.Time
	writeDeadline time.Time
	rTimer        *time.Timer
	wTimer        *time.Timer
}

// DialTCP opens a direct-tcpip channel to addr ("host:port") from the
// server.
func (c *Client) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("sshnative: bad port in %q", addr)
	}
	var extra writer
	extra.strs(host)
	extra.u32(uint32(port))
	extra.strs("127.0.0.1")
	extra.u32(0)
	ch, err := c.openChannel(ctx, "direct-tcpip", extra.b, addr)
	if err != nil {
		return nil, err
	}
	return ch, nil
}

// ErrSubsystemRefused means the server would not start the subsystem
// (for "sftp": SFTP is turned off on the server).
var ErrSubsystemRefused = errors.New("sshnative: server refused the subsystem")

// Subsystem opens a session channel and starts the named subsystem on
// it (e.g. "sftp"). The returned conn is the subsystem's stdin/stdout;
// its stderr is discarded. CloseWrite sends EOF (its stdin closes).
func (c *Client) Subsystem(ctx context.Context, name string) (net.Conn, error) {
	ch, err := c.openChannel(ctx, "session", nil, "subsystem "+name)
	if err != nil {
		return nil, err
	}
	ch.mu.Lock()
	remote := ch.remoteID
	ch.mu.Unlock()
	var w writer
	w.byte1(msgChannelRequest)
	w.u32(remote)
	w.strs("subsystem")
	w.bool1(true)
	w.strs(name)
	if err := c.t.writePacket(w.b); err != nil {
		ch.Close()
		return nil, err
	}
	select {
	case ok := <-ch.reqOK:
		if ok {
			return ch, nil
		}
		ch.Close()
		return nil, fmt.Errorf("%w %q", ErrSubsystemRefused, name)
	case <-c.done:
		ch.Close()
		if err := c.Err(); err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	case <-ctx.Done():
		ch.Close()
		return nil, ctx.Err()
	}
}

// openChannel opens a channel of chanType with type-specific open data
// extra, and waits for the server to confirm it. target labels it
// (RemoteAddr).
func (c *Client) openChannel(ctx context.Context, chanType string, extra []byte, target string) (*channel, error) {
	ch := &channel{c: c, target: target, opened: make(chan error, 1), reqOK: make(chan bool, 1),
		windowSize: c.cfg.InitialWindow, recvWindow: c.cfg.InitialWindow, lastAdjust: time.Now()}
	ch.cond = sync.NewCond(&ch.mu)

	c.mu.Lock()
	if c.closed {
		err := c.closeErr
		c.mu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		return nil, err
	}
	for {
		c.nextID++
		if _, used := c.chans[c.nextID]; !used {
			break
		}
	}
	ch.localID = c.nextID
	c.chans[ch.localID] = ch
	c.mu.Unlock()
	// The initial window is granted even beyond the budget: a new
	// channel must be able to start. Growth is what the budget limits.
	c.budgetMu.Lock()
	c.windowTotal += int64(ch.windowSize)
	c.budgetMu.Unlock()

	var w writer
	w.byte1(msgChannelOpen)
	w.strs(chanType)
	w.u32(ch.localID)
	w.u32(ch.windowSize)
	w.u32(defaultMaxPacket)
	w.b = append(w.b, extra...)
	if err := c.t.writePacket(w.b); err != nil {
		c.removeChannel(ch.localID)
		return nil, err
	}
	select {
	case err := <-ch.opened:
		if err != nil {
			c.removeChannel(ch.localID)
			return nil, err
		}
		return ch, nil
	case <-ctx.Done():
		ch.mu.Lock()
		ch.abandoned = true
		ch.mu.Unlock()
		// If the confirmation already raced in, close it properly.
		select {
		case err := <-ch.opened:
			if err == nil {
				ch.Close()
			} else {
				c.removeChannel(ch.localID)
			}
		default:
		}
		return nil, ctx.Err()
	}
}

func (c *Client) removeChannel(id uint32) {
	c.mu.Lock()
	ch := c.chans[id]
	delete(c.chans, id)
	c.mu.Unlock()
	if ch == nil {
		return
	}
	ch.mu.Lock()
	release := !ch.released
	ch.released = true
	size := ch.windowSize
	ch.mu.Unlock()
	if release {
		c.budgetMu.Lock()
		c.windowTotal -= int64(size)
		c.budgetMu.Unlock()
	}
}

// budget adjusts the connection's window total by want (a channel
// growing, want > 0) and returns how much was granted; shrinking
// (want < 0) always succeeds. Over budget it reports the excess.
func (c *Client) budget(want int64) (granted, over int64) {
	c.budgetMu.Lock()
	defer c.budgetMu.Unlock()
	limit := int64(c.cfg.MaxWindow)
	if want > 0 {
		room := limit - c.windowTotal
		if room < 0 {
			room = 0
		}
		if want > room {
			want = room
		}
	}
	c.windowTotal += want
	if c.windowTotal > limit {
		over = c.windowTotal - limit
	}
	return want, over
}

func (c *Client) dispatchChannel(p []byte) error {
	r := reader{b: p[1:]}
	id := r.u32()
	if r.err != nil {
		return r.err
	}
	c.mu.Lock()
	ch := c.chans[id]
	c.mu.Unlock()
	if ch == nil {
		// Late messages for a channel we already forgot.
		return nil
	}
	switch p[0] {
	case msgChannelOpenConfirm:
		remote := r.u32()
		win := r.u32()
		maxPkt := r.u32()
		if r.err != nil {
			return r.err
		}
		ch.mu.Lock()
		ch.remoteID = remote
		ch.sendWindow = win
		ch.maxPacket = maxPkt
		abandoned := ch.abandoned
		ch.mu.Unlock()
		if abandoned {
			ch.closeLocal(true)
			return nil
		}
		ch.opened <- nil
	case msgChannelOpenFailure:
		reason := r.u32()
		msg := string(r.str())
		c.removeChannel(id)
		ch.opened <- &OpenError{Reason: reason, Msg: msg}
	case msgChannelWindowAdjust:
		n := r.u32()
		ch.mu.Lock()
		if uint64(ch.sendWindow)+uint64(n) > 1<<32-1 {
			ch.sendWindow = 1<<32 - 1
		} else {
			ch.sendWindow += n
		}
		ch.cond.Broadcast()
		ch.mu.Unlock()
	case msgChannelData:
		data := r.str()
		if r.err != nil {
			return r.err
		}
		return ch.deliver(data)
	case msgChannelExtendedData:
		r.u32()
		data := r.str()
		if r.err != nil {
			return r.err
		}
		// stderr of a direct-tcpip channel does not exist; still
		// account for the window it used.
		ch.mu.Lock()
		if uint32(len(data)) > ch.recvWindow {
			ch.mu.Unlock()
			return errors.New("sshnative: peer exceeded channel window")
		}
		ch.recvWindow -= uint32(len(data))
		ch.consumed += uint32(len(data))
		ch.mu.Unlock()
	case msgChannelEOF:
		ch.mu.Lock()
		ch.eof = true
		ch.cond.Broadcast()
		ch.mu.Unlock()
	case msgChannelClose:
		ch.mu.Lock()
		ch.eof = true
		ch.closeReceived = true
		needClose := !ch.closeSent
		ch.closeSent = true
		ch.cond.Broadcast()
		remote := ch.remoteID
		ch.mu.Unlock()
		c.removeChannel(id)
		if needClose {
			var w writer
			w.byte1(msgChannelClose)
			w.u32(remote)
			return c.t.writeNoWait(w.b)
		}
	case msgChannelSuccess, msgChannelFailure:
		// The reply to our want-reply request (subsystem). Only one
		// is ever outstanding per channel; drop anything unexpected.
		select {
		case ch.reqOK <- p[0] == msgChannelSuccess:
		default:
		}
	case msgChannelRequest:
		// Session channels get "exit-status" / "exit-signal" when the
		// subsystem ends (no reply wanted); anything asking for a
		// reply is refused.
		r.str()
		if r.bool1() {
			ch.mu.Lock()
			remote := ch.remoteID
			ch.mu.Unlock()
			var w writer
			w.byte1(msgChannelFailure)
			w.u32(remote)
			return c.t.writeNoWait(w.b)
		}
	}
	return nil
}

// deliver queues received data (read loop).
func (ch *channel) deliver(data []byte) error {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if uint32(len(data)) > ch.recvWindow {
		return errors.New("sshnative: peer exceeded channel window")
	}
	ch.recvWindow -= uint32(len(data))
	if ch.localClosed {
		return nil
	}
	ch.buf = append(ch.buf, data)
	ch.bufLen += len(data)
	ch.cond.Broadcast()
	return nil
}

// abort ends the channel because the connection failed.
func (ch *channel) abort(err error) {
	ch.mu.Lock()
	if ch.err == nil {
		ch.err = err
	}
	ch.cond.Broadcast()
	ch.mu.Unlock()
	select {
	case ch.opened <- err:
	default:
	}
}

func (ch *channel) Read(p []byte) (int, error) {
	ch.mu.Lock()
	for ch.bufLen == 0 {
		switch {
		case ch.localClosed:
			ch.mu.Unlock()
			return 0, net.ErrClosed
		case ch.eof:
			ch.mu.Unlock()
			return 0, io.EOF
		case ch.err != nil:
			err := ch.err
			ch.mu.Unlock()
			return 0, err
		case !ch.readDeadline.IsZero() && !time.Now().Before(ch.readDeadline):
			ch.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		ch.cond.Wait()
	}
	n := 0
	for n < len(p) && len(ch.buf) > 0 {
		k := copy(p[n:], ch.buf[0])
		n += k
		if k == len(ch.buf[0]) {
			ch.buf[0] = nil
			ch.buf = ch.buf[1:]
		} else {
			ch.buf[0] = ch.buf[0][k:]
		}
	}
	ch.bufLen -= n
	ch.consumed += uint32(n)
	adjust := ch.windowAdjustLocked()
	remote := ch.remoteID
	ch.mu.Unlock()
	if adjust > 0 {
		var w writer
		w.byte1(msgChannelWindowAdjust)
		w.u32(remote)
		w.u32(adjust)
		if err := ch.c.t.writePacket(w.b); err != nil {
			return n, nil // the read itself succeeded; the next one reports the error
		}
	}
	return n, nil
}

// windowAdjustLocked decides the next WINDOW_ADJUST once half the
// window has been consumed.
//
// When that took less than two round trips, the window limits
// throughput, so it doubles, as far as the connection's budget allows.
// Window-limited, the credit returned at each half-window arrives
// back a round trip later, so half a window is consumed about once
// per RTT (measured live: 230-300 ms at RTT 242 ms). A threshold of
// one RTT sat exactly on that boundary, and the window stayed at 2 MB
// (about 4 MB/s at 245 ms) whenever jitter put the intervals just
// above it. Two RTTs also grows a window that is half used; the
// connection budget bounds what that costs.
// When the connection is over budget (new channels started with their
// initial windows), a channel above the initial size gives some back by
// returning less than it consumed.
func (ch *channel) windowAdjustLocked() uint32 {
	// After EOF or CLOSE no more data comes, so no credit is needed;
	// and once released, budget changes here would never be returned.
	if ch.eof || ch.closeReceived || ch.localClosed || ch.released {
		return 0
	}
	if ch.consumed < ch.windowSize/2 {
		return 0
	}
	adjust := ch.consumed
	now := time.Now()
	cfg := &ch.c.cfg
	var over int64
	if rtt := ch.c.RTT(); rtt > 0 && now.Sub(ch.lastAdjust) < 2*rtt && ch.windowSize < cfg.MaxWindow {
		want := int64(ch.windowSize)
		if int64(ch.windowSize)+want > int64(cfg.MaxWindow) {
			want = int64(cfg.MaxWindow - ch.windowSize)
		}
		var granted int64
		granted, over = ch.c.budget(want)
		ch.windowSize += uint32(granted)
		adjust += uint32(granted)
	} else {
		_, over = ch.c.budget(0)
	}
	if over > 0 && ch.windowSize > cfg.InitialWindow {
		shrink := int64(ch.windowSize - cfg.InitialWindow)
		if shrink > over {
			shrink = over
		}
		if shrink > int64(adjust) {
			shrink = int64(adjust)
		}
		ch.c.budget(-shrink)
		ch.windowSize -= uint32(shrink)
		adjust -= uint32(shrink)
	}
	ch.lastAdjust = now
	ch.consumed = 0
	ch.recvWindow += adjust
	return adjust
}

func (ch *channel) Write(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		ch.mu.Lock()
		for ch.sendWindow == 0 {
			switch {
			case ch.localClosed || ch.eofSent:
				ch.mu.Unlock()
				return n, net.ErrClosed
			case ch.closeReceived:
				ch.mu.Unlock()
				return n, io.ErrClosedPipe
			case ch.err != nil:
				err := ch.err
				ch.mu.Unlock()
				return n, err
			case !ch.writeDeadline.IsZero() && !time.Now().Before(ch.writeDeadline):
				ch.mu.Unlock()
				return n, os.ErrDeadlineExceeded
			}
			ch.cond.Wait()
		}
		if ch.localClosed || ch.eofSent || ch.closeReceived || ch.err != nil {
			err := ch.err
			if err == nil {
				err = net.ErrClosed
			}
			ch.mu.Unlock()
			return n, err
		}
		k := len(p) - n
		if uint32(k) > ch.sendWindow {
			k = int(ch.sendWindow)
		}
		limit := int(ch.maxPacket)
		if limit <= 0 || limit > defaultMaxPacket {
			limit = defaultMaxPacket
		}
		if k > limit {
			k = limit
		}
		ch.sendWindow -= uint32(k)
		remote := ch.remoteID
		ch.mu.Unlock()
		var w writer
		w.b = make([]byte, 0, 9+k)
		w.byte1(msgChannelData)
		w.u32(remote)
		w.str(p[n : n+k])
		if err := ch.c.t.writePacket(w.b); err != nil {
			return n, err
		}
		n += k
	}
	return n, nil
}

// CloseWrite sends EOF (half-close), as relay code expects of TCP.
func (ch *channel) CloseWrite() error {
	ch.mu.Lock()
	if ch.eofSent || ch.closeSent {
		ch.mu.Unlock()
		return nil
	}
	ch.eofSent = true
	remote := ch.remoteID
	ch.cond.Broadcast()
	ch.mu.Unlock()
	var w writer
	w.byte1(msgChannelEOF)
	w.u32(remote)
	return ch.c.t.writePacket(w.b)
}

func (ch *channel) Close() error { return ch.closeLocal(false) }

// closeLocal closes the channel; fromReader is set on the read loop,
// whose writes must not block during a key exchange.
func (ch *channel) closeLocal(fromReader bool) error {
	ch.mu.Lock()
	if ch.localClosed {
		ch.mu.Unlock()
		return nil
	}
	ch.localClosed = true
	ch.buf = nil
	ch.bufLen = 0
	needClose := !ch.closeSent
	ch.closeSent = true
	remote := ch.remoteID
	received := ch.closeReceived
	if ch.rTimer != nil {
		ch.rTimer.Stop()
	}
	if ch.wTimer != nil {
		ch.wTimer.Stop()
	}
	ch.cond.Broadcast()
	ch.mu.Unlock()
	if received {
		ch.c.removeChannel(ch.localID)
	}
	if needClose {
		var w writer
		w.byte1(msgChannelClose)
		w.u32(remote)
		if fromReader {
			return ch.c.t.writeNoWait(w.b)
		}
		return ch.c.t.writePacket(w.b)
	}
	return nil
}

type chanAddr string

func (a chanAddr) Network() string { return "ssh-direct-tcpip" }
func (a chanAddr) String() string  { return string(a) }

func (ch *channel) LocalAddr() net.Addr {
	return chanAddr("ssh-channel-" + strconv.Itoa(int(ch.localID)))
}
func (ch *channel) RemoteAddr() net.Addr { return chanAddr(ch.target) }

func (ch *channel) SetDeadline(t time.Time) error {
	ch.SetReadDeadline(t)
	return ch.SetWriteDeadline(t)
}

func (ch *channel) SetReadDeadline(t time.Time) error {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	ch.readDeadline = t
	ch.rTimer = ch.armTimer(ch.rTimer, t)
	ch.cond.Broadcast()
	return nil
}

func (ch *channel) SetWriteDeadline(t time.Time) error {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	ch.writeDeadline = t
	ch.wTimer = ch.armTimer(ch.wTimer, t)
	ch.cond.Broadcast()
	return nil
}

// armTimer wakes blocked readers/writers when a deadline passes.
func (ch *channel) armTimer(old *time.Timer, t time.Time) *time.Timer {
	if old != nil {
		old.Stop()
	}
	if t.IsZero() {
		return nil
	}
	return time.AfterFunc(time.Until(t), func() {
		ch.mu.Lock()
		ch.cond.Broadcast()
		ch.mu.Unlock()
	})
}
