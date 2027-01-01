package sshnative

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Version is the client identification sent to servers.
const Version = "SSH-2.0-sshvpn_native"

// Defaults for Config fields left zero.
const (
	DefaultInitialWindow = 2 << 20 // OpenSSH's own channel window
	DefaultMaxWindow     = 16 << 20
	DefaultRekeyBytes    = 1 << 30
	DefaultRekeyInterval = time.Hour
	defaultMaxPacket     = 32 * 1024
)

// Config describes one SSH connection.
type Config struct {
	Host string
	Port int // 0 means 22
	User string
	// Signer is the user key (see ParsePrivateKey).
	Signer Signer
	// KnownHostsFile is where host keys are checked and new ones
	// added; empty means ~/.ssh/known_hosts. /etc/ssh/ssh_known_hosts
	// is also read.
	KnownHostsFile string
	// HostKeyPolicy is PolicyYes, PolicyAcceptNew (default) or PolicyNo.
	HostKeyPolicy string
	// ConnectTimeout bounds TCP connect plus handshake and auth.
	ConnectTimeout time.Duration
	// KeepAliveInterval sends keepalive@openssh.com probes; the
	// connection is closed after KeepAliveCountMax unanswered ones.
	// Zero disables keepalives.
	KeepAliveInterval time.Duration
	KeepAliveCountMax int
	// Receive windows: each channel starts at InitialWindow and grows
	// (doubling) while the window limits its throughput. MaxWindow
	// caps the sum over all channels of the connection, not each one:
	// whatever is granted beyond the path's bandwidth-delay product
	// only queues in the server's socket buffers, and a small VPS
	// runs out of TCP memory and stalls (seen live with 4 streams of
	// 16-32 MB each on a 458 MB VPS).
	InitialWindow uint32
	MaxWindow     uint32
	// Rekey after this many bytes in either direction or this long.
	RekeyBytes    uint64
	RekeyInterval time.Duration
	// Jump, when set, is an SSH jump host (OpenSSH's ProxyJump). Dial
	// connects and logs in to it first (its own key, user and
	// host-key check), has it open a direct-tcpip channel to
	// Host:Port, and runs this connection over that channel. This
	// connection's host key is still checked under Host:Port, and
	// closing it closes the jump connection. One hop only: Jump.Jump
	// is ignored.
	Jump *Config
}

// JumpError is a failure on the way through the jump host: reaching it,
// logging in to it, or its refusal to open the channel to the target.
// It wraps the cause, so errors.As and errors.Is still see AuthError,
// OpenError and the host-key errors.
type JumpError struct {
	Addr string // the jump host, host:port
	Err  error
}

func (e *JumpError) Error() string { return "jump host " + e.Addr + ": " + e.Err.Error() }
func (e *JumpError) Unwrap() error { return e.Err }

// errJumpLost ends a connection whose jump host connection ended.
var errJumpLost = errors.New("sshnative: the jump host connection ended")

func (c *Config) setDefaults() {
	if c.Port == 0 {
		c.Port = 22
	}
	if c.HostKeyPolicy == "" {
		c.HostKeyPolicy = PolicyAcceptNew
	}
	if c.ConnectTimeout == 0 {
		c.ConnectTimeout = 15 * time.Second
	}
	if c.KeepAliveCountMax == 0 {
		c.KeepAliveCountMax = 3
	}
	if c.InitialWindow == 0 {
		c.InitialWindow = DefaultInitialWindow
	}
	if c.MaxWindow == 0 {
		c.MaxWindow = DefaultMaxWindow
	}
	if c.MaxWindow < c.InitialWindow {
		c.MaxWindow = c.InitialWindow
	}
	if c.RekeyBytes == 0 {
		c.RekeyBytes = DefaultRekeyBytes
	}
	if c.RekeyInterval == 0 {
		c.RekeyInterval = DefaultRekeyInterval
	}
	if c.KnownHostsFile == "" {
		if home := homeDir(); home != "" {
			c.KnownHostsFile = filepath.Join(home, ".ssh", "known_hosts")
		}
	}
}

// homeDir is the user's home as OpenSSH finds it: $HOME, else the
// passwd entry (systemd services run without $HOME unless User= is
// set). os/user parses /etc/passwd itself in a CGO_ENABLED=0 build.
func homeDir() string {
	if runtime.GOOS == "windows" {
		// OpenSSH for Windows uses %USERPROFILE%\.ssh, whatever
		// $HOME a shell such as Git Bash may have set.
		if h, err := os.UserHomeDir(); err == nil && h != "" {
			return h
		}
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	if u, err := user.Current(); err == nil {
		return u.HomeDir
	}
	return ""
}

// AuthError means the server refused the key.
type AuthError struct{ Methods []string }

func (e *AuthError) Error() string {
	return fmt.Sprintf("sshnative: permission denied (server allows: %v)", e.Methods)
}

// Client is one authenticated SSH connection.
type Client struct {
	cfg  Config
	t    *transport
	conn net.Conn
	jump *Client // the jump host connection conn runs over, or nil

	clientVersion, serverVersion string
	hostAlgos                    []string
	hostKey, sessionID           []byte
	strict                       bool
	lastKex                      atomic.Int64 // unix nanos of the last key exchange
	kexCount                     atomic.Int32 // completed key exchanges
	rttNanos                     atomic.Int64 // smallest observed round trip

	// budgetMu guards windowTotal, the sum of the open channels'
	// windows. It is taken last: never acquire another lock under it.
	budgetMu    sync.Mutex
	windowTotal int64

	mu       sync.Mutex
	chans    map[uint32]*channel
	nextID   uint32
	replies  []chan bool // pending global request replies, FIFO
	closed   bool
	closeErr error
	done     chan struct{}
}

// Dial connects, exchanges keys, verifies the host key and
// authenticates.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	cfg.setDefaults()
	if cfg.Signer == nil {
		return nil, errors.New("sshnative: no user key")
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()
	target := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var conn net.Conn
	var jump *Client
	var err error
	if cfg.Jump != nil {
		hop := *cfg.Jump
		hop.Jump = nil
		hop.setDefaults()
		hopAddr := net.JoinHostPort(hop.Host, strconv.Itoa(hop.Port))
		if jump, err = Dial(ctx, hop); err != nil {
			return nil, &JumpError{Addr: hopAddr, Err: err}
		}
		if conn, err = jump.DialTCP(ctx, target); err != nil {
			jump.Close()
			return nil, &JumpError{Addr: hopAddr, Err: fmt.Errorf("open a channel to %s: %w", target, err)}
		}
	} else {
		var d net.Dialer
		if conn, err = d.DialContext(ctx, "tcp", target); err != nil {
			return nil, err
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
	}
	c := &Client{
		cfg: cfg, conn: conn, t: newTransport(conn), jump: jump,
		clientVersion: Version,
		chans:         map[uint32]*channel{},
		done:          make(chan struct{}),
	}
	c.hostAlgos = preferKnown(hostKeyAlgos, knownTypesFor(c.knownHostsFiles(), knownHostName(cfg.Host, cfg.Port)))
	// The handshake honours ctx through the connection deadline.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	err = c.handshake()
	if !stop() {
		err = errors.Join(err, ctx.Err())
	}
	if err != nil {
		conn.Close()
		if jump != nil {
			jump.Close()
		}
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if jump != nil {
		// The two connections live and die together.
		go func() {
			select {
			case <-jump.Done():
				c.shutdown(errJumpLost)
			case <-c.done:
				jump.Close()
			}
		}()
	}
	go c.readLoop()
	if cfg.KeepAliveInterval > 0 {
		go c.keepAliveLoop()
	}
	return c, nil
}

// systemKnownHosts is the machine-wide known_hosts file, where
// OpenSSH on each platform keeps it.
func systemKnownHosts() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "ssh", "ssh_known_hosts")
		}
	}
	return "/etc/ssh/ssh_known_hosts"
}

func (c *Client) knownHostsFiles() []string {
	files := []string{systemKnownHosts()}
	if c.cfg.KnownHostsFile != "" {
		files = append([]string{c.cfg.KnownHostsFile}, files...)
	}
	return files
}

func (c *Client) checkHostKey(keyType string, key []byte) error {
	return checkHostKey(c.cfg.KnownHostsFile, c.knownHostsFiles(), c.cfg.HostKeyPolicy, c.cfg.Host, c.cfg.Port, keyType, key)
}

func (c *Client) noteRTT(d time.Duration) {
	for {
		old := c.rttNanos.Load()
		if old != 0 && old <= int64(d) {
			return
		}
		if c.rttNanos.CompareAndSwap(old, int64(d)) {
			return
		}
	}
}

// RTT is the smallest round trip seen (key exchange, keepalives).
func (c *Client) RTT() time.Duration { return time.Duration(c.rttNanos.Load()) }

func (c *Client) handshake() error {
	sv, err := c.t.exchangeVersions(c.clientVersion)
	if err != nil {
		return err
	}
	c.serverVersion = sv
	mine, err := c.sendKexInit(true)
	if err != nil {
		return err
	}
	// Strict KEX requires KEXINIT to be the server's first packet;
	// it is checked once we know the server supports it.
	var theirs []byte
	sawOther := false
	for {
		p, err := c.t.readPacket()
		if err != nil {
			return err
		}
		if p[0] == msgKexInit {
			theirs = p
			break
		}
		if p[0] == msgDisconnect {
			return parseDisconnect(p)
		}
		if p[0] != msgIgnore && p[0] != msgDebug {
			return fmt.Errorf("sshnative: unexpected message %d before KEXINIT", p[0])
		}
		sawOther = true
	}
	if err := c.runKex(mine, theirs, true); err != nil {
		return err
	}
	if c.strict && sawOther {
		return errors.New("sshnative: strict KEX violated (packets before KEXINIT)")
	}
	c.finishKex()
	return c.authenticate()
}

// readAuthMessage reads the next message during authentication,
// handling the ones that may appear in between.
func (c *Client) readAuthMessage() ([]byte, error) {
	for {
		p, err := c.t.readPacket()
		if err != nil {
			return nil, err
		}
		switch p[0] {
		case msgIgnore, msgDebug, msgUnimplemented, msgUserauthBanner:
			continue
		case msgExtInfo:
			c.handleExtInfo(p)
			continue
		case msgDisconnect:
			return nil, parseDisconnect(p)
		}
		return p, nil
	}
}

func (c *Client) handleExtInfo(p []byte) {
	r := reader{b: p[1:]}
	n := r.u32()
	for i := uint32(0); i < n && r.err == nil; i++ {
		name := string(r.str())
		val := r.str()
		if name == "server-sig-algs" {
			if rs, ok := c.cfg.Signer.(*rsaSigner); ok {
				vr := reader{b: append(lenPrefix(len(val)), val...)}
				rs.useSigAlgs(vr.nameList())
			}
		}
	}
}

func lenPrefix(n int) []byte {
	var w writer
	w.u32(uint32(n))
	return w.b
}

func (c *Client) authenticate() error {
	var w writer
	w.byte1(msgServiceRequest)
	w.strs("ssh-userauth")
	if err := c.t.writePacket(w.b); err != nil {
		return err
	}
	p, err := c.readAuthMessage()
	if err != nil {
		return err
	}
	if p[0] != msgServiceAccept {
		return fmt.Errorf("sshnative: ssh-userauth not accepted (message %d)", p[0])
	}
	s := c.cfg.Signer
	pub := s.PublicBlob()
	var signed writer
	signed.str(c.sessionID)
	signed.byte1(msgUserauthRequest)
	signed.strs(c.cfg.User)
	signed.strs("ssh-connection")
	signed.strs("publickey")
	signed.bool1(true)
	signed.strs(s.Algo())
	signed.str(pub)
	sig, err := s.Sign(signed.b)
	if err != nil {
		return err
	}
	req := writer{b: append([]byte(nil), signed.b[4+len(c.sessionID):]...)}
	req.str(sig)
	if err := c.t.writePacket(req.b); err != nil {
		return err
	}
	p, err = c.readAuthMessage()
	if err != nil {
		return err
	}
	switch p[0] {
	case msgUserauthSuccess:
		return nil
	case msgUserauthFailure:
		r := reader{b: p[1:]}
		return &AuthError{Methods: r.nameList()}
	}
	return fmt.Errorf("sshnative: unexpected auth reply %d", p[0])
}

// Stats reports the open channels and the sum of their receive
// windows (the connection's share of the window budget in use).
func (c *Client) Stats() (channels int, window int64) {
	c.mu.Lock()
	channels = len(c.chans)
	c.mu.Unlock()
	c.budgetMu.Lock()
	window = c.windowTotal
	c.budgetMu.Unlock()
	return channels, window
}

// Done is closed when the connection ends; Err then says why.
func (c *Client) Done() <-chan struct{} { return c.done }

// Err is the reason the connection ended (nil while it is up, or after
// a plain Close).
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeErr
}

// Close ends the connection and every channel on it.
func (c *Client) Close() error {
	c.shutdown(nil)
	return nil
}

func (c *Client) shutdown(err error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.closeErr = err
	chans := c.chans
	c.chans = map[uint32]*channel{}
	replies := c.replies
	c.replies = nil
	c.mu.Unlock()
	ferr := err
	if ferr == nil {
		ferr = net.ErrClosed
	}
	c.t.fail(ferr)
	c.conn.Close()
	for _, ch := range chans {
		ch.abort(ferr)
	}
	for _, r := range replies {
		close(r)
	}
	close(c.done)
}

// readLoop dispatches incoming messages until the connection ends.
func (c *Client) readLoop() {
	for {
		p, err := c.t.readPacket()
		if err != nil {
			c.shutdown(err)
			return
		}
		if err := c.dispatch(p); err != nil {
			c.shutdown(err)
			return
		}
		if c.t.in.bytes > c.cfg.RekeyBytes {
			c.startRekey()
		}
	}
}

// startRekey sends our KEXINIT; the exchange completes when the
// server's KEXINIT reaches the read loop.
func (c *Client) startRekey() {
	if _, err := c.sendKexInit(false); err != nil {
		c.shutdown(err)
	}
}

func (c *Client) dispatch(p []byte) error {
	switch p[0] {
	case msgKexInit:
		return c.rekey(p)
	case msgDisconnect:
		return parseDisconnect(p)
	case msgIgnore, msgDebug, msgUnimplemented, msgExtInfo, msgUserauthSuccess, msgUserauthBanner:
		return nil
	case msgGlobalRequest:
		r := reader{b: p[1:]}
		r.str()
		if r.bool1() {
			return c.t.writeNoWait([]byte{msgRequestFailure})
		}
		return nil
	case msgRequestSuccess, msgRequestFailure:
		c.mu.Lock()
		var reply chan bool
		if len(c.replies) > 0 {
			reply = c.replies[0]
			c.replies = c.replies[1:]
		}
		c.mu.Unlock()
		if reply != nil {
			reply <- p[0] == msgRequestSuccess
		}
		return nil
	case msgChannelOpen:
		// Server-initiated channels (forwarded ports, agent) are
		// never requested; refuse them.
		r := reader{b: p[1:]}
		r.str()
		sender := r.u32()
		var w writer
		w.byte1(msgChannelOpenFailure)
		w.u32(sender)
		w.u32(1) // administratively prohibited
		w.strs("not supported")
		w.strs("")
		return c.t.writeNoWait(w.b)
	case msgChannelOpenConfirm, msgChannelOpenFailure, msgChannelWindowAdjust, msgChannelData,
		msgChannelExtendedData, msgChannelEOF, msgChannelClose, msgChannelRequest,
		msgChannelSuccess, msgChannelFailure:
		return c.dispatchChannel(p)
	}
	// Unknown message: tell the server, as RFC 4253 asks.
	var w writer
	w.byte1(msgUnimplemented)
	w.u32(c.t.in.seq - 1)
	return c.t.writeNoWait(w.b)
}

// SendKeepAlive sends one keepalive@openssh.com request and waits for
// the reply (success or failure both prove the server is alive).
func (c *Client) SendKeepAlive(ctx context.Context) error {
	reply := make(chan bool, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.replies = append(c.replies, reply)
	c.mu.Unlock()
	var w writer
	w.byte1(msgGlobalRequest)
	w.strs("keepalive@openssh.com")
	w.bool1(true)
	sent := time.Now()
	if err := c.t.writePacket(w.b); err != nil {
		return err
	}
	select {
	case _, ok := <-reply:
		if !ok {
			return net.ErrClosed
		}
		c.noteRTT(time.Since(sent))
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ErrKeepAliveTimeout ends a connection whose keepalives went unanswered.
var ErrKeepAliveTimeout = errors.New("sshnative: keepalive timeout")

func (c *Client) keepAliveLoop() {
	iv := c.cfg.KeepAliveInterval
	tick := time.NewTicker(iv)
	defer tick.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-tick.C:
		}
		if time.Since(time.Unix(0, c.lastKex.Load())) > c.cfg.RekeyInterval || c.t.outBytes() > c.cfg.RekeyBytes {
			c.startRekey()
		}
		ctx, cancel := context.WithTimeout(context.Background(), iv*time.Duration(c.cfg.KeepAliveCountMax))
		err := c.SendKeepAlive(ctx)
		cancel()
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				err = ErrKeepAliveTimeout
			}
			c.shutdown(err)
			return
		}
	}
}
