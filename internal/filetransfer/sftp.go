// Package filetransfer contains the deliberately small SFTP v3 client used
// by the put/get commands.  It speaks SFTP directly so transfers can resume
// inside a file without involving the VPN tunnel or an scp process.
package filetransfer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	packetMax = 256*1024 + 1024

	sshFXFRead  = 0x00000001
	sshFXFWrite = 0x00000002
	sshFXFCreat = 0x00000008
	sshFXFTrunc = 0x00000010
	sshFXFExcl  = 0x00000020

	sshFXOK             = 0
	sshFXEOF            = 1
	sshFXNoSuchFile     = 2
	sshFXPermission     = 3
	sshFXFailure        = 4
	sshFXBadMessage     = 5
	sshFXNoConnection   = 6
	sshFXConnectionLost = 7
	sshFXOpUnsupported  = 8

	sshFilexferInit     = 1
	sshFilexferVersion  = 2
	sshFilexferStatus   = 101
	sshFilexferOpen     = 3
	sshFilexferClose    = 4
	sshFilexferRead     = 5
	sshFilexferWrite    = 6
	sshFilexferLStat    = 7
	sshFilexferFSetStat = 10
	sshFilexferSetStat  = 9
	sshFilexferStat     = 17
	sshFilexferRename   = 18
	sshFilexferReadDir  = 12
	sshFilexferRemove   = 13
	sshFilexferMkdir    = 14
	sshFilexferOpenDir  = 11
	sshFilexferRealPath = 16
	sshFilexferExtended = 200
	sshFilexferHandle   = 102
	sshFilexferData     = 103
	sshFilexferName     = 104
	sshFilexferAttrs    = 105

	attrSize        = 0x00000001
	attrUIDGID      = 0x00000002
	attrPermissions = 0x00000004
	attrACModTime   = 0x00000008
	attrExtended    = 0x80000000
)

var (
	ErrConnectionLost = errors.New("connection lost")
	ErrRejected       = errors.New("connection rejected")
)

// Info is the portable subset of a Unix directory entry that a transfer
// needs. Name and LinkTarget are byte strings carried without UTF-8 repair.
type Info struct {
	Name       string
	Path       string
	Size       uint64
	Mode       os.FileMode
	ModTime    time.Time
	LinkTarget string
}

func (i Info) IsDir() bool     { return i.Mode.IsDir() }
func (i Info) IsSymlink() bool { return i.Mode&os.ModeSymlink != 0 }
func (i Info) IsRegular() bool { return i.Mode.IsRegular() }

type statusError struct {
	Code    uint32
	Message string
}

func (e *statusError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("SFTP request failed (%d)", e.Code)
	}
	return e.Message
}

func (e *statusError) Is(target error) bool {
	return target == ErrConnectionLost && (e.Code == sshFXNoConnection || e.Code == sshFXConnectionLost)
}

func isNoSuch(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.Code == sshFXNoSuchFile
}

type sftpPacket struct {
	typ  byte
	data []byte
}

// Reply is a pipelined SFTP reply. Packet is the reply body after the
// packet type: request ID (4 bytes) followed by the type-specific payload.
// Typ is the SFTP packet type (HANDLE, DATA, NAME, ATTRS, STATUS...).
type Reply struct {
	Typ    byte
	Packet []byte
	Err    error
}

// Conn is one SFTP v3 connection. Its reader is the only goroutine that
// consumes replies; request writes are serialized so packet bytes cannot
// interleave.
type Conn struct {
	rwc io.ReadWriteCloser

	writeMu    sync.Mutex
	pendingMu  sync.Mutex
	pending    map[uint32]chan Reply
	nextID     uint32
	done       chan struct{}
	closeOnce  sync.Once
	readErr    atomic.Value
	extensions map[string]string
	// inFlight is the number of chunks a file copy keeps in flight
	// (0: maxInFlight). Over OpenSSH the 2 MB channel window caps a
	// copy at about 2 MB per round trip, which 64 x 32 KB already
	// fills; a transport with a larger window sets more.
	inFlight int
}

// SetInFlight sets how many chunks a file copy keeps in flight on this
// connection (chunkSize each). n <= 0 restores the default.
func (c *Conn) SetInFlight(n int) { c.inFlight = n }

func (c *Conn) inFlightChunks() int {
	if c == nil || c.inFlight <= 0 {
		return maxInFlight
	}
	return c.inFlight
}

// NewConn performs the SFTP v3 handshake and starts the reply demultiplexer.
// It is useful with an in-process SFTP server in tests. Callers that need a
// deadline should put the call in a goroutine and close rwc on timeout.
func NewConn(rwc io.ReadWriteCloser) (*Conn, error) {
	if rwc == nil {
		return nil, errors.New("nil SFTP transport")
	}
	c := &Conn{rwc: rwc, pending: make(map[uint32]chan Reply), done: make(chan struct{}), extensions: make(map[string]string)}
	if err := c.writePacket(sshFilexferInit, u32(3)); err != nil {
		_ = rwc.Close()
		return nil, err
	}
	p, err := readPacket(rwc)
	if err != nil {
		_ = rwc.Close()
		return nil, fmt.Errorf("SFTP handshake: %w", err)
	}
	if p.typ != sshFilexferVersion || len(p.data) < 4 {
		_ = rwc.Close()
		return nil, errors.New("SFTP handshake: invalid VERSION packet")
	}
	if binary.BigEndian.Uint32(p.data[:4]) != 3 {
		_ = rwc.Close()
		return nil, fmt.Errorf("SFTP handshake: server version %d, need 3", binary.BigEndian.Uint32(p.data[:4]))
	}
	r := newDecoder(p.data[4:])
	for r.remaining() >= 8 {
		name, e1 := r.string()
		value, e2 := r.string()
		if e1 != nil || e2 != nil {
			_ = rwc.Close()
			return nil, errors.New("SFTP handshake: malformed extension")
		}
		c.extensions[name] = value
	}
	go c.readLoop()
	return c, nil
}

func (c *Conn) HasExtension(name string) bool {
	_, ok := c.extensions[name]
	return ok
}

func (c *Conn) Close() error {
	return c.shutdown(ErrConnectionLost)
}

// shutdown marks the connection dead exactly once: future sends fail fast
// instead of registering a request nobody will answer.
func (c *Conn) shutdown(pendingErr error) error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		err = c.rwc.Close()
		c.failPending(pendingErr)
	})
	return err
}

func (c *Conn) readLoop() {
	for {
		p, err := readPacket(c.rwc)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				c.readErr.Store(err)
			}
			_ = c.shutdown(fmt.Errorf("%w: %v", ErrConnectionLost, err))
			return
		}
		if len(p.data) < 4 {
			_ = c.shutdown(fmt.Errorf("%w: SFTP protocol error: reply without request ID", ErrConnectionLost))
			return
		}
		id := binary.BigEndian.Uint32(p.data[:4])
		reply := Reply{Typ: p.typ, Packet: p.data}
		if p.typ == sshFilexferStatus {
			reply.Err = decodeStatus(p.data[4:])
		}
		c.deliver(id, reply)
	}
}

func (c *Conn) deliver(id uint32, reply Reply) {
	c.pendingMu.Lock()
	ch := c.pending[id]
	delete(c.pending, id)
	c.pendingMu.Unlock()
	if ch != nil {
		ch <- reply
		close(ch)
	}
}

func (c *Conn) failPending(err error) {
	c.pendingMu.Lock()
	all := c.pending
	c.pending = make(map[uint32]chan Reply)
	c.pendingMu.Unlock()
	for _, ch := range all {
		ch <- Reply{Err: err}
		close(ch)
	}
}

func (c *Conn) send(typ byte, payload []byte) (<-chan Reply, error) {
	select {
	case <-c.done:
		return nil, ErrConnectionLost
	default:
	}
	id := atomic.AddUint32(&c.nextID, 1)
	body := append(u32(id), payload...)
	ch := make(chan Reply, 1)
	c.pendingMu.Lock()
	c.pending[id] = ch
	c.pendingMu.Unlock()
	if err := c.writePacket(typ, body); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, fmt.Errorf("%w: %v", ErrConnectionLost, err)
	}
	return ch, nil
}

func (c *Conn) request(typ byte, payload []byte) (Reply, error) {
	ch, err := c.send(typ, payload)
	if err != nil {
		return Reply{}, err
	}
	select {
	case r := <-ch:
		return r, r.Err
	case <-c.done:
		return Reply{}, ErrConnectionLost
	}
}

func (c *Conn) writePacket(typ byte, body []byte) error {
	if len(body)+1 > packetMax {
		return errors.New("SFTP packet too large")
	}
	packet := make([]byte, 5+len(body))
	binary.BigEndian.PutUint32(packet, uint32(len(body)+1))
	packet[4] = typ
	copy(packet[5:], body)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	for len(packet) > 0 {
		n, err := c.rwc.Write(packet)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		packet = packet[n:]
	}
	return nil
}

func readPacket(r io.Reader) (sftpPacket, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return sftpPacket{}, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n < 1 || n > packetMax {
		return sftpPacket{}, fmt.Errorf("SFTP protocol error: packet length %d outside 1..%d", n, packetMax)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return sftpPacket{}, err
	}
	return sftpPacket{typ: body[0], data: body[1:]}, nil
}

func decodeStatus(data []byte) error {
	r := newDecoder(data)
	code, err := r.u32()
	if err != nil {
		return errors.New("SFTP protocol error: malformed STATUS")
	}
	msg, err := r.string()
	if err != nil {
		return errors.New("SFTP protocol error: malformed STATUS message")
	}
	if code == sshFXOK {
		return nil
	}
	return &statusError{Code: code, Message: msg}
}

func (c *Conn) handle(reply Reply) (string, error) {
	if reply.Err != nil {
		return "", reply.Err
	}
	if reply.Typ != sshFilexferHandle {
		return "", errors.New("SFTP protocol error: expected HANDLE")
	}
	r := newDecoder(reply.Packet[4:])
	return r.string()
}

// OpenRead opens a remote regular file for offset-addressed reads.
func (c *Conn) OpenRead(name string) (*RemoteFile, error) {
	payload := append(str(name), u32(sshFXFRead)...)
	payload = append(payload, attrs(0, 0, time.Time{})...)
	r, err := c.request(sshFilexferOpen, payload)
	if err != nil {
		return nil, err
	}
	h, err := c.handle(r)
	if err != nil {
		return nil, err
	}
	return &RemoteFile{conn: c, handle: h, readable: true}, nil
}

// OpenWrite opens a remote file. New partials use EXCL and 0600; a resume
// uses WRITE only and therefore retains the partial's existing length.
// The mode argument is the final file mode; the partial itself is always
// created 0600 and only widened by SetInfo just before the rename.
func (c *Conn) OpenWrite(name string, resume bool, _ os.FileMode) (*RemoteFile, error) {
	flags := uint32(sshFXFWrite)
	if !resume {
		flags |= sshFXFCreat | sshFXFExcl
	}
	payload := append(str(name), u32(flags)...)
	payload = append(payload, attrs(0, modeToPerm(0600), time.Time{})...)
	r, err := c.request(sshFilexferOpen, payload)
	if err != nil {
		return nil, err
	}
	h, err := c.handle(r)
	if err != nil {
		return nil, err
	}
	f := &RemoteFile{conn: c, handle: h, writable: true}
	if !resume {
		if err := f.SetInfo(os.FileMode(0600), time.Time{}); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

// RemoteFile is an offset-addressed SFTP handle.
type RemoteFile struct {
	conn               *Conn
	handle             string
	readable, writable bool
	closeOnce          sync.Once
	closeErr           error
}

func (f *RemoteFile) ReadAt(p []byte, off int64) (int, error) {
	if !f.readable {
		return 0, errors.New("SFTP handle is not readable")
	}
	payload := append(str(f.handle), u64(uint64(off))...)
	payload = append(payload, u32(uint32(len(p)))...)
	r, err := f.conn.request(sshFilexferRead, payload)
	if err != nil {
		var se *statusError
		if errors.As(err, &se) && se.Code == sshFXEOF {
			return 0, io.EOF
		}
		return 0, err
	}
	if r.Typ != sshFilexferData {
		return 0, errors.New("SFTP protocol error: expected DATA")
	}
	d := newDecoder(r.Packet[4:])
	b, err := d.bytes()
	if err != nil {
		return 0, err
	}
	if len(b) > len(p) {
		return 0, errors.New("SFTP protocol error: DATA exceeds request")
	}
	copy(p, b)
	return len(b), nil
}

func (f *RemoteFile) WriteAt(p []byte, off int64) (int, error) {
	ch, err := f.WriteAtAsync(p, off)
	if err != nil {
		return 0, err
	}
	select {
	case r := <-ch:
		if r.Err != nil {
			return 0, r.Err
		}
		return len(p), nil
	case <-f.conn.done:
		return 0, ErrConnectionLost
	}
}

// WriteAtAsync issues one WRITE request and returns its reply channel
// without waiting for the server. Issuing writes in offset order while
// many are in flight keeps the partial file contiguous (the server
// applies requests in arrival order) without paying a round trip per
// chunk. The caller must eventually receive from the channel.
func (f *RemoteFile) WriteAtAsync(p []byte, off int64) (<-chan Reply, error) {
	if !f.writable {
		return nil, errors.New("SFTP handle is not writable")
	}
	payload := append(str(f.handle), u64(uint64(off))...)
	payload = append(payload, strBytes(p)...)
	return f.conn.send(sshFilexferWrite, payload)
}

func (f *RemoteFile) SetInfo(mode os.FileMode, modTime time.Time) error {
	data := append(str(f.handle), attrs(0, modeToPerm(mode), modTime)...)
	_, err := f.conn.request(sshFilexferFSetStat, data)
	return err
}

func (f *RemoteFile) Close() error {
	f.closeOnce.Do(func() {
		_, f.closeErr = f.conn.request(sshFilexferClose, str(f.handle))
	})
	return f.closeErr
}

func (c *Conn) stat(name string, lstat bool) (Info, error) {
	typ := byte(sshFilexferStat)
	if lstat {
		typ = sshFilexferLStat
	}
	r, err := c.request(typ, str(name))
	if err != nil {
		return Info{}, err
	}
	if r.Typ != sshFilexferAttrs {
		return Info{}, errors.New("SFTP protocol error: expected ATTRS")
	}
	info, err := decodeAttrs(r.Packet[4:])
	info.Path = name
	if err == nil && lstat && info.IsSymlink() {
		if target, targetErr := c.Stat(name); targetErr == nil {
			info.LinkTarget = name
			info.Size = target.Size
			info.ModTime = target.ModTime
			info.Mode = target.Mode | os.ModeSymlink
		}
	}
	return info, err
}

func (c *Conn) Info(name string) (Info, error) { return c.stat(name, true) }
func (c *Conn) Stat(name string) (Info, error) { return c.stat(name, false) }

func (c *Conn) List(name string) ([]Info, error) {
	r, err := c.request(sshFilexferOpenDir, str(name))
	if err != nil {
		return nil, err
	}
	h, err := c.handle(r)
	if err != nil {
		return nil, err
	}
	defer func() { _, _ = c.request(sshFilexferClose, str(h)) }()
	var out []Info
	for {
		r, err = c.request(sshFilexferReadDir, str(h))
		if err != nil {
			var se *statusError
			if errors.As(err, &se) && se.Code == sshFXEOF {
				return out, nil
			}
			return nil, err
		}
		if r.Typ != sshFilexferName {
			return nil, errors.New("SFTP protocol error: expected NAME")
		}
		d := newDecoder(r.Packet[4:])
		n, err := d.u32()
		if err != nil {
			return nil, err
		}
		for i := uint32(0); i < n; i++ {
			fn, e1 := d.string()
			_, e2 := d.string() // longname, unused
			attrsData, e3 := d.rawAttrs()
			if e1 != nil || e2 != nil || e3 != nil {
				return nil, errors.New("SFTP protocol error: malformed directory entry")
			}
			info, err := decodeAttrs(attrsData)
			if err != nil {
				return nil, err
			}
			if !isSafeName(fn) {
				// sftp-server returns "." and ".."; a name with a slash
				// would escape the folder being listed. Neither is a
				// real entry to copy or browse.
				continue
			}
			info.Name = fn
			info.Path = joinRemote(name, fn)
			if info.IsSymlink() {
				if target, targetErr := c.Stat(info.Path); targetErr == nil {
					info.LinkTarget = info.Path
					info.Size = target.Size
					info.ModTime = target.ModTime
					info.Mode = target.Mode | os.ModeSymlink
				}
			}
			out = append(out, info)
		}
	}
}

func (c *Conn) RealPath(name string) (string, error) {
	r, err := c.request(sshFilexferRealPath, str(name))
	if err != nil {
		return "", err
	}
	if r.Typ != sshFilexferName {
		return "", errors.New("SFTP protocol error: expected REALPATH NAME")
	}
	d := newDecoder(r.Packet[4:])
	n, err := d.u32()
	if err != nil || n == 0 {
		return "", errors.New("SFTP protocol error: malformed REALPATH")
	}
	nameOut, err := d.string()
	return nameOut, err
}

func (c *Conn) Mkdir(name string, mode os.FileMode) error {
	_, err := c.request(sshFilexferMkdir, append(str(name), attrs(0, modeToPerm(mode), time.Time{})...))
	return err
}

func (c *Conn) Remove(name string) error {
	_, err := c.request(sshFilexferRemove, str(name))
	return err
}

func (c *Conn) Rename(oldName, newName string, replace bool) error {
	if replace && c.HasExtension("posix-rename@openssh.com") {
		p := append(str("posix-rename@openssh.com"), str(oldName)...)
		p = append(p, str(newName)...)
		_, err := c.request(sshFilexferExtended, p)
		return err
	}
	if replace {
		_ = c.Remove(newName)
	}
	_, err := c.request(sshFilexferRename, append(str(oldName), str(newName)...))
	return err
}

func (c *Conn) SetInfo(name string, mode os.FileMode, modTime time.Time) error {
	_, err := c.request(sshFilexferSetStat, append(str(name), attrs(0, modeToPerm(mode), modTime)...))
	return err
}

// joinRemote appends one name to a remote directory without cleaning:
// path.Join would resolve ".." and duplicate slashes lexically, changing
// which file the server opens when a component is a symlink.
func joinRemote(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return strings.TrimRight(dir, "/") + "/" + name
}

// isSafeName reports whether a listing entry is a plain name inside the
// listed folder, not "." / ".." or a path escaping it.
func isSafeName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.Contains(name, "/")
}

func modeToPerm(mode os.FileMode) uint32 {
	return uint32(mode.Perm())
}

func attrs(size uint64, perm uint32, mt time.Time) []byte {
	flags := uint32(0)
	var b []byte
	if size != 0 {
		flags |= attrSize
	}
	if perm != 0 {
		flags |= attrPermissions
	}
	if !mt.IsZero() {
		flags |= attrACModTime
	}
	b = u32(flags)
	if flags&attrSize != 0 {
		b = append(b, u64(size)...)
	}
	if flags&attrPermissions != 0 {
		b = append(b, u32(perm)...)
	}
	if flags&attrACModTime != 0 {
		sec := uint32(mt.Unix())
		b = append(b, u32(sec)...)
		b = append(b, u32(sec)...)
	}
	return b
}

func decodeAttrs(data []byte) (Info, error) {
	d := newDecoder(data)
	flags, err := d.u32()
	if err != nil {
		return Info{}, err
	}
	var i Info
	if flags&attrSize != 0 {
		i.Size, err = d.u64()
		if err != nil {
			return i, err
		}
	}
	if flags&attrUIDGID != 0 {
		if _, err = d.u32(); err != nil {
			return i, err
		}
		if _, err = d.u32(); err != nil {
			return i, err
		}
	}
	if flags&attrPermissions != 0 {
		perm, e := d.u32()
		if e != nil {
			return i, e
		}
		i.Mode = fileModeFromPerm(perm)
	}
	if flags&attrACModTime != 0 {
		at, e1 := d.u32()
		mt, e2 := d.u32()
		if e1 != nil || e2 != nil {
			return i, errors.New("malformed timestamps")
		}
		i.ModTime = time.Unix(int64(mt), 0)
		_ = at
	}
	if flags&attrExtended != 0 {
		n, e := d.u32()
		if e != nil {
			return i, e
		}
		for j := uint32(0); j < n; j++ {
			if _, e = d.string(); e != nil {
				return i, e
			}
			if _, e = d.string(); e != nil {
				return i, e
			}
		}
	}
	return i, nil
}

func fileModeFromPerm(p uint32) os.FileMode {
	mode := os.FileMode(p & 0777)
	switch p & 0170000 {
	case 0040000:
		mode |= os.ModeDir
	case 0120000:
		mode |= os.ModeSymlink
	case 0010000:
		mode |= os.ModeNamedPipe
	case 0020000, 0060000:
		mode |= os.ModeDevice
	case 0140000:
		mode |= os.ModeSocket
	case 0100000:
		mode |= 0
	}
	return mode
}

type decoder struct {
	b   []byte
	off int
}

func newDecoder(b []byte) *decoder { return &decoder{b: b} }
func (d *decoder) remaining() int  { return len(d.b) - d.off }
func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || n > d.remaining() {
		return nil, io.ErrUnexpectedEOF
	}
	v := d.b[d.off : d.off+n]
	d.off += n
	return v, nil
}
func (d *decoder) u32() (uint32, error) {
	b, e := d.take(4)
	if e != nil {
		return 0, e
	}
	return binary.BigEndian.Uint32(b), nil
}
func (d *decoder) u64() (uint64, error) {
	b, e := d.take(8)
	if e != nil {
		return 0, e
	}
	return binary.BigEndian.Uint64(b), nil
}
func (d *decoder) string() (string, error) { b, e := d.bytes(); return string(b), e }
func (d *decoder) bytes() ([]byte, error) {
	n, e := d.u32()
	if e != nil {
		return nil, e
	}
	return d.take(int(n))
}
func (d *decoder) rawAttrs() ([]byte, error) {
	start := d.off
	flags, e := d.u32()
	if e != nil {
		return nil, e
	}
	if flags&attrSize != 0 {
		if _, e = d.u64(); e != nil {
			return nil, e
		}
	}
	if flags&attrUIDGID != 0 {
		if _, e = d.u32(); e != nil {
			return nil, e
		}
		if _, e = d.u32(); e != nil {
			return nil, e
		}
	}
	if flags&attrPermissions != 0 {
		if _, e = d.u32(); e != nil {
			return nil, e
		}
	}
	if flags&attrACModTime != 0 {
		if _, e = d.u32(); e != nil {
			return nil, e
		}
		if _, e = d.u32(); e != nil {
			return nil, e
		}
	}
	if flags&attrExtended != 0 {
		n, e := d.u32()
		if e != nil {
			return nil, e
		}
		for i := uint32(0); i < n; i++ {
			if _, e = d.string(); e != nil {
				return nil, e
			}
			if _, e = d.string(); e != nil {
				return nil, e
			}
		}
	}
	return d.b[start:d.off], nil
}

func u32(v uint32) []byte      { var b [4]byte; binary.BigEndian.PutUint32(b[:], v); return b[:] }
func u64(v uint64) []byte      { var b [8]byte; binary.BigEndian.PutUint64(b[:], v); return b[:] }
func str(s string) []byte      { return append(u32(uint32(len(s))), []byte(s)...) }
func strBytes(b []byte) []byte { return append(u32(uint32(len(b))), b...) }
