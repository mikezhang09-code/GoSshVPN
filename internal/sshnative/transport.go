package sshnative

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

// maxPacketLen bounds an incoming packet (RFC 4253 requires 35000;
// OpenSSH sends at most 256 KiB).
const maxPacketLen = 256*1024 + 4096

// direction is one direction's packet protection state.
type direction struct {
	aead  cipher.AEAD // nil before the first NEWKEYS
	iv    [12]byte    // fixed 4 bytes + 64-bit invocation counter
	seq   uint32
	bytes uint64 // since the last key exchange
}

func (d *direction) bumpIV() {
	ctr := binary.BigEndian.Uint64(d.iv[4:])
	binary.BigEndian.PutUint64(d.iv[4:], ctr+1)
}

func newGCMDirection(key, iv []byte) (direction, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return direction{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return direction{}, err
	}
	var d direction
	d.aead = aead
	copy(d.iv[:], iv)
	return d, nil
}

// transport is the binary packet protocol over one TCP connection.
// Reads happen on one goroutine at a time (the handshake, then the
// client's read loop); writes are serialised by wmu.
type transport struct {
	conn net.Conn
	br   *bufio.Reader
	in   direction

	wmu  sync.Mutex
	cond *sync.Cond // on wmu: signalled when a key exchange ends
	out  direction
	wbuf []byte
	// kexPending blocks non-kex writes between sending KEXINIT and
	// sending NEWKEYS (RFC 4253 section 7.1).
	kexPending bool
	myKexInit  []byte // our KEXINIT payload while kexPending
	// deferred holds messages the read loop produced during a key
	// exchange; it must not block there (it has to read the server's
	// KEXINIT), so they are sent when the exchange ends.
	deferred [][]byte
	werr     error
}

func newTransport(conn net.Conn) *transport {
	t := &transport{conn: conn, br: bufio.NewReaderSize(conn, 256*1024)}
	t.cond = sync.NewCond(&t.wmu)
	return t
}

// exchangeVersions sends ours and returns the server's identification
// line (without CR LF), skipping any pre-banner lines.
func (t *transport) exchangeVersions(ours string) (string, error) {
	if _, err := io.WriteString(t.conn, ours+"\r\n"); err != nil {
		return "", err
	}
	for i := 0; i < 64; i++ {
		line, err := t.readLine()
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return "", fmt.Errorf("sshnative: unsupported server protocol %q", line)
			}
			return line, nil
		}
	}
	return "", errors.New("sshnative: no SSH identification from server")
}

func (t *transport) readLine() (string, error) {
	var b []byte
	for len(b) < 255 {
		c, err := t.br.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(string(b), "\r"), nil
		}
		b = append(b, c)
	}
	return "", errors.New("sshnative: identification line too long")
}

// writePacket sends one message, waiting out a key exchange in progress.
func (t *transport) writePacket(payload []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	for t.kexPending && t.werr == nil {
		t.cond.Wait()
	}
	return t.writeLocked(payload)
}

// writeNoWait is writePacket for the read loop: during a key exchange
// the message is queued instead of blocking.
func (t *transport) writeNoWait(payload []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if t.kexPending && t.werr == nil {
		t.deferred = append(t.deferred, append([]byte(nil), payload...))
		return nil
	}
	return t.writeLocked(payload)
}

// outBytes is the bytes sent since the last key exchange.
func (t *transport) outBytes() uint64 {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	return t.out.bytes
}

// writeKexPacket sends a key exchange message (allowed while kexPending).
func (t *transport) writeKexPacket(payload []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	return t.writeLocked(payload)
}

func (t *transport) writeLocked(payload []byte) error {
	if t.werr != nil {
		return t.werr
	}
	block := 8
	if t.out.aead != nil {
		block = 16
	}
	// GCM: the 4-byte length is additional data, not encrypted, so
	// only padding_length || payload || padding is block-aligned.
	head := 5
	if t.out.aead != nil {
		head = 1
	}
	pad := block - (head+len(payload))%block
	if pad < 4 {
		pad += block
	}
	plen := 1 + len(payload) + pad
	buf := t.wbuf[:0]
	buf = binary.BigEndian.AppendUint32(buf, uint32(plen))
	buf = append(buf, byte(pad))
	buf = append(buf, payload...)
	padStart := len(buf)
	buf = append(buf, make([]byte, pad)...)
	if _, err := rand.Read(buf[padStart:]); err != nil {
		t.werr = err
		return err
	}
	if t.out.aead != nil {
		// Room for the tag, so Seal works in place without
		// reallocating away from buf.
		tag := t.out.aead.Overhead()
		buf = append(buf, make([]byte, tag)...)[:len(buf)]
		sealed := t.out.aead.Seal(buf[4:4], t.out.iv[:], buf[4:], buf[:4])
		buf = buf[:4+len(sealed)]
		t.out.bumpIV()
	}
	t.wbuf = buf
	t.out.seq++
	t.out.bytes += uint64(len(buf))
	if _, err := t.conn.Write(buf); err != nil {
		t.werr = err
		t.cond.Broadcast()
		return err
	}
	return nil
}

// readPacket returns the next message payload (a fresh slice).
func (t *transport) readPacket() ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(t.br, hdr[:]); err != nil {
		return nil, err
	}
	plen := binary.BigEndian.Uint32(hdr[:])
	if plen < 5 || plen > maxPacketLen {
		return nil, fmt.Errorf("sshnative: bad packet length %d", plen)
	}
	var body []byte
	if t.in.aead != nil {
		if plen%16 != 0 {
			return nil, fmt.Errorf("sshnative: packet length %d not block aligned", plen)
		}
		ct := make([]byte, int(plen)+t.in.aead.Overhead())
		if _, err := io.ReadFull(t.br, ct); err != nil {
			return nil, err
		}
		pt, err := t.in.aead.Open(ct[:0], t.in.iv[:], ct, hdr[:])
		if err != nil {
			return nil, errors.New("sshnative: packet authentication failed")
		}
		t.in.bumpIV()
		body = pt
	} else {
		if (plen+4)%8 != 0 {
			return nil, fmt.Errorf("sshnative: packet length %d not block aligned", plen)
		}
		body = make([]byte, plen)
		if _, err := io.ReadFull(t.br, body); err != nil {
			return nil, err
		}
	}
	pad := int(body[0])
	if pad < 4 || pad >= len(body) {
		return nil, fmt.Errorf("sshnative: bad padding length %d", pad)
	}
	t.in.seq++
	t.in.bytes += uint64(4 + plen)
	payload := body[1 : len(body)-pad]
	if len(payload) == 0 {
		return nil, errors.New("sshnative: empty packet")
	}
	return payload, nil
}

// fail records a fatal write-side error and wakes blocked writers.
func (t *transport) fail(err error) {
	t.wmu.Lock()
	if t.werr == nil {
		t.werr = err
	}
	t.cond.Broadcast()
	t.wmu.Unlock()
}

// disconnectError is the server's SSH_MSG_DISCONNECT.
type disconnectError struct {
	Reason uint32
	Msg    string
}

func (e *disconnectError) Error() string {
	return fmt.Sprintf("sshnative: server disconnected (reason %d): %s", e.Reason, e.Msg)
}

func parseDisconnect(p []byte) error {
	r := reader{b: p[1:]}
	reason := r.u32()
	msg := string(r.str())
	return &disconnectError{Reason: reason, Msg: msg}
}
