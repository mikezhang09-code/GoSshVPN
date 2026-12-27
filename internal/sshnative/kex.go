package sshnative

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

var (
	kexAlgos     = []string{"curve25519-sha256", "curve25519-sha256@libssh.org"}
	hostKeyAlgos = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"}
	cipherAlgos  = []string{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com"}
	// MACs are not used with AEAD ciphers, but a list must be sent.
	macAlgos = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"}
)

const (
	extInfoClient   = "ext-info-c"
	strictKexClient = "kex-strict-c-v00@openssh.com"
	strictKexServer = "kex-strict-s-v00@openssh.com"
)

func cipherKeyLen(name string) int {
	if name == "aes256-gcm@openssh.com" {
		return 32
	}
	return 16
}

// buildKexInit returns our KEXINIT payload. The ext-info and strict KEX
// markers are only meaningful in the first exchange.
func buildKexInit(first bool, hostAlgos []string) []byte {
	var w writer
	w.byte1(msgKexInit)
	cookie := make([]byte, 16)
	_, _ = rand.Read(cookie)
	w.b = append(w.b, cookie...)
	kex := append([]string(nil), kexAlgos...)
	if first {
		kex = append(kex, extInfoClient, strictKexClient)
	}
	w.nameList(kex)
	w.nameList(hostAlgos)
	w.nameList(cipherAlgos)
	w.nameList(cipherAlgos)
	w.nameList(macAlgos)
	w.nameList(macAlgos)
	w.nameList([]string{"none"})
	w.nameList([]string{"none"})
	w.nameList(nil)
	w.nameList(nil)
	w.bool1(false)
	w.u32(0)
	return w.b
}

type kexInitMsg struct {
	kex, hostKey         []string
	cipherC2S, cipherS2C []string
	compC2S, compS2C     []string
	firstKexFollows      bool
}

func parseKexInit(p []byte) (kexInitMsg, error) {
	var m kexInitMsg
	if len(p) < 17 || p[0] != msgKexInit {
		return m, errShort
	}
	r := reader{b: p[17:]}
	m.kex = r.nameList()
	m.hostKey = r.nameList()
	m.cipherC2S = r.nameList()
	m.cipherS2C = r.nameList()
	r.nameList() // mac c2s
	r.nameList() // mac s2c
	m.compC2S = r.nameList()
	m.compS2C = r.nameList()
	r.nameList()
	r.nameList()
	m.firstKexFollows = r.bool1()
	r.u32()
	return m, r.err
}

func choose(client, server []string, what string) (string, error) {
	for _, c := range client {
		if contains(server, c) {
			return c, nil
		}
	}
	return "", fmt.Errorf("sshnative: no common %s algorithm (server offers %v)", what, server)
}

// preferKnown moves the host key algorithms whose key type known_hosts
// already has for this host to the front, so an existing entry is used
// instead of tripping over a different key type.
func preferKnown(algos, knownTypes []string) []string {
	var first, rest []string
	for _, a := range algos {
		if contains(knownTypes, hostKeyType(a)) {
			first = append(first, a)
		} else {
			rest = append(rest, a)
		}
	}
	return append(first, rest...)
}

// deriveKey implements RFC 4253 section 7.2 with SHA-256.
func deriveKey(kEnc, h, sessionID []byte, letter byte, n int) []byte {
	d := sha256.New()
	d.Write(kEnc)
	d.Write(h)
	d.Write([]byte{letter})
	d.Write(sessionID)
	out := d.Sum(nil)
	for len(out) < n {
		d := sha256.New()
		d.Write(kEnc)
		d.Write(h)
		d.Write(out)
		out = d.Sum(out)
	}
	return out[:n]
}

// readKexMessage reads the next packet during key exchange, skipping
// IGNORE/DEBUG/UNIMPLEMENTED (except during a strict initial exchange,
// where any unexpected message is fatal).
func (c *Client) readKexMessage(want byte, strictInitial bool) ([]byte, error) {
	for {
		p, err := c.t.readPacket()
		if err != nil {
			return nil, err
		}
		switch p[0] {
		case want:
			return p, nil
		case msgDisconnect:
			return nil, parseDisconnect(p)
		case msgIgnore, msgDebug, msgUnimplemented:
			if !strictInitial {
				continue
			}
		}
		return nil, fmt.Errorf("sshnative: unexpected message %d during key exchange (want %d)", p[0], want)
	}
}

// runKex completes a key exchange whose KEXINITs have both been sent:
// mine is ours, theirs the server's. first is the initial exchange.
func (c *Client) runKex(mine, theirs []byte, first bool) error {
	sm, err := parseKexInit(theirs)
	if err != nil {
		return err
	}
	if first {
		c.strict = contains(sm.kex, strictKexServer)
	}
	strictInitial := first && c.strict
	mm, _ := parseKexInit(mine)
	kexAlgo, err := choose(mm.kex, sm.kex, "key exchange")
	if err != nil {
		return err
	}
	hostAlgo, err := choose(mm.hostKey, sm.hostKey, "host key")
	if err != nil {
		return err
	}
	cC2S, err := choose(cipherAlgos, sm.cipherC2S, "cipher (client to server)")
	if err != nil {
		return err
	}
	cS2C, err := choose(cipherAlgos, sm.cipherS2C, "cipher (server to client)")
	if err != nil {
		return err
	}
	if !contains(sm.compC2S, "none") || !contains(sm.compS2C, "none") {
		return errors.New("sshnative: server requires compression")
	}
	if sm.firstKexFollows && (len(sm.kex) == 0 || sm.kex[0] != kexAlgo || len(sm.hostKey) == 0 || sm.hostKey[0] != hostAlgo) {
		// The server guessed wrong: discard its guessed packet.
		if _, err := c.t.readPacket(); err != nil {
			return err
		}
	}
	_ = kexAlgo // both names are the same curve25519-sha256 method

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	qc := priv.PublicKey().Bytes()
	var w writer
	w.byte1(msgKexECDHInit)
	w.str(qc)
	sent := time.Now()
	if err := c.t.writeKexPacket(w.b); err != nil {
		return err
	}
	reply, err := c.readKexMessage(msgKexECDHReply, strictInitial)
	if err != nil {
		return err
	}
	c.noteRTT(time.Since(sent))
	r := reader{b: reply[1:]}
	hostKey := r.str()
	qs := r.str()
	sig := r.str()
	if r.err != nil {
		return r.err
	}
	peer, err := ecdh.X25519().NewPublicKey(qs)
	if err != nil {
		return fmt.Errorf("sshnative: bad server ephemeral key: %w", err)
	}
	secret, err := priv.ECDH(peer)
	if err != nil {
		return fmt.Errorf("sshnative: key agreement: %w", err)
	}
	// RFC 8731: the shared secret is an unsigned big-endian integer.
	kEnc := appendMpint(nil, secret)

	var hw writer
	hw.strs(c.clientVersion)
	hw.strs(c.serverVersion)
	hw.str(mine)
	hw.str(theirs)
	hw.str(hostKey)
	hw.str(qc)
	hw.str(qs)
	hw.b = append(hw.b, kEnc...)
	hsum := sha256.Sum256(hw.b)
	h := hsum[:]

	if err := verifyHostSignature(hostAlgo, hostKey, sig, h); err != nil {
		return err
	}
	if first {
		if err := c.checkHostKey(hostKeyType(hostAlgo), hostKey); err != nil {
			return err
		}
		c.hostKey = append([]byte(nil), hostKey...)
		c.sessionID = append([]byte(nil), h...)
	} else if !bytes.Equal(hostKey, c.hostKey) {
		return errors.New("sshnative: host key changed during rekey")
	}

	ivC := deriveKey(kEnc, h, c.sessionID, 'A', 12)
	ivS := deriveKey(kEnc, h, c.sessionID, 'B', 12)
	keyC := deriveKey(kEnc, h, c.sessionID, 'C', cipherKeyLen(cC2S))
	keyS := deriveKey(kEnc, h, c.sessionID, 'D', cipherKeyLen(cS2C))
	out, err := newGCMDirection(keyC, ivC)
	if err != nil {
		return err
	}
	in, err := newGCMDirection(keyS, ivS)
	if err != nil {
		return err
	}

	// Send NEWKEYS under the old keys, then switch outbound.
	c.t.wmu.Lock()
	err = c.t.writeLocked([]byte{msgNewKeys})
	if err == nil {
		if c.strict {
			out.seq = 0
		} else {
			out.seq = c.t.out.seq
		}
		c.t.out = out
	}
	c.t.wmu.Unlock()
	if err != nil {
		return err
	}
	if _, err := c.readKexMessage(msgNewKeys, strictInitial); err != nil {
		return err
	}
	if c.strict {
		in.seq = 0
	} else {
		in.seq = c.t.in.seq
	}
	c.t.in = in
	c.lastKex.Store(time.Now().UnixNano())
	c.kexCount.Add(1)
	return nil
}

// sendKexInit sends our KEXINIT unless one is already outstanding and
// returns its payload. Non-kex writes block until finishKex.
func (c *Client) sendKexInit(first bool) ([]byte, error) {
	c.t.wmu.Lock()
	defer c.t.wmu.Unlock()
	if c.t.kexPending {
		return c.t.myKexInit, nil
	}
	p := buildKexInit(first, c.hostAlgos)
	if err := c.t.writeLocked(p); err != nil {
		return nil, err
	}
	c.t.kexPending = true
	c.t.myKexInit = p
	return p, nil
}

// finishKex releases writers held by a key exchange.
func (c *Client) finishKex() {
	c.t.wmu.Lock()
	c.t.kexPending = false
	c.t.myKexInit = nil
	c.t.out.bytes = 0
	c.t.in.bytes = 0
	for _, p := range c.t.deferred {
		if err := c.t.writeLocked(p); err != nil {
			break
		}
	}
	c.t.deferred = nil
	c.t.cond.Broadcast()
	c.t.wmu.Unlock()
}

// rekey handles a KEXINIT from the server (server- or client-initiated
// rekey). It runs on the read loop.
func (c *Client) rekey(theirs []byte) error {
	mine, err := c.sendKexInit(false)
	if err != nil {
		return err
	}
	if err := c.runKex(mine, theirs, false); err != nil {
		return err
	}
	c.finishKex()
	return nil
}
