// Package sshnative is a minimal SSH client written against the Go
// standard library only, used to carry the tunnel pool's TCP streams as
// SSH "direct-tcpip" channels instead of spawning `ssh -D`.
//
// It exists for throughput: OpenSSH's client gives each forwarded
// channel a fixed 2 MB receive window, which caps one download at about
// 2 MB per round trip (≈8 MB/s at 250 ms). Here the window grows with
// the measured round trip.
//
// The protocol subset is deliberately narrow (RFC 4253/4252/4254):
//
//   - key exchange: curve25519-sha256 (+ the @libssh.org alias), with
//     OpenSSH strict KEX (the Terrapin countermeasure) and rekeying;
//   - ciphers: aes128-gcm@openssh.com, aes256-gcm@openssh.com (AEAD, so
//     no separate MAC);
//   - host keys: ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-256/512,
//     checked against known_hosts;
//   - user auth: public key only, from unencrypted keys;
//   - channels: direct-tcpip only; keepalive@openssh.com probes;
//   - one jump host (Config.Jump, like OpenSSH's ProxyJump).
//
// Everything else (agent, certificates, multi-hop jumps, compression,
// password auth, server-initiated channels) is refused or ignored.
package sshnative

import (
	"encoding/binary"
	"errors"
)

// Message numbers (RFC 4250).
const (
	msgDisconnect          = 1
	msgIgnore              = 2
	msgUnimplemented       = 3
	msgDebug               = 4
	msgServiceRequest      = 5
	msgServiceAccept       = 6
	msgExtInfo             = 7
	msgKexInit             = 20
	msgNewKeys             = 21
	msgKexECDHInit         = 30
	msgKexECDHReply        = 31
	msgUserauthRequest     = 50
	msgUserauthFailure     = 51
	msgUserauthSuccess     = 52
	msgUserauthBanner      = 53
	msgGlobalRequest       = 80
	msgRequestSuccess      = 81
	msgRequestFailure      = 82
	msgChannelOpen         = 90
	msgChannelOpenConfirm  = 91
	msgChannelOpenFailure  = 92
	msgChannelWindowAdjust = 93
	msgChannelData         = 94
	msgChannelExtendedData = 95
	msgChannelEOF          = 96
	msgChannelClose        = 97
	msgChannelRequest      = 98
	msgChannelSuccess      = 99
	msgChannelFailure      = 100
)

var errShort = errors.New("sshnative: malformed message")

// writer builds an SSH wire-format message.
type writer struct{ b []byte }

func (w *writer) byte1(v byte) { w.b = append(w.b, v) }

func (w *writer) bool1(v bool) {
	if v {
		w.b = append(w.b, 1)
	} else {
		w.b = append(w.b, 0)
	}
}

func (w *writer) u32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }

func (w *writer) str(s []byte) {
	w.u32(uint32(len(s)))
	w.b = append(w.b, s...)
}

func (w *writer) strs(s string) {
	w.u32(uint32(len(s)))
	w.b = append(w.b, s...)
}

// mpint writes an unsigned big-endian magnitude as an SSH mpint:
// minimal length, with a leading zero byte when the top bit is set.
func (w *writer) mpint(mag []byte) { w.b = appendMpint(w.b, mag) }

func appendMpint(b, mag []byte) []byte {
	for len(mag) > 0 && mag[0] == 0 {
		mag = mag[1:]
	}
	if len(mag) > 0 && mag[0]&0x80 != 0 {
		b = binary.BigEndian.AppendUint32(b, uint32(len(mag)+1))
		b = append(b, 0)
	} else {
		b = binary.BigEndian.AppendUint32(b, uint32(len(mag)))
	}
	return append(b, mag...)
}

func (w *writer) nameList(names []string) {
	n := 0
	for i, s := range names {
		if i > 0 {
			n++
		}
		n += len(s)
	}
	w.u32(uint32(n))
	for i, s := range names {
		if i > 0 {
			w.b = append(w.b, ',')
		}
		w.b = append(w.b, s...)
	}
}

// reader parses an SSH wire-format message. The first error sticks:
// later reads return zero values, and err reports it.
type reader struct {
	b   []byte
	err error
}

func (r *reader) fail() {
	if r.err == nil {
		r.err = errShort
	}
	r.b = nil
}

func (r *reader) byte1() byte {
	if len(r.b) < 1 {
		r.fail()
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *reader) bool1() bool { return r.byte1() != 0 }

func (r *reader) u32() uint32 {
	if len(r.b) < 4 {
		r.fail()
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) str() []byte {
	n := r.u32()
	if r.err != nil || uint64(n) > uint64(len(r.b)) {
		r.fail()
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

// mpint returns a non-negative mpint's magnitude (leading zeros
// stripped); a negative value is an error.
func (r *reader) mpint() []byte {
	v := r.str()
	if len(v) > 0 && v[0]&0x80 != 0 {
		r.fail()
		return nil
	}
	for len(v) > 0 && v[0] == 0 {
		v = v[1:]
	}
	return v
}

func (r *reader) nameList() []string {
	v := r.str()
	if len(v) == 0 {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i <= len(v); i++ {
		if i == len(v) || v[i] == ',' {
			out = append(out, string(v[start:i]))
			start = i + 1
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
