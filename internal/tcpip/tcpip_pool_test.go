// Tests for the Sprint D D1 sync.Pool reuse of the TCP/UDP
// pseudo-header scratch buffers.
package tcpip

import (
	"encoding/binary"
	"net"
	"testing"
	"unsafe"
)

// TestPseudoBufPoolReuse checks that a returned buffer is handed out
// again instead of allocating: a Get after a Put should return the
// same backing array. sync.Pool is allowed to drop entries on GC, so
// a single attempt is not conclusive — the round-trip is retried, and
// the test only fails if reuse is never observed (a dropped entry on
// every one of many rapid, allocation-free attempts would mean the
// pool is not retaining anything at all).
func TestPseudoBufPoolReuse(t *testing.T) {
	for attempt := 0; attempt < 50; attempt++ {
		b1 := getPseudoBuf(64)
		if len(b1) != 64 {
			t.Fatalf("getPseudoBuf(64) len = %d, want 64", len(b1))
		}
		p1 := unsafe.Pointer(&b1[0])
		putPseudoBuf(b1)
		b2 := getPseudoBuf(64)
		reused := unsafe.Pointer(&b2[0]) == p1
		putPseudoBuf(b2)
		if reused {
			return
		}
		// A smaller request reuses the same (larger) buffer too.
		b3 := getPseudoBuf(16)
		reused = unsafe.Pointer(&b3[0]) == p1
		putPseudoBuf(b3)
		if reused {
			return
		}
	}
	t.Error("getPseudoBuf never reused a returned buffer's backing array in 50 attempts")
}

// TestPseudoBufPoolTooSmallAllocates checks that a request larger than
// the pooled buffer gets a fresh, correctly sized buffer instead of
// an undersized one.
func TestPseudoBufPoolTooSmallAllocates(t *testing.T) {
	b1 := getPseudoBuf(32)
	putPseudoBuf(b1)
	b2 := getPseudoBuf(8192)
	if len(b2) != 8192 {
		t.Fatalf("getPseudoBuf(8192) len = %d, want 8192", len(b2))
	}
	if cap(b2) < 8192 {
		t.Fatalf("getPseudoBuf(8192) cap = %d, want >= 8192", cap(b2))
	}
	putPseudoBuf(b2)
}

// TestPseudoBufPoolDropsOversized checks that a buffer larger than a
// full-size IP packet plus pseudo-header is not retained: the pool
// must not pin a jumbo allocation forever.
func TestPseudoBufPoolDropsOversized(t *testing.T) {
	big := make([]byte, maxPooledPseudoBuf+1024)
	putPseudoBuf(big)
	// Drain whatever the pool holds, then confirm no pooled buffer
	// is oversized.
	for i := 0; i < 4; i++ {
		b := getPseudoBuf(16)
		if cap(b) > maxPooledPseudoBuf {
			t.Errorf("pool retained an oversized buffer (cap %d > %d)", cap(b), maxPooledPseudoBuf)
		}
		putPseudoBuf(b)
	}
}

// TestChecksumsStillCorrect verifies the pooled checksum path still
// produces valid checksums: BuildTCP/BuildUDP must verify (the
// checksum over pseudo-header + segment/datagram sums to zero), and
// two identical builds must agree.
func TestChecksumsStillCorrect(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("10.0.0.2")
	payload := []byte("hello, pooled checksum")
	seg1 := BuildTCP(src, dst, 1234, 80, 1000, 2000, FlagACK|FlagPSH, 65535, nil, payload)
	seg2 := BuildTCP(src, dst, 1234, 80, 1000, 2000, FlagACK|FlagPSH, 65535, nil, payload)
	if string(seg1) != string(seg2) {
		t.Error("identical BuildTCP calls produced different segments")
	}
	if got := tcpChecksum(src, dst, seg1); got != 0 {
		t.Errorf("tcpChecksum over a built segment = %d, want 0 (valid checksum)", got)
	}
	dgram1 := BuildUDP(src, dst, 1234, 53, payload)
	dgram2 := BuildUDP(src, dst, 1234, 53, payload)
	if string(dgram1) != string(dgram2) {
		t.Error("identical BuildUDP calls produced different datagrams")
	}
	// UDP verification must go through the stored checksum, not a
	// zero sum: udpChecksum maps a valid zero to 0xffff (a
	// transmitted zero means "no checksum"), so recomputing over a
	// built datagram returns 0xffff. Zero the stored field and
	// recompute instead — it must match the stored value.
	stored := binary.BigEndian.Uint16(dgram1[6:8])
	zeroed := append([]byte(nil), dgram1...)
	binary.BigEndian.PutUint16(zeroed[6:8], 0)
	if got := udpChecksum(src, dst, zeroed); got != stored {
		t.Errorf("udpChecksum over zeroed datagram = %d, want stored %d", got, stored)
	}
	// Corrupting the payload must break verification both ways.
	bad := BuildTCP(src, dst, 1234, 80, 1000, 2000, FlagACK|FlagPSH, 65535, nil, payload)
	bad[len(bad)-1] ^= 0xff
	if got := tcpChecksum(src, dst, bad); got == 0 {
		t.Error("tcpChecksum over a corrupted segment verified, want nonzero")
	}
	badUDP := append([]byte(nil), dgram1...)
	badUDP[len(badUDP)-1] ^= 0xff
	binary.BigEndian.PutUint16(badUDP[6:8], 0)
	if got := udpChecksum(src, dst, badUDP); got == stored {
		t.Error("udpChecksum over a corrupted datagram matched the stored checksum, want a mismatch")
	}
}
