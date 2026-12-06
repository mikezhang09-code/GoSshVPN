// Tests for the Sprint D D1 sync.Pool reuse of the TUN readLoop's
// 64 KiB read buffer.
package tunmode

import (
	"testing"
	"unsafe"
)

// TestReadBufPoolReuse checks that the read loop's buffer comes back
// from the pool: a Get after a Put should return the same backing
// array instead of allocating a fresh 64 KiB. sync.Pool is allowed
// to drop entries on GC, so a single attempt is not conclusive —
// the round-trip is retried, and the test only fails if reuse is
// never observed (a dropped entry on every one of many rapid,
// allocation-free attempts would mean the pool is not retaining
// anything at all).
func TestReadBufPoolReuse(t *testing.T) {
	for attempt := 0; attempt < 50; attempt++ {
		b1 := getReadBuf()
		if len(b1) != 65535 {
			t.Fatalf("getReadBuf() len = %d, want 65535", len(b1))
		}
		p1 := unsafe.Pointer(&b1[0])
		putReadBuf(b1)
		b2 := getReadBuf()
		reused := unsafe.Pointer(&b2[0]) == p1
		putReadBuf(b2)
		if reused {
			return
		}
	}
	t.Error("getReadBuf() never reused a returned buffer's backing array in 50 attempts")
}

// TestPutReadBufRejectsForeignSizes checks that a slice that is not
// a 64 KiB read buffer is never parked in the pool: a later Get must
// still hand out a full-size buffer.
func TestPutReadBufRejectsForeignSizes(t *testing.T) {
	putReadBuf(make([]byte, 100))
	putReadBuf(nil)
	b := getReadBuf()
	if len(b) != 65535 {
		t.Errorf("getReadBuf() len = %d, want 65535", len(b))
	}
	putReadBuf(b)
}
