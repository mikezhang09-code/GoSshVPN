package relay

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// shortWriter accepts at most max bytes per Write and reports success,
// modelling a writer that short-writes without an error.
type shortWriter struct {
	buf bytes.Buffer
	max int
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		p = p[:w.max]
	}
	return w.buf.Write(p)
}

func TestCopyCountedCountsBytes(t *testing.T) {
	var counter atomic.Uint64
	src := bytes.NewReader(make([]byte, 100))
	dst := &bytes.Buffer{}
	copyCounted(dst, src, make([]byte, 64*1024), &counter)
	if got := dst.Len(); got != 100 {
		t.Fatalf("dst = %d bytes, want 100", got)
	}
	if got := counter.Load(); got != 100 {
		t.Fatalf("counter = %d, want 100", got)
	}
}

func TestCopyCountedShortWriteStops(t *testing.T) {
	// 64 bytes through a 16-byte buffer and a writer that takes at
	// most 4 bytes per Write: the old loop kept reading and dropped
	// 12 of every 16 bytes (16 bytes written total); the fixed copy
	// stops at the first short write (4 bytes written total).
	var counter atomic.Uint64
	src := bytes.NewReader(make([]byte, 64))
	dst := &shortWriter{max: 4}
	copyCounted(dst, src, make([]byte, 16), &counter)
	if got := dst.buf.Len(); got != 4 {
		t.Fatalf("dst = %d bytes, want 4 (stop at first short write)", got)
	}
	if got := counter.Load(); got != 4 {
		t.Fatalf("counter = %d, want 4", got)
	}
}

func TestRelayCountsTotals(t *testing.T) {
	// Two separate pipes: Relay(p1a, p2a) is the only path between
	// p1b and p2b, so the bytes must flow through the relay (a single
	// net.Pipe pair would connect the ends directly and bypass it).
	txBefore, rxBefore := Totals()
	p1a, p1b := net.Pipe()
	p2a, p2b := net.Pipe()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		Relay(p1a, p2a)
	}()
	msg := []byte("hello")
	writeErr := make(chan error, 1)
	go func() {
		_, err := p1b.Write(msg)
		writeErr <- err
	}()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(p2b, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write: %v", err)
	}
	p1a.Close()
	p1b.Close()
	p2a.Close()
	p2b.Close()
	wg.Wait()
	txAfter, rxAfter := Totals()
	if txAfter-txBefore != uint64(len(msg)) {
		t.Fatalf("TX delta = %d, want %d", txAfter-txBefore, len(msg))
	}
	if rxAfter != rxBefore {
		t.Fatalf("RX delta = %d, want 0", rxAfter-rxBefore)
	}
}
