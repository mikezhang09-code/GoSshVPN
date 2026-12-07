// Package relay copies bytes between two connections in both directions
// using pooled 64 KiB buffers and tracks real-time aggregate throughput.
package relay

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const copyBufSize = 64 * 1024

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, copyBufSize)
		return &b
	},
}

var (
	totalTX atomic.Uint64 // client -> upstream bytes
	totalRX atomic.Uint64 // upstream -> client bytes
)

// Totals returns cumulative (tx, rx) bytes relayed across all connections.
func Totals() (tx, rx uint64) {
	return totalTX.Load(), totalRX.Load()
}

// copyCounted copies from src to dst using buf, updating counter on every
// chunk so long-lived streams report live throughput. A short write
// (nw < nr with no error) ends the copy: silently continuing would drop
// the unwritten tail and corrupt the stream, and net.Conn.Write only
// short-writes with an error anyway (io.Copy reports ErrShortWrite).
func copyCounted(dst io.Writer, src io.Reader, buf []byte, counter *atomic.Uint64) {
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 {
				counter.Add(uint64(nw))
			}
			if werr != nil || nw < nr {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

// Relay copies data in both directions until both sides are done.
// Convention: a is the local client and b is the remote/tunnel upstream,
// so a->b counts as TX and b->a counts as RX.
// It half-closes each direction so the peer sees EOF and can finish.
func Relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		bp := copyBufPool.Get().(*[]byte)
		copyCounted(b, a, *bp, &totalTX)
		copyBufPool.Put(bp)
		closeWrite(b)
		done <- struct{}{}
	}()
	go func() {
		bp := copyBufPool.Get().(*[]byte)
		copyCounted(a, b, *bp, &totalRX)
		copyBufPool.Put(bp)
		closeWrite(a)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
