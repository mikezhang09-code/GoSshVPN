package pool

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// Health probes open and close a channel every round on long-lived
// connections: none of it may stay in the window budget, or a busy
// connection loses its room to grow.
func TestNativeProbesLeaveNoBudget(t *testing.T) {
	s := startNativeSSHD(t)
	echo := nativeEcho(t)
	p := startNativePool(t, s.cfg(t, echo))
	waitFor(t, "both tunnels healthy", 10*time.Second, func() bool { return p.HealthyCount() == 2 })
	for i := 0; i < 30; i++ {
		p.checkAll()
	}
	// Relayed connections too, closed from our side mid-stream.
	src, _ := net.Listen("tcp", "127.0.0.1:0")
	defer src.Close()
	go func() {
		for {
			c, err := src.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write(make([]byte, 8<<20))
			}()
		}
	}()
	for i := 0; i < 10; i++ {
		c, err := p.DialContext(context.Background(), "tcp", src.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.CopyN(io.Discard, c, int64(i)*512*1024)
		c.Close()
	}
	for _, tn := range p.tunnels {
		waitFor(t, "budget released", 5*time.Second, func() bool {
			tn.mu.Lock()
			c := tn.client
			tn.mu.Unlock()
			n, w := c.Stats()
			return n == 0 && w == 0
		})
	}
}
