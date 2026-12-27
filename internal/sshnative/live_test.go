//go:build livevps

package sshnative

// Live checks against real servers, run by hand:
//
//	SSHVPN_LIVE_TARGETS='name user@host:port /path/to/key;...' \
//	SSHVPN_LIVE_KNOWN_HOSTS=/root/.ssh/known_hosts \
//	go test -tags livevps -run TestLive ./internal/sshnative/
//
// Host keys are checked with StrictHostKeyChecking=yes, so nothing is
// written to known_hosts. Each target opens one channel to
// SSHVPN_LIVE_PROBE (default 1.1.1.1:80) and sends an HTTP HEAD.
//
// TestLiveBench downloads SSHVPN_BENCH_URL (an http:// URL as seen from
// the server, e.g. http://127.0.0.1:18091/blob) through one channel of
// SSHVPN_BENCH_TARGET and reports the throughput.

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type liveTarget struct {
	name, user, host string
	port             int
	key              string
}

func parseTargets(t *testing.T, spec string) []liveTarget {
	var out []liveTarget
	for _, item := range strings.Split(spec, ";") {
		f := strings.Fields(item)
		if len(f) != 3 {
			continue
		}
		at := strings.LastIndex(f[1], "@")
		host, portStr, err := net.SplitHostPort(f[1][at+1:])
		if at < 0 || err != nil {
			t.Fatalf("bad target %q", item)
		}
		port, _ := strconv.Atoi(portStr)
		out = append(out, liveTarget{name: f[0], user: f[1][:at], host: host, port: port, key: f[2]})
	}
	return out
}

func liveDial(t *testing.T, tg liveTarget) *Client {
	t.Helper()
	data, err := os.ReadFile(tg.key)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := ParsePrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}
	kh := os.Getenv("SSHVPN_LIVE_KNOWN_HOSTS")
	if kh == "" {
		t.Fatal("SSHVPN_LIVE_KNOWN_HOSTS not set")
	}
	start := time.Now()
	c, err := Dial(context.Background(), Config{
		Host: tg.host, Port: tg.port, User: tg.user, Signer: sg,
		KnownHostsFile: kh, HostKeyPolicy: PolicyYes,
		ConnectTimeout: 20 * time.Second,
	})
	if err != nil {
		t.Fatalf("%s: %v", tg.name, err)
	}
	t.Logf("%s: connected in %v (server %s, strict kex %v, rtt %v)",
		tg.name, time.Since(start).Round(time.Millisecond), c.serverVersion, c.strict, c.RTT().Round(time.Millisecond))
	return c
}

func TestLiveConnect(t *testing.T) {
	spec := os.Getenv("SSHVPN_LIVE_TARGETS")
	if spec == "" {
		t.Skip("SSHVPN_LIVE_TARGETS not set")
	}
	probe := os.Getenv("SSHVPN_LIVE_PROBE")
	if probe == "" {
		probe = "1.1.1.1:80"
	}
	for _, tg := range parseTargets(t, spec) {
		t.Run(tg.name, func(t *testing.T) {
			c := liveDial(t, tg)
			defer c.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			ch, err := c.DialTCP(ctx, probe)
			if err != nil {
				t.Fatalf("channel to %s: %v", probe, err)
			}
			defer ch.Close()
			ch.SetDeadline(time.Now().Add(15 * time.Second))
			fmt.Fprintf(ch, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", strings.Split(probe, ":")[0])
			line, err := bufio.NewReader(ch).ReadString('\n')
			if err != nil {
				t.Fatalf("HTTP via %s: %v", probe, err)
			}
			t.Logf("%s: %s via channel: %s", tg.name, probe, strings.TrimSpace(line))
			if err := c.SendKeepAlive(ctx); err != nil {
				t.Fatalf("keepalive: %v", err)
			}
		})
	}
}

func TestLiveBench(t *testing.T) {
	spec := os.Getenv("SSHVPN_BENCH_TARGET")
	rawURL := os.Getenv("SSHVPN_BENCH_URL")
	if spec == "" || rawURL == "" {
		t.Skip("SSHVPN_BENCH_TARGET / SSHVPN_BENCH_URL not set")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	runs := 3
	if v, err := strconv.Atoi(os.Getenv("SSHVPN_BENCH_RUNS")); err == nil && v > 0 {
		runs = v
	}
	streams := 1
	if v, err := strconv.Atoi(os.Getenv("SSHVPN_BENCH_STREAMS")); err == nil && v > 0 {
		streams = v
	}
	tg := parseTargets(t, spec)[0]
	c := liveDial(t, tg)
	defer c.Close()
	var chMu sync.Mutex
	var chans []*channel
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			conn, err := c.DialTCP(ctx, addr)
			if err == nil {
				chMu.Lock()
				chans = append(chans, conn.(*channel))
				chMu.Unlock()
			}
			return conn, err
		},
		DisableCompression: true,
	}
	timeout := 5 * time.Minute
	if d, err := time.ParseDuration(os.Getenv("SSHVPN_BENCH_TIMEOUT")); err == nil {
		timeout = d
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	if os.Getenv("SSHVPN_BENCH_TRACE") != "" {
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
				}
				chMu.Lock()
				var parts []string
				for _, ch := range chans {
					ch.mu.Lock()
					parts = append(parts, fmt.Sprintf("[win %dK recv %dK buf %dK used %dK]",
						ch.windowSize>>10, ch.recvWindow>>10, ch.bufLen>>10, ch.consumed>>10))
					ch.mu.Unlock()
				}
				chMu.Unlock()
				t.Logf("trace: inbuf %dK %s", c.t.br.Buffered()>>10, strings.Join(parts, " "))
			}
		}()
	}
	for i := 0; i < runs; i++ {
		start := time.Now()
		type res struct {
			n   int64
			err error
		}
		results := make(chan res, streams)
		for s := 0; s < streams; s++ {
			go func() {
				resp, err := client.Get(u.String())
				if err != nil {
					results <- res{0, err}
					return
				}
				n, err := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				results <- res{n, err}
			}()
		}
		var total int64
		for s := 0; s < streams; s++ {
			r := <-results
			if r.err != nil {
				t.Fatalf("run %d: %v", i+1, r.err)
			}
			total += r.n
		}
		el := time.Since(start)
		t.Logf("run %d: %d stream(s), %.1f MB in %.2fs = %.2f MB/s (rtt %v)", i+1, streams,
			float64(total)/1e6, el.Seconds(), float64(total)/1e6/el.Seconds(), c.RTT().Round(time.Millisecond))
		chMu.Lock()
		var wins []string
		for _, ch := range chans {
			ch.mu.Lock()
			wins = append(wins, fmt.Sprintf("%dMB", ch.windowSize>>20))
			ch.mu.Unlock()
		}
		chans = nil
		chMu.Unlock()
		t.Logf("run %d: final receive windows %v", i+1, wins)
		tr.CloseIdleConnections()
	}
}
