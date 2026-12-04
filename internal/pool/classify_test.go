package pool

import (
	"errors"
	"testing"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/log"
)

func TestClassifyDialError(t *testing.T) {
	cases := []struct {
		name   string
		err    string
		stderr string
		want   FailClass
	}{
		{"eaddrnotavail", "dial tcp: connect: cannot assign requested address", "", FailLocal},
		{"no route", "ssh: connect to host 158.247.219.151 port 22: No route to host", "", FailLocal},
		{"net unreachable", "dial tcp: connect: network is unreachable", "", FailLocal},
		{"net down", "dial tcp: connect: network is down", "", FailLocal},
		{"localhost refused", "dial tcp 127.0.0.1:23456: connect: connection refused", "", FailLocal},
		{"stderr no route wins", "exit status 255", "ssh: connect to host 158.247.219.151 port 22: No route to host", FailLocal},
		{"auth", "exit status 255", "Permission denied (publickey).", FailRemote},
		{"host key", "exit status 255", "Host key verification failed.", FailRemote},
		{"vps timeout", "dial tcp 158.247.219.151:22: i/o timeout", "", FailRemote},
		{"vps refused", "dial tcp 158.247.219.151:22: connect: connection refused", "", FailRemote},
		{"socks rep", "socks5: connect failed, rep=5", "", FailRemote},
		{"banner timeout", "exit status 255", "Connection timed out during banner exchange", FailRemote},
		{"killed", "signal: killed", "", FailUnknown},
		{"empty", "", "", FailUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.err != "" {
				err = errors.New(tc.err)
			}
			if got := ClassifyDialError(err, tc.stderr); got != tc.want {
				t.Fatalf("ClassifyDialError(%q, %q) = %q, want %q", tc.err, tc.stderr, got, tc.want)
			}
		})
	}
}

func TestRetryDelay(t *testing.T) {
	p := New(config.SSHConfig{}, log.New(log.ParseLevel("error")))
	backoff := time.Second
	var localUntil time.Time
	// Local failures: flat 2s inside the 20s window.
	for i := 0; i < 5; i++ {
		if d := p.retryDelay(FailLocal, &backoff, &localUntil); d != 2*time.Second {
			t.Fatalf("local retry %d: delay = %v, want 2s", i, d)
		}
	}
	if backoff != time.Second {
		t.Fatalf("local retries must not grow the backoff, got %v", backoff)
	}
	// Remote failures: exponential 1s, 2s, 4s...
	backoff = time.Second
	localUntil = time.Time{}
	for i, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		if d := p.retryDelay(FailRemote, &backoff, &localUntil); d != want {
			t.Fatalf("remote retry %d: delay = %v, want %v", i, d, want)
		}
	}
	// A remote failure clears the local window.
	localUntil = time.Now().Add(time.Minute)
	p.retryDelay(FailRemote, &backoff, &localUntil)
	if !localUntil.IsZero() {
		t.Fatalf("remote failure should clear the local window")
	}
}
