package pool

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/sshjump"
	"sshvpn/internal/sshnative"
)

// Native engine (ssh.engine "native"): each tunnel worker is one
// sshnative.Client connection instead of an `ssh -D` child. The rest
// of the pool — supervision, backoff, generations, health probes,
// least-loaded selection — is shared: launch returns the same "worker
// exited" channel, and dial/probe open a direct-tcpip channel where the
// OpenSSH engine does a SOCKS5 handshake to the child's listener.

// nativeConnectTimeout matches the OpenSSH engine's ConnectTimeout=15
// (TCP connect plus key exchange and auth).
const nativeConnectTimeout = 15 * time.Second

func (p *Pool) native() bool { return p.cfg.EngineOrDefault() == config.EngineNative }

// nativeConfig builds the client config for one launch. The key is
// read on every launch, so a replaced key file is picked up on the
// next reconnect, as with the ssh binary.
func (p *Pool) nativeConfig() (sshnative.Config, error) {
	data, err := os.ReadFile(p.cfg.KeyFile)
	if err != nil {
		return sshnative.Config{}, fmt.Errorf("read key: %w", err)
	}
	signer, err := sshnative.ParsePrivateKey(data)
	if err != nil {
		return sshnative.Config{}, fmt.Errorf("key %s: %w", p.cfg.KeyFile, err)
	}
	cfg := sshnative.Config{
		Host:              p.cfg.Host,
		Port:              p.cfg.Port,
		User:              p.cfg.User,
		Signer:            signer,
		HostKeyPolicy:     p.cfg.StrictHostKeyCheckingMode(),
		ConnectTimeout:    nativeConnectTimeout,
		KeepAliveInterval: time.Duration(p.cfg.ServerAliveInterval) * time.Second,
		KeepAliveCountMax: p.cfg.ServerAliveCountMax,
	}
	if err := sshjump.Native(p.cfg, &cfg); err != nil {
		return sshnative.Config{}, err
	}
	return cfg, nil
}

// launchNative connects one native worker. Like launch, it starts a
// new generation first, and returns a channel that delivers the reason
// the connection ended.
func (p *Pool) launchNative(t *tunnel) (chan error, error) {
	t.nextGeneration()
	cfg, err := p.nativeConfig()
	if err != nil {
		return nil, err
	}
	// Stop aborts a connect in progress.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-p.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	c, err := sshnative.Dial(ctx, cfg)
	if err != nil {
		if p.isStopped() {
			return nil, fmt.Errorf("stopping")
		}
		return nil, err
	}
	// Publish under t.mu, checking stopped there: Stop sets stopped
	// before it walks the tunnels under t.mu, so either it sees this
	// client and closes it, or this sees stopped and closes it.
	t.mu.Lock()
	if p.isStopped() {
		t.mu.Unlock()
		c.Close()
		return nil, fmt.Errorf("stopping")
	}
	t.client = c
	t.mu.Unlock()
	waitCh := make(chan error, 1)
	go func() {
		<-c.Done()
		err := c.Err()
		if err == nil {
			err = errors.New("ssh connection closed")
		}
		waitCh <- err
	}()
	return waitCh, nil
}

// errNotConnected is a dial on a native worker with no connection yet.
var errNotConnected = errors.New("ssh connection not established")

// nativeDial opens a direct-tcpip channel on the worker's connection.
func (p *Pool) nativeDial(ctx context.Context, t *tunnel, address string) (net.Conn, error) {
	t.mu.Lock()
	c := t.client
	t.mu.Unlock()
	if c == nil {
		return nil, fmt.Errorf("tunnel %d: %w", t.id, errNotConnected)
	}
	return c.DialTCP(ctx, address)
}

// tunnelDial is the engine-independent dial used by dialVia and probe.
func (p *Pool) tunnelDial(ctx context.Context, t *tunnel, address string) (net.Conn, error) {
	if p.native() {
		return p.nativeDial(ctx, t, address)
	}
	return socks5Dial(ctx, t.socksAddr, address)
}

// closeNative closes the worker's connection (Stop). Caller holds t.mu.
func (t *tunnel) closeNativeLocked() {
	if t.client != nil {
		t.client.Close()
	}
}
