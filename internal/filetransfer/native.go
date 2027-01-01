package filetransfer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/sshnative"
)

// NativeInFlight is the per-file pipeline depth over the native engine:
// 512 x 32 KiB = 16 MiB, the native client's window budget per
// connection. Over OpenSSH the 2 MiB channel window makes more than the
// default 64 chunks pointless.
const NativeInFlight = 512

// ConnectNative opens SFTP over the built-in SSH client instead of an
// `ssh -s sftp` process: one SSH connection per SFTP session, closed
// with it. keyFile is read here; errors are classified like Launch's, so
// a refused login, an unverifiable host key or SFTP turned off on the
// server are rejections (never retried), anything else a lost
// connection.
func ConnectNative(ctx context.Context, cfg sshnative.Config, keyFile string) (*Conn, error) {
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, &connectionError{rejected: true, reason: "The SSH key could not be read: " + err.Error(), err: err}
	}
	cfg.Signer, err = sshnative.ParsePrivateKey(data)
	if err != nil {
		return nil, &connectionError{rejected: true, reason: "The SSH key cannot be used: " + err.Error(), err: err}
	}
	client, err := sshnative.Dial(ctx, cfg)
	if err != nil {
		return nil, classifyNativeError(err)
	}
	ch, err := client.Subsystem(ctx, "sftp")
	if err != nil {
		client.Close()
		return nil, classifyNativeError(err)
	}
	transport := &nativeTransport{ch: ch, client: client}
	result := make(chan struct {
		conn *Conn
		err  error
	}, 1)
	go func() {
		conn, err := NewConn(transport)
		result <- struct {
			conn *Conn
			err  error
		}{conn, err}
	}()
	timer := time.NewTimer(45 * time.Second)
	defer timer.Stop()
	select {
	case res := <-result:
		if res.err != nil {
			_ = transport.Close()
			return nil, classifyNativeError(res.err)
		}
		res.conn.SetInFlight(NativeInFlight)
		return res.conn, nil
	case <-ctx.Done():
		_ = transport.Close()
		return nil, ctx.Err()
	case <-timer.C:
		_ = transport.Close()
		return nil, errors.New("SFTP handshake timed out after 45 seconds")
	}
}

func classifyNativeError(err error) error {
	ce := classifyNativeHop(err)
	var jumpErr *sshnative.JumpError
	if errors.As(err, &jumpErr) && !strings.Contains(ce.reason, jumpErr.Addr) {
		// Say which hop failed.
		ce.reason = "Through the jump host " + jumpErr.Addr + ": " + ce.reason
	}
	return ce
}

func classifyNativeHop(err error) *connectionError {
	var authErr *sshnative.AuthError
	switch {
	case errors.Is(err, sshnative.ErrSubsystemRefused):
		return &connectionError{rejected: true, reason: "SFTP is turned off on this server.", err: err}
	case errors.Is(err, sshnative.ErrHostKeyChanged), errors.Is(err, sshnative.ErrHostKeyUnknown),
		errors.Is(err, sshnative.ErrHostKeyRevoked):
		return &connectionError{rejected: true, reason: "The host key could not be verified: " + err.Error(), err: err}
	case errors.As(err, &authErr):
		return &connectionError{rejected: true, reason: "The login failed: SSH authentication was refused.", err: err}
	}
	return &connectionError{rejected: false, reason: "The SSH connection was lost: " + err.Error(), err: fmt.Errorf("%w: %v", ErrConnectionLost, err)}
}

// nativeTransport is the SFTP byte stream on a native session channel;
// closing it ends the SSH connection too.
type nativeTransport struct {
	ch     net.Conn
	client *sshnative.Client
	once   sync.Once
}

func (n *nativeTransport) Read(b []byte) (int, error)  { return n.ch.Read(b) }
func (n *nativeTransport) Write(b []byte) (int, error) { return n.ch.Write(b) }
func (n *nativeTransport) Close() error {
	n.once.Do(func() {
		_ = n.ch.Close()
		_ = n.client.Close()
	})
	return nil
}
