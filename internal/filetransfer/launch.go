package filetransfer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Launch describes one external SFTP transport. It is deliberately generic
// so tests can use a helper program or pipes without changing Job.
type Launch struct {
	Executable string
	Args       []string
	Env        []string
	Cleanup    func()
}

// Connect starts the launch and performs the SFTP handshake. A refused login
// is returned as a rejected error and is never suitable for reconnecting.
func (l Launch) Connect(ctx context.Context) (*Conn, error) {
	if l.Executable == "" {
		return nil, errors.New("SFTP executable is empty")
	}
	cmd := exec.Command(l.Executable, l.Args...)
	cmd.Env = l.Env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, classifySSHError(err, nil)
	}
	transport := &processTransport{in: stdin, out: stdout, cmd: cmd, stderr: stderr, cleanup: l.Cleanup, stderrDone: make(chan struct{})}
	transport.startStderr()
	result := make(chan struct {
		conn *Conn
		err  error
	}, 1)
	go func() {
		conn, err := NewConn(transport)
		result <- struct {
			conn *Conn
			err  error
		}{conn: conn, err: err}
	}()
	timer := time.NewTimer(45 * time.Second)
	defer timer.Stop()
	select {
	case res := <-result:
		if res.err != nil {
			// ssh writes its refusal ("Permission denied", host key,
			// subsystem) to stderr and exits; the handshake fails as
			// soon as stdout closes, possibly before stderr is read.
			// Wait briefly for the process to finish so a rejected
			// login is never misread as a dropped connection and
			// retried into a server ban.
			transport.waitStderr(time.Second)
			_ = transport.Close()
			return nil, classifySSHError(res.err, transport.stderrBytes())
		}
		transport.conn = res.conn
		return res.conn, nil
	case <-ctx.Done():
		_ = transport.Close()
		return nil, ctx.Err()
	case <-timer.C:
		_ = transport.Close()
		return nil, errors.New("SFTP handshake timed out after 45 seconds")
	}
}

type processTransport struct {
	in         io.WriteCloser
	out        io.ReadCloser
	cmd        *exec.Cmd
	stderr     io.Reader
	cleanup    func()
	conn       *Conn
	mu         sync.Mutex
	closed     bool
	stderrMu   sync.Mutex
	stderrBuf  bytes.Buffer
	stderrDone chan struct{}
}

// startStderr drains ssh's stderr for the life of the process, keeping
// only the last 8 KiB. Stopping at a limit would let the pipe fill and
// block ssh mid-transfer.
func (p *processTransport) startStderr() {
	go func() {
		defer close(p.stderrDone)
		buf := make([]byte, 4096)
		for {
			n, err := p.stderr.Read(buf)
			if n > 0 {
				p.stderrMu.Lock()
				p.stderrBuf.Write(buf[:n])
				if p.stderrBuf.Len() > 8*1024 {
					b := p.stderrBuf.Bytes()
					p.stderrBuf.Reset()
					p.stderrBuf.Write(b[len(b)-8*1024:])
				}
				p.stderrMu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
}

func (p *processTransport) waitStderr(timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.stderrDone:
	case <-timer.C:
	}
}

func (p *processTransport) stderrBytes() []byte {
	p.stderrMu.Lock()
	defer p.stderrMu.Unlock()
	b := append([]byte(nil), p.stderrBuf.Bytes()...)
	if len(b) > 8*1024 {
		b = b[len(b)-8*1024:]
	}
	return b
}

func (p *processTransport) Read(b []byte) (int, error)  { return p.out.Read(b) }
func (p *processTransport) Write(b []byte) (int, error) { return p.in.Write(b) }
func (p *processTransport) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	_ = p.in.Close()
	_ = p.out.Close()
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	if p.cleanup != nil {
		p.cleanup()
	}
	_ = p.cmd.Wait()
	return nil
}

type connectionError struct {
	rejected bool
	reason   string
	err      error
}

func (e *connectionError) Error() string {
	if e.reason != "" {
		return e.reason
	}
	if e.err != nil {
		return e.err.Error()
	}
	return "SSH connection failed"
}
func (e *connectionError) Unwrap() error  { return e.err }
func (e *connectionError) Rejected() bool { return e.rejected }

// IsRejected reports errors that must not trigger an automatic login retry.
// Rejected is a connection failure that retrying will not fix, such as
// an unusable key: reason is shown to the user.
func Rejected(reason string, err error) error {
	return &connectionError{rejected: true, reason: reason, err: err}
}

func IsRejected(err error) bool {
	var ce *connectionError
	return errors.As(err, &ce) && ce.rejected
}

func classifySSHError(err error, stderr []byte) error {
	text := strings.TrimSpace(string(stderr))
	lower := strings.ToLower(text)
	reason := lastLine(text)
	switch {
	case strings.Contains(lower, "subsystem request failed"):
		return &connectionError{rejected: true, reason: "SFTP is turned off on this server."}
	case strings.Contains(lower, "host key verification failed"):
		return &connectionError{rejected: true, reason: "The host key could not be verified."}
	case strings.Contains(lower, "permission denied"), strings.Contains(lower, "too many authentication failures"):
		if reason == "" {
			reason = "SSH authentication was refused."
		}
		return &connectionError{rejected: true, reason: "The login failed: " + reason}
	default:
		if reason == "" && err != nil {
			reason = err.Error()
		}
		return &connectionError{rejected: false, reason: "The SSH connection was lost: " + reason, err: fmt.Errorf("%w: %v", ErrConnectionLost, err)}
	}
}

func lastLine(s string) string {
	parts := strings.Split(strings.TrimSpace(s), "\n")
	if len(parts) == 0 {
		return ""
	}
	return strings.TrimSpace(parts[len(parts)-1])
}
