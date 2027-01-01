//go:build !windows

package tui

// SSH terminal from the TUI ([s] on the VPS tab): the TUI hands the
// terminal to /usr/bin/ssh for the selected profile and takes it back when
// ssh exits. Unlike `sshvpn ssh`, which replaces the process, ssh runs as a
// child here so the TUI can come back.
//
// Two things make the handoff safe:
//   - keyReader is the TUI's only stdin reader. Before ssh starts it is
//     paused with a handshake, so it is not inside poll/read and cannot
//     steal the first keystrokes meant for ssh.
//   - SIGINT/SIGQUIT are caught (not ignored: ignored dispositions survive
//     exec and would reach ssh) while ssh runs, so a Ctrl+C typed before
//     ssh puts the terminal in raw mode stops ssh but not the TUI.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"sshvpn/internal/sshargs"
)

// keyReader reads stdin, parses keys and sends them to out. pause/resume
// let another program (ssh) own stdin for a while.
type keyReader struct {
	fd      int
	out     chan string
	stop    chan struct{}
	pauseCh chan chan struct{} // request carries the resume channel
	ackCh   chan struct{}
}

func newKeyReader(fd int, out chan string, stop chan struct{}) *keyReader {
	return &keyReader{fd: fd, out: out, stop: stop, pauseCh: make(chan chan struct{}), ackCh: make(chan struct{})}
}

// pollInterval bounds how long pause waits for the reader to notice.
const pollInterval = 50 * time.Millisecond

// run is the reader goroutine. Between reads it checks for a pause
// request; it reads only after poll reports input, so once paused it
// has left poll and read and touches stdin no more until resumed.
func (r *keyReader) run() {
	buf := make([]byte, 64)
	var pending []byte
	for {
		select {
		case resume := <-r.pauseCh:
			if !r.parked(resume) {
				return
			}
			continue
		case <-r.stop:
			return
		default:
		}
		ready, err := waitReadable(r.fd, pollInterval)
		if err != nil {
			close(r.out)
			return
		}
		if !ready {
			continue
		}
		n, err := syscall.Read(r.fd, buf)
		if err == syscall.EINTR || err == syscall.EAGAIN {
			continue
		}
		if err != nil || n <= 0 {
			close(r.out)
			return
		}
		pending = append(pending, buf[:n]...)
		var keys []string
		keys, pending = parseKeys(pending)
		for _, key := range keys {
			for sent := false; !sent; {
				select {
				case r.out <- key:
					sent = true
				case resume := <-r.pauseCh:
					// The consumer pauses us while we wait to hand
					// over a key: park, then keep sending.
					if !r.parked(resume) {
						return
					}
				case <-r.stop:
					return
				}
			}
		}
	}
}

// parked acknowledges a pause and waits for resume; false means stop.
func (r *keyReader) parked(resume chan struct{}) bool {
	r.ackCh <- struct{}{}
	select {
	case <-resume:
		return true
	case <-r.stop:
		return false
	}
}

// pause stops the reader touching stdin and returns the function that
// resumes it. It returns once the reader has acknowledged.
func (r *keyReader) pause() (resume func()) {
	ch := make(chan struct{})
	select {
	case r.pauseCh <- ch:
		<-r.ackCh
	case <-r.stop:
	}
	return func() { close(ch) }
}

// sshExitNeedsPause reports whether ssh's own error output should stay
// on screen: ssh exits 255 when it fails (refused, auth, host key, a
// dropped connection). A remote shell's exit status passes through.
func sshExitNeedsPause(code int) bool { return code == 255 }

// actionSSHSelected opens an interactive ssh session to the selected VPS
// in this terminal and returns to the TUI when it ends. It runs on the
// main loop goroutine, so nothing else reads keys or ticks meanwhile.
func (a *App) actionSSHSelected(reader *keyReader, restoreTerm func(), fd int) {
	a.mu.Lock()
	tab := a.tab
	a.mu.Unlock()
	if tab != tabVPS {
		return
	}
	p, ok := a.selectedProfile()
	if !ok {
		a.setNotice("No VPS selected. Press 'a' to add one.", true)
		return
	}
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		a.setNotice("ssh not found in PATH: "+err.Error(), true)
		return
	}
	args, preview := sshargs.Interactive(p, nil)

	resume := reader.pause()
	a.setSuspended(true)
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGQUIT)

	fmt.Print(ansiAltOff)
	restoreTerm()
	fmt.Printf("sshvpn: SSH terminal to %s (%s). Exit the shell to return to sshvpn.\n", p.Name, preview)

	cmd := exec.Command(sshPath, args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	runErr := cmd.Run()
	code, signaled, startFailed := 0, false, false
	var exitErr *exec.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &exitErr):
		code = exitErr.ExitCode() // -1 when ssh was killed by a signal
		signaled = code == -1
	default:
		startFailed = true
	}
	if startFailed || sshExitNeedsPause(code) {
		fmt.Printf("\nsshvpn: ssh to %s ended: %v. Press Enter to return to sshvpn...", p.Name, runErr)
		waitEnter(fd)
	}

	signal.Stop(sigCh)
	if _, err := makeRaw(fd); err != nil {
		// Leave it to Run's cleanup; the TUI still works line by line.
		a.setNotice("terminal raw mode failed after ssh: "+err.Error(), true)
	}
	fmt.Print(ansiAltOn + "\x1b[2J")
	a.setSuspended(false)
	resume()

	switch {
	case runErr == nil:
		a.setNotice(fmt.Sprintf("SSH session to %s ended", p.Name), false)
	case startFailed:
		a.setNotice(fmt.Sprintf("SSH to %s failed: %v", p.Name, runErr), true)
	case signaled:
		a.setNotice(fmt.Sprintf("SSH to %s interrupted (%v)", p.Name, runErr), true)
	default:
		a.setNotice(fmt.Sprintf("SSH session to %s ended (exit %d)", p.Name, code), sshExitNeedsPause(code))
	}
	a.refresh()
}

// waitEnter reads stdin (cooked mode, reader paused) until a newline.
func waitEnter(fd int) {
	b := make([]byte, 1)
	for {
		n, err := syscall.Read(fd, b)
		if err == syscall.EINTR {
			continue
		}
		if err != nil || n <= 0 || b[0] == '\n' || b[0] == '\r' {
			return
		}
	}
}

func (a *App) setSuspended(v bool) {
	a.mu.Lock()
	a.suspended = v
	a.mu.Unlock()
}
