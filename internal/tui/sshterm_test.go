//go:build !windows

package tui

import (
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

func recvKey(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case k := <-ch:
		return k
	case <-time.After(2 * time.Second):
		t.Fatalf("no key within 2s")
		return ""
	}
}

// While paused, the reader leaves stdin alone: bytes written then are
// still there for the other program (ssh) to read.
func TestKeyReaderPauseLeavesInputForSSH(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	out := make(chan string, 16)
	stop := make(chan struct{})
	defer close(stop)
	kr := newKeyReader(int(r.Fd()), out, stop)
	go kr.run()

	_, _ = w.Write([]byte("ab"))
	if k := recvKey(t, out); k != "a" {
		t.Fatalf("got %q, want a", k)
	}
	if k := recvKey(t, out); k != "b" {
		t.Fatalf("got %q, want b", k)
	}

	resume := kr.pause()
	_, _ = w.Write([]byte("ls\r"))
	time.Sleep(3 * pollInterval)
	buf := make([]byte, 16)
	n, err := syscall.Read(int(r.Fd()), buf)
	if err != nil || string(buf[:n]) != "ls\r" {
		t.Fatalf("paused reader consumed input: read %q err=%v", buf[:n], err)
	}
	select {
	case k := <-out:
		t.Fatalf("paused reader emitted %q", k)
	default:
	}

	resume()
	_, _ = w.Write([]byte("q"))
	if k := recvKey(t, out); k != "q" {
		t.Fatalf("after resume got %q, want q", k)
	}
}

// A pause must not deadlock when the reader is blocked handing a key to
// the main loop (which is the goroutine asking for the pause).
func TestKeyReaderPauseWhileBlockedSending(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	out := make(chan string) // unbuffered: the reader blocks on send
	stop := make(chan struct{})
	defer close(stop)
	kr := newKeyReader(int(r.Fd()), out, stop)
	go kr.run()

	_, _ = w.Write([]byte("xy"))
	time.Sleep(3 * pollInterval)
	done := make(chan func())
	go func() { done <- kr.pause() }()
	var resume func()
	select {
	case resume = <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("pause deadlocked while the reader was sending")
	}
	resume()
	if k := recvKey(t, out); k != "x" {
		t.Fatalf("got %q, want x", k)
	}
	if k := recvKey(t, out); k != "y" {
		t.Fatalf("got %q, want y", k)
	}
}

var ansiRE = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func TestFooterLineFitsWidth(t *testing.T) {
	for _, cols := range []int{60, 80, 100, 120, 200} {
		for _, keys := range [][]footerKey{mainFooter, filesFooter} {
			line := ansiRE.ReplaceAllString(footerLine(keys, cols), "")
			if w := len([]rune(line)); w >= cols {
				t.Fatalf("cols=%d: footer is %d wide: %q", cols, w, line)
			}
		}
	}
	if plain := ansiRE.ReplaceAllString(footerLine(mainFooter, 60), ""); !strings.Contains(plain, "[q] Quit") {
		t.Fatalf("cols=60: footer lacks [q] Quit: %q", plain)
	}
	for _, cols := range []int{80, 120, 200} {
		plain := ansiRE.ReplaceAllString(footerLine(mainFooter, cols), "")
		for _, must := range []string{"[q] Quit", "[e] Edit", "[d] Del", "[s] SSH"} {
			if !strings.Contains(plain, must) {
				t.Fatalf("cols=%d: footer lacks %q: %q", cols, must, plain)
			}
		}
	}
}

func TestSSHExitNeedsPause(t *testing.T) {
	if !sshExitNeedsPause(255) || sshExitNeedsPause(0) || sshExitNeedsPause(1) || sshExitNeedsPause(130) {
		t.Fatalf("only ssh's own failure code 255 should keep the output on screen")
	}
}
