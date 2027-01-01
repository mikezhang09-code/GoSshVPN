//go:build !windows

package tui

import "testing"

func TestReadLineEchoBackspaceEnter(t *testing.T) {
	ch := make(chan string, 16)
	ch <- "t"
	ch <- "o"
	ch <- "\x7f" // backspace removes 'o'
	ch <- "k"
	ch <- "enter"
	line, ok := readLine(ch)
	if !ok {
		t.Fatalf("readLine aborted, want a line")
	}
	if line != "tk" {
		t.Fatalf("line = %q, want %q", line, "tk")
	}
}

func TestReadLineCtrlCAborts(t *testing.T) {
	ch := make(chan string, 16)
	ch <- "a"
	ch <- "b"
	ch <- "ctrl+c"
	if _, ok := readLine(ch); ok {
		t.Fatalf("readLine returned ok, want abort on Ctrl+C")
	}
}

func TestReadLineIgnoresNamedKeys(t *testing.T) {
	ch := make(chan string, 16)
	ch <- "up"
	ch <- "tab"
	ch <- "x"
	ch <- "enter"
	line, ok := readLine(ch)
	if !ok {
		t.Fatalf("readLine aborted, want a line")
	}
	if line != "x" {
		t.Fatalf("line = %q, want %q (named keys ignored)", line, "x")
	}
}

func TestParseKeysCoalesced(t *testing.T) {
	// Several keystrokes in one Read must all come out as keys.
	keys, rest := parseKeys([]byte("aq\x03"))
	if len(rest) != 0 {
		t.Fatalf("rest = %q, want empty", rest)
	}
	want := []string{"a", "q", "ctrl+c"}
	if len(keys) != len(want) {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("keys = %v, want %v", keys, want)
		}
	}
}

func TestParseKeysArrowsAndSplitSequence(t *testing.T) {
	keys, rest := parseKeys([]byte{0x1b, '[', 'A', 'j', 0x1b, '[', 'B'})
	want := []string{"up", "j", "down"}
	if len(keys) != len(want) {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("keys = %v, want %v", keys, want)
		}
	}
	if len(rest) != 0 {
		t.Fatalf("rest = %q, want empty", rest)
	}

	// An escape sequence split across two reads: the first half is
	// held as rest, the second half completes it.
	keys, rest = parseKeys([]byte{0x1b, '['})
	if len(keys) != 0 || len(rest) != 2 {
		t.Fatalf("keys = %v rest = %q, want no keys and 2 rest bytes", keys, rest)
	}
	keys, rest = parseKeys(append(rest, 'A'))
	if len(keys) != 1 || keys[0] != "up" || len(rest) != 0 {
		t.Fatalf("keys = %v rest = %q, want [up] and empty rest", keys, rest)
	}
}

func TestPadRightIgnoresANSI(t *testing.T) {
	if got := padRight(ansiDim+"SSH"+ansiReset, 6); got != ansiDim+"SSH"+ansiReset+"   " {
		t.Fatalf("padRight = %q", got)
	}
	if got := padRight("SSH-ONLY", 8); got != "SSH-ONLY" {
		t.Fatalf("padRight full width = %q", got)
	}
}
