// Tests for WarnThrottled (Sprint D, D4-b): the first occurrence
// logs, repeats inside the interval are dropped, a call after the
// interval logs again as a reminder, and different messages have
// independent slots. A fake clock drives the throttle
// deterministically, and output is captured in a buffer instead of
// stdout.
package log

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestWarnThrottled(t *testing.T) {
	var buf bytes.Buffer
	now := time.Now()
	l := &Logger{level: InfoLevel, out: &buf, now: func() time.Time { return now }}
	const interval = 30 * time.Second

	// First occurrence logs at once, with its args.
	l.WarnThrottled(interval, "flap", "err", "boom")
	if got := buf.String(); !strings.Contains(got, "flap") || !strings.Contains(got, "boom") {
		t.Fatalf("first occurrence not logged: %q", got)
	}
	// Repeats inside the window are suppressed.
	buf.Reset()
	l.WarnThrottled(interval, "flap", "err", "boom")
	l.WarnThrottled(interval, "flap", "err", "boom")
	if got := buf.String(); got != "" {
		t.Fatalf("repeats within the interval logged: %q", got)
	}
	// Still suppressed just before the interval ends...
	now = now.Add(29 * time.Second)
	l.WarnThrottled(interval, "flap", "err", "boom")
	if got := buf.String(); got != "" {
		t.Fatalf("call at 29s logged: %q", got)
	}
	// ...and one reminder logs once the interval has passed.
	now = now.Add(2 * time.Second) // 31s after the first
	l.WarnThrottled(interval, "flap", "err", "boom")
	if got := buf.String(); !strings.Contains(got, "flap") {
		t.Fatalf("reminder after the interval not logged: %q", got)
	}
	// A different message has its own slot and logs at once.
	buf.Reset()
	l.WarnThrottled(interval, "other", "err", "boom")
	if got := buf.String(); !strings.Contains(got, "other") {
		t.Fatalf("different message not logged immediately: %q", got)
	}
	// Below the warn level nothing logs, throttled or not.
	quiet := &Logger{level: ErrorLevel, out: &buf, now: func() time.Time { return now }}
	buf.Reset()
	quiet.WarnThrottled(interval, "flap", "err", "boom")
	if got := buf.String(); got != "" {
		t.Fatalf("WarnThrottled logged below the warn level: %q", got)
	}
}
