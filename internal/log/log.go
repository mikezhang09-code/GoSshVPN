// Package log provides a tiny leveled logger writing to stdout with an
// optional in-memory ring buffer of recent formatted lines for live UI/API
// inspection.
package log

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Level is a log severity.
type Level int

const (
	// DebugLevel is the most verbose level.
	DebugLevel Level = iota
	// InfoLevel is the default level.
	InfoLevel
	// WarnLevel is for recoverable problems.
	WarnLevel
	// ErrorLevel is for failures.
	ErrorLevel
)

const defaultRingSize = 200

// Logger writes timestamped, leveled log lines to stdout and retains a
// bounded ring buffer of the most recent lines.
type Logger struct {
	mu    sync.Mutex
	level Level
	// out is the log destination (os.Stdout unless a test
	// overrides it). nil falls back to os.Stdout.
	out io.Writer
	// now returns the current time (time.Now unless a test
	// overrides it, e.g. to drive WarnThrottled deterministically).
	now func() time.Time
	// throttled records the last log time per WarnThrottled
	// message, guarded by mu.
	throttled map[string]time.Time
	// ring holds the most recent formatted log lines for live
	// inspection by the control API and TUI.
	ring     []string
	ringSize int
}

// New returns a Logger at the given level.
func New(level Level) *Logger {
	return &Logger{level: level, out: os.Stdout, ringSize: defaultRingSize}
}

// SetOutput overrides the destination writer (useful for daemon/TUI mode).
func (l *Logger) SetOutput(w io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.out = w
}

// Recent returns up to n most recent log lines (oldest first). If n <= 0,
// all retained lines are returned.
func (l *Logger) Recent(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.ring) == 0 {
		return nil
	}
	if n <= 0 || n >= len(l.ring) {
		out := make([]string, len(l.ring))
		copy(out, l.ring)
		return out
	}
	out := make([]string, n)
	copy(out, l.ring[len(l.ring)-n:])
	return out
}

// ParseLevel maps a config string to a Level; unknown values become Info.
func ParseLevel(s string) Level {
	switch s {
	case "debug":
		return DebugLevel
	case "warn":
		return WarnLevel
	case "error":
		return ErrorLevel
	default:
		return InfoLevel
	}
}

func (l *Logger) log(level Level, name, msg string, args ...any) {
	if level < l.level {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logLocked(name, msg, args...)
}

// logLocked writes one line; the caller holds mu.
func (l *Logger) logLocked(name, msg string, args ...any) {
	out := l.out
	if out == nil {
		out = os.Stdout
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s %s", l.nowOrNow().Format(time.RFC3339), name, msg)
	for i := 0; i+1 < len(args); i += 2 {
		fmt.Fprintf(&sb, " %v=%v", args[i], args[i+1])
	}
	line := sb.String()
	fmt.Fprintln(out, line)

	capSize := l.ringSize
	if capSize <= 0 {
		capSize = defaultRingSize
	}
	if len(l.ring) >= capSize {
		copy(l.ring, l.ring[1:])
		l.ring[len(l.ring)-1] = line
	} else {
		l.ring = append(l.ring, line)
	}
}

// nowOrNow returns the current time, via the test hook when set.
func (l *Logger) nowOrNow() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// Debug logs at debug level.
func (l *Logger) Debug(msg string, args ...any) { l.log(DebugLevel, "DEBUG", msg, args...) }

// Info logs at info level.
func (l *Logger) Info(msg string, args ...any) { l.log(InfoLevel, "INFO", msg, args...) }

// Warn logs at warn level.
func (l *Logger) Warn(msg string, args ...any) { l.log(WarnLevel, "WARN", msg, args...) }

// WarnThrottled logs a warning at most once per interval for a
// given message: the first call logs immediately, repeats within
// the interval are dropped, and a call after the interval logs
// again as a periodic reminder.
func (l *Logger) WarnThrottled(interval time.Duration, msg string, args ...any) {
	if WarnLevel < l.level {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowOrNow()
	if last, ok := l.throttled[msg]; ok && now.Before(last.Add(interval)) {
		return
	}
	if l.throttled == nil {
		l.throttled = make(map[string]time.Time)
	}
	l.throttled[msg] = now
	l.logLocked("WARN", msg, args...)
}

// Error logs at error level.
func (l *Logger) Error(msg string, args ...any) { l.log(ErrorLevel, "ERROR", msg, args...) }
