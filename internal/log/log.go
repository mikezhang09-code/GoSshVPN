// Package log provides a tiny leveled logger writing to stdout.
package log

import (
	"fmt"
	"io"
	"os"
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

// Logger writes timestamped, leveled log lines to stdout.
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
}

// New returns a Logger at the given level.
func New(level Level) *Logger { return &Logger{level: level, out: os.Stdout} }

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
	fmt.Fprintf(out, "%s %s %s", l.nowOrNow().Format(time.RFC3339), name, msg)
	for i := 0; i+1 < len(args); i += 2 {
		fmt.Fprintf(out, " %v=%v", args[i], args[i+1])
	}
	fmt.Fprintln(out)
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
// again as a periodic reminder. The message (not the args) is the
// throttle key, so different call sites reporting the same
// failure share one slot — e.g. the flap-trap rebuild retry,
// which fires every 2s while the link is down, logs its first
// failure at once and then at most one reminder per interval
// instead of one WARN per tick (Sprint D, D4-b).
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
