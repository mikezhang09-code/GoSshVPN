// Package log provides a tiny leveled logger writing to stdout.
package log

import (
	"fmt"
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
}

// New returns a Logger at the given level.
func New(level Level) *Logger { return &Logger{level: level} }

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
	fmt.Fprintf(os.Stdout, "%s %s %s", time.Now().Format(time.RFC3339), name, msg)
	for i := 0; i+1 < len(args); i += 2 {
		fmt.Fprintf(os.Stdout, " %v=%v", args[i], args[i+1])
	}
	fmt.Fprintln(os.Stdout)
}

// Debug logs at debug level.
func (l *Logger) Debug(msg string, args ...any) { l.log(DebugLevel, "DEBUG", msg, args...) }

// Info logs at info level.
func (l *Logger) Info(msg string, args ...any) { l.log(InfoLevel, "INFO", msg, args...) }

// Warn logs at warn level.
func (l *Logger) Warn(msg string, args ...any) { l.log(WarnLevel, "WARN", msg, args...) }

// Error logs at error level.
func (l *Logger) Error(msg string, args ...any) { l.log(ErrorLevel, "ERROR", msg, args...) }
