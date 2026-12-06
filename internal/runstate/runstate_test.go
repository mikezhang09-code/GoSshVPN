package runstate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var runIDRe = regexp.MustCompile(`^\d{8}T\d{6}-[0-9a-f]+$`)

// TestNewRunIDFormat pins the run ID format: local time as
// YYYYMMDDTHHMMSS plus the pid in lowercase hex, e.g.
// 20261206T084036-3e8f. The format is part of the stable,
// grep-able observability contract (log line, state file, status).
func TestNewRunIDFormat(t *testing.T) {
	id := NewRunID()
	if !runIDRe.MatchString(id) {
		t.Fatalf("NewRunID() = %q, want YYYYMMDDTHHMMSS-<pid hex>", id)
	}
	// The pid suffix is this process's pid in hex.
	if !strings.HasSuffix(id, "-"+fmt.Sprintf("%x", os.Getpid())) {
		t.Fatalf("NewRunID() = %q, want suffix -%x (this pid)", id, os.Getpid())
	}
}

// TestNewRunIDUniqueness pins what makes an ID unique per `up`
// invocation: a different pid in the same second, or the same pid
// in a different second, must give a different ID. (Two calls in
// the same process within one second legitimately collide — same
// pid, same second — so uniqueness is tested on the constructor
// inputs, not on repeated NewRunID calls.)
func TestNewRunIDUniqueness(t *testing.T) {
	now := time.Date(2026, 12, 6, 8, 40, 36, 0, time.Local)
	a := newRunIDAt(now, 1234)
	if b := newRunIDAt(now, 1235); b == a {
		t.Fatalf("same second, pid 1234 vs 1235 gave the same ID %q", a)
	}
	if b := newRunIDAt(now.Add(time.Second), 1234); b == a {
		t.Fatalf("same pid, one second apart gave the same ID %q", a)
	}
	if a != "20261206T084036-4d2" {
		t.Fatalf("newRunIDAt(2026-12-06 08:40:36, 1234) = %q, want 20261206T084036-4d2", a)
	}
}

// TestPathDerivation pins the state-file location: next to the
// pidfile, ".pid" replaced by ".run" (or ".run" appended).
func TestPathDerivation(t *testing.T) {
	cases := []struct{ pidFile, want string }{
		{"sshvpn-default.pid", "sshvpn-default.run"},
		{"/var/run/sshvpn-x.pid", "/var/run/sshvpn-x.run"},
		{"sshvpn.pid", "sshvpn.run"},
		{"noext", "noext.run"},
		{"dir/state.txt", "dir/state.txt.run"},
	}
	for _, c := range cases {
		if got := Path(c.pidFile); got != c.want {
			t.Fatalf("Path(%q) = %q, want %q", c.pidFile, got, c.want)
		}
	}
}

// TestWriteReadRoundTrip pins the state-file format end to end.
func TestWriteReadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshvpn-test.run")
	want := State{RunID: "20261206T084036-3e8f", PID: 16015, Disconnects: 2}
	if err := Write(path, want); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// The file must be human-readable and grep-able: exact lines.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, line := range []string{
		"run_id=20261206T084036-3e8f",
		"pid=16015",
		"disconnects=2",
	} {
		if !strings.Contains(string(data), line+"\n") {
			t.Fatalf("state file %q lacks line %q", string(data), line)
		}
	}
	got, ok := Read(path)
	if !ok {
		t.Fatal("Read returned ok=false for a file just written")
	}
	if got != want {
		t.Fatalf("Read = %+v, want %+v", got, want)
	}
}

// TestReadMissingAndCorrupt: a missing file, a file with no run_id,
// and a file with only comments all read as not-ok, so `status`
// prints "(unknown)" instead of inventing an identity.
func TestReadMissingAndCorrupt(t *testing.T) {
	if _, ok := Read(filepath.Join(t.TempDir(), "missing.run")); ok {
		t.Fatal("Read(missing) returned ok=true")
	}
	dir := t.TempDir()
	noID := filepath.Join(dir, "noid.run")
	if err := os.WriteFile(noID, []byte("pid=7\ndisconnects=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := Read(noID); ok {
		t.Fatal("Read(file without run_id) returned ok=true")
	}
	comments := filepath.Join(dir, "comments.run")
	if err := os.WriteFile(comments, []byte("# only comments\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := Read(comments); ok {
		t.Fatal("Read(comment-only file) returned ok=true")
	}
}

// TestReadTolerant pins forward/backward compatibility: unknown
// keys are ignored, and a missing disconnects line reads as 0
// (older writers did not have the field).
func TestReadTolerant(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.run")
	content := "# comment\nrun_id=20261206T084036-3e8f\npid=9\nfuture_field=zzz\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok := Read(path)
	if !ok {
		t.Fatal("Read returned ok=false for a valid old-format file")
	}
	if got.RunID != "20261206T084036-3e8f" || got.PID != 9 || got.Disconnects != 0 {
		t.Fatalf("Read = %+v, want run_id 20261206T084036-3e8f, pid 9, disconnects 0", got)
	}
}

// TestWatchRefreshesOnCounterChange pins the Watch contract: the
// file is rewritten when (and only when) the counter changes, and
// Watch stops when its context ends.
func TestWatchRefreshesOnCounterChange(t *testing.T) {
	old := watchInterval
	watchInterval = 10 * time.Millisecond
	defer func() { watchInterval = old }()

	path := filepath.Join(t.TempDir(), "sshvpn-test.run")
	st := State{RunID: "20261206T084036-3e8f", PID: 16015}
	if err := Write(path, st); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var counter atomic.Uint64
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Watch(ctx, path, st, counter.Load)

	// No change yet: the file must stay at disconnects=0.
	time.Sleep(50 * time.Millisecond)
	if got, ok := Read(path); !ok || got.Disconnects != 0 {
		t.Fatalf("Read after no change = %+v ok=%v, want disconnects 0", got, ok)
	}
	// Bump the counter: the file must catch up within a few ticks.
	counter.Store(3)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got, ok := Read(path); ok && got.Disconnects == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Watch did not refresh the file to disconnects=3 within 2s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// RunID and PID survive the refresh.
	if got, _ := Read(path); got.RunID != st.RunID || got.PID != st.PID {
		t.Fatalf("Read after refresh = %+v, want run_id %s pid %d", got, st.RunID, st.PID)
	}
	// Cancelling the context stops further refreshes.
	cancel()
	counter.Store(4)
	time.Sleep(50 * time.Millisecond)
	if got, _ := Read(path); got.Disconnects != 3 {
		t.Fatalf("Read after cancel = disconnects %d, want 3 (Watch kept writing?)", got.Disconnects)
	}
}
