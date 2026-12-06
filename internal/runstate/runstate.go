// Package runstate is the per-run identity and liveness record for one
// `sshvpn up` invocation (Sprint D, D3 observability).
//
// A run is identified by a run ID that is unique per `up` invocation
// (see NewRunID), and the pool's disconnect counter — the number of
// established tunnels lost since startup — is published alongside it.
// `up` writes the state file next to the pidfile at startup and
// refreshes it whenever the counter changes (Watch); `status` is a
// separate process, so it reads this file instead of talking to the
// running instance. The file is removed on clean shutdown; a stale
// file is never shown, because status only reads it after the
// pidfile check has proven the process alive.
//
// Format (stable, grep-able, one key=value per line; `#` lines are
// comments, unknown keys are ignored so older files still parse):
//
//	# sshvpn run state: written by `sshvpn up`, read by `sshvpn status`.
//	# run_id is unique per `up` invocation (YYYYMMDDTHHMMSS-<pid hex>);
//	# disconnects counts established tunnels lost since startup (each
//	# one is relaunched by the pool supervisor).
//	run_id=20261206T084036-3e8f
//	pid=16015
//	disconnects=2
//
// Example status output:
//
//	sshvpn is running (pid 16015)
//	  run_id: 20261206T084036-3e8f
//	  disconnects: 2
package runstate

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// State is one run's published identity and counters.
type State struct {
	RunID       string
	PID         int
	Disconnects uint64
}

// NewRunID returns the run ID for this `up` invocation:
// local time as YYYYMMDDTHHMMSS plus the process id in hex, e.g.
// 20261206T084036-3e8f. Two invocations differ in pid (a second
// `up` while one is alive is refused by the pidfile guard, and
// Linux pid allocation cycles through pid_max, so the same pid is
// not reused within the same second of the previous holder's exit).
func NewRunID() string {
	return newRunIDAt(time.Now(), os.Getpid())
}

// newRunIDAt is NewRunID over explicit inputs, split out for unit
// testing (a single process calling NewRunID twice in one second
// would legitimately get the same value: same pid, same second).
func newRunIDAt(t time.Time, pid int) string {
	return fmt.Sprintf("%s-%x", t.Format("20060102T150405"), pid)
}

// Path returns the run-state file path for a pidfile: the pidfile
// with its ".pid" suffix replaced by ".run" (or ".run" appended when
// there is no ".pid" suffix), so the state lives next to the pidfile
// in the same directory.
func Path(pidFile string) string {
	if strings.HasSuffix(pidFile, ".pid") {
		return strings.TrimSuffix(pidFile, ".pid") + ".run"
	}
	return pidFile + ".run"
}

// Write stores st at path. The write is atomic (temp file in the
// same directory + rename), so a concurrent `status` read never
// sees a torn file.
func Write(path string, st State) error {
	var sb strings.Builder
	sb.WriteString("# sshvpn run state: written by `sshvpn up`, read by `sshvpn status`.\n")
	sb.WriteString("# run_id is unique per `up` invocation (YYYYMMDDTHHMMSS-<pid hex>);\n")
	sb.WriteString("# disconnects counts established tunnels lost since startup (each\n")
	sb.WriteString("# one is relaunched by the pool supervisor).\n")
	fmt.Fprintf(&sb, "run_id=%s\n", st.RunID)
	fmt.Fprintf(&sb, "pid=%d\n", st.PID)
	fmt.Fprintf(&sb, "disconnects=%d\n", st.Disconnects)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(sb.String()), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Read parses the run-state file at path. ok is false when the file
// does not exist, is unreadable, or has no run_id line. A missing or
// unparsable disconnects line reads as 0 (older writers did not
// have the field); unknown keys are ignored.
func Read(path string) (State, bool) {
	var st State
	data, err := os.ReadFile(path)
	if err != nil {
		return st, false
	}
	sawRunID := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "run_id":
			st.RunID = strings.TrimSpace(v)
			sawRunID = true
		case "pid":
			st.PID, _ = strconv.Atoi(strings.TrimSpace(v))
		case "disconnects":
			st.Disconnects, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	if !sawRunID {
		return st, false
	}
	return st, true
}

// watchInterval bounds how often Watch re-reads the disconnect
// counter. A variable (not a constant) so tests can shorten it;
// production value is 5s, so `status` lags a disconnect by at most
// 5s. Follows the listenerTimeout test-hook pattern in the pool.
var watchInterval = 5 * time.Second

// Watch refreshes the state file at path whenever the disconnect
// counter changes, until ctx ends. st is the state `up` already
// wrote at startup (disconnects=0), so last starts at 0 and the
// first change rewrites; initialising last from disconnects() here
// would instead lose a disconnect that landed between that write
// and this goroutine starting.
func Watch(ctx context.Context, path string, st State, disconnects func() uint64) {
	var last uint64
	ticker := time.NewTicker(watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n := disconnects(); n != last {
				last = n
				st.Disconnects = n
				_ = Write(path, st)
			}
		}
	}
}
