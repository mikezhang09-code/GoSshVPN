package proc

import (
	"os"
	"strconv"
	"syscall"
)

// Alive reports whether pid names a live process (kill(pid, 0)).
// A zombie still answers kill 0, so callers that need a real owner
// must also check IsSSHVPNProcess.
func Alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

// Argv returns pid's command line split on NUL bytes. An empty or
// unreadable cmdline (process gone, or a zombie, which has no
// memory left to read) yields nil.
func Argv(pid int) []string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return nil
	}
	return parseCmdline(data)
}
