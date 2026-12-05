// Package proc identifies processes from /proc, so a pid read from a
// pidfile or state file can be checked against the process that
// actually owns it now — a reused pid must not be mistaken for a
// live sshvpn instance.
package proc

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// parseCmdline splits raw /proc/<pid>/cmdline bytes on NUL, dropping
// the trailing empty field the kernel appends after the last
// argument.
func parseCmdline(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	parts := strings.Split(string(data), "\x00")
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return nil
	}
	return parts
}

// IsSSHVPNProcess reports whether pid is the sshvpn binary itself or
// one of its ssh -D children, judged from /proc/<pid>/cmdline.
func IsSSHVPNProcess(pid int) bool {
	return matchSSHVPNArgv(Argv(pid))
}

// matchSSHVPNArgv is the pure cmdline check behind IsSSHVPNProcess,
// split out for unit testing.
//
//   - the sshvpn binary itself: argv[0] basename is "sshvpn"
//   - a pool ssh child: argv[0] basename is "ssh" and the arguments
//     carry the pool's launch signature (-F /dev/null -N -D ...).
//     The -F /dev/null marker matters: a user's own interactive
//     `ssh -N -D` must not be mistaken for a pool child.
func matchSSHVPNArgv(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	switch filepath.Base(argv[0]) {
	case "sshvpn":
		return true
	case "ssh":
		return hasSSHChildSignature(argv[1:])
	default:
		return false
	}
}

// hasSSHChildSignature reports whether args carry the pool's ssh
// launch signature: -N, -D, and -F /dev/null.
func hasSSHChildSignature(args []string) bool {
	var hasN, hasD, hasF bool
	for i, a := range args {
		switch a {
		case "-N":
			hasN = true
		case "-D":
			hasD = true
		case "-F":
			if i+1 < len(args) && args[i+1] == "/dev/null" {
				hasF = true
			}
		}
	}
	return hasN && hasD && hasF
}
