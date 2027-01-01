// Package sshjump turns a jump host (config.SSHConfig.Jump) into what
// each SSH engine needs: an OpenSSH ProxyCommand, or the first hop of a
// native connection. Every SSH path (the tunnel pool, file transfer,
// `sshvpn ssh`, vps test) goes through here, so the two hops always get
// the same policy.
package sshjump

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"sshvpn/internal/config"
	"sshvpn/internal/sshnative"
)

// OpenSSHArgs returns the arguments that send an OpenSSH client
// through s's jump host, or nil when s has none:
//
//	-o ProxyCommand=<ssh -F /dev/null ... -W [%h]:%p jump-host>
//
// Not -J: OpenSSH starts a -J hop with none of the outer -o options,
// so it would use the default host-key policy, try any key and could
// ask for a password. This hop gets the same hardening as the outer
// connection: no config file, batch mode, only the jump key, the
// profile's host-key policy and keepalives.
func OpenSSHArgs(s config.SSHConfig) []string {
	cmd, ok := ProxyCommand(s)
	if !ok {
		return nil
	}
	return []string{"-o", "ProxyCommand=" + cmd}
}

// ProxyCommand is the ProxyCommand string for s's jump host.
func ProxyCommand(s config.SSHConfig) (string, bool) {
	j, ok := s.Jump()
	if !ok {
		return "", false
	}
	windows := runtime.GOOS == "windows"
	return joinCommand(hopArgs(s, j, hopSSH(sshPath(), windows)), windows), true
}

// hopSSH is how the command line names the ssh executable. On Windows a
// path that needs quotes would start the line with a quote, which
// cmd.exe /c strips together with the line's last quote, so such a path
// is left to PATH lookup instead (it is the ssh found first on PATH).
func hopSSH(path string, windows bool) string {
	if windows && strings.ContainsAny(path, " \t\"") {
		return "ssh"
	}
	return path
}

// wTarget is the -W argument: OpenSSH fills in the target host and
// port. The brackets keep an IPv6 literal intact.
const wTarget = "[%h]:%p"

func hopArgs(s config.SSHConfig, j config.JumpEndpoint, ssh string) []string {
	interval, count := s.ServerAliveInterval, s.ServerAliveCountMax
	if interval <= 0 {
		interval = 10
	}
	if count <= 0 {
		count = 3
	}
	return []string{ssh, "-F", os.DevNull, "-T", "-a", "-x",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=" + s.StrictHostKeyCheckingMode(),
		"-o", "IdentitiesOnly=yes",
		"-o", "ControlPath=none",
		"-o", "PermitLocalCommand=no",
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=" + strconv.Itoa(interval),
		"-o", "ServerAliveCountMax=" + strconv.Itoa(count),
		"-i", j.KeyFile,
		"-p", strconv.Itoa(j.Port),
		"-l", j.User,
		"-W", wTarget,
		"--", j.Host,
	}
}

// joinCommand makes one command line of args. OpenSSH expands %
// tokens in a ProxyCommand, so a literal % is doubled everywhere but
// in -W's own tokens. On Linux the line runs under /bin/sh -c, so each
// argument is single-quoted; on Windows only arguments that need it are
// double-quoted (cmd.exe /c strips a leading quote pair, so the
// executable's path, which has no spaces in the standard location, is
// never quoted unless it must be).
func joinCommand(args []string, windows bool) string {
	parts := make([]string, len(args))
	for i, a := range args {
		if a != wTarget {
			a = strings.ReplaceAll(a, "%", "%%")
		}
		if windows {
			parts[i] = winQuote(a)
		} else {
			parts[i] = shQuote(a)
		}
	}
	return strings.Join(parts, " ")
}

func shQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./=:,+@", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// winQuote quotes one argument for a Windows command line (the rules
// CommandLineToArgvW and the C runtime use).
func winQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes*2+1))
			b.WriteByte('"')
			slashes = 0
			continue
		default:
			b.WriteString(strings.Repeat(`\`, slashes))
			slashes = 0
			b.WriteByte(c)
			continue
		}
	}
	b.WriteString(strings.Repeat(`\`, slashes*2))
	b.WriteByte('"')
	return b.String()
}

// sshPath is the OpenSSH client the hop runs: the one on PATH, by full
// path so the ProxyCommand does not depend on the shell's PATH.
func sshPath() string {
	if p, err := exec.LookPath("ssh"); err == nil {
		return p
	}
	return "ssh"
}

// Native sets target.Jump to s's jump host, or leaves it nil when s has
// none. The hop shares target's host-key policy, known_hosts file,
// timeouts and keepalives. Its key is target.Signer when the jump key
// is the target's own key file and target.Signer is loaded; otherwise
// it is read from the jump key file.
func Native(s config.SSHConfig, target *sshnative.Config) error {
	j, ok := s.Jump()
	if !ok {
		target.Jump = nil
		return nil
	}
	hop := *target
	hop.Jump = nil
	hop.Host, hop.Port, hop.User = j.Host, j.Port, j.User
	if j.KeyFile != s.KeyFile || target.Signer == nil {
		signer, err := LoadSigner(j.KeyFile)
		if err != nil {
			return fmt.Errorf("jump host key: %w", err)
		}
		hop.Signer = signer
	}
	target.Jump = &hop
	return nil
}

// LoadSigner reads and parses a private key file for the native client.
func LoadSigner(path string) (sshnative.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}
	signer, err := sshnative.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", path, err)
	}
	return signer, nil
}
