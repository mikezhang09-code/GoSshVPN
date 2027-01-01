// Package sshargs keeps profile-to-OpenSSH argument construction in one
// place. File transfer uses the same endpoint and host-key policy as ssh,
// with its own transport-specific hardening options.
package sshargs

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"sshvpn/internal/profiles"
	"sshvpn/internal/sshjump"
)

func SFTP(p profiles.Profile) []string {
	p = p.Defaults()
	cfg := p.ToConfig("")
	args := []string{"ssh", "-F", os.DevNull, "-T", "-a", "-x",
		"-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no",
		"-o", "RemoteCommand=none", "-o", "ControlPath=none",
		"-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=5",
		"-o", "Compression=no", "-o", "IPQoS=throughput",
		"-o", "Ciphers=^aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
		"-o", "BatchMode=yes", "-p", strconv.Itoa(p.Port),
		"-o", "StrictHostKeyChecking=" + cfg.SSH.StrictHostKeyCheckingMode(),
		"-o", "IdentitiesOnly=yes"}
	args = append(args, keyArg(p)...)
	args = append(args, sshjump.OpenSSHArgs(cfg.SSH)...)
	args = append(args, "-s", fmt.Sprintf("%s@%s", p.User, p.Host), "sftp")
	return args
}

// Interactive builds the existing sshvpn ssh invocation. Keeping this next
// to SFTP makes endpoint and profile policy changes apply to both commands.
func Interactive(p profiles.Profile, remote []string) (args []string, preview string) {
	p = p.Defaults()
	cfg := p.ToConfig("")
	interval, count := cfg.SSH.ServerAliveInterval, cfg.SSH.ServerAliveCountMax
	if interval <= 0 {
		interval = 10
	}
	if count <= 0 {
		count = 3
	}
	dest := fmt.Sprintf("%s@%s", p.User, p.Host)
	args = []string{"ssh", "-F", os.DevNull, "-p", strconv.Itoa(p.Port), "-o", "StrictHostKeyChecking=" + cfg.SSH.StrictHostKeyCheckingMode(), "-o", "IdentitiesOnly=yes", "-o", fmt.Sprintf("ServerAliveInterval=%d", interval), "-o", fmt.Sprintf("ServerAliveCountMax=%d", count), "-o", "ConnectTimeout=15", "-o", "TCPKeepAlive=yes"}
	if p.KeyFile != "" {
		args = append(args, "-i", p.KeyFile)
	}
	jumpArgs := sshjump.OpenSSHArgs(cfg.SSH)
	args = append(args, jumpArgs...)
	if len(remote) == 0 {
		args = append(args, "-t")
	}
	args = append(args, dest)
	args = append(args, remote...)
	previewParts := []string{"ssh"}
	if p.Port != 22 {
		previewParts = append(previewParts, "-p", strconv.Itoa(p.Port))
	}
	if p.KeyFile != "" {
		previewParts = append(previewParts, "-i", shellQuote(p.KeyFile))
	}
	if len(jumpArgs) == 2 {
		previewParts = append(previewParts, "-o", shellQuote(jumpArgs[1]))
	}
	previewParts = append(previewParts, dest)
	for _, w := range remote {
		previewParts = append(previewParts, shellQuote(w))
	}
	return args, strings.Join(previewParts, " ")
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n\"'\\$`!*?~#&;()<>|") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func keyArg(p profiles.Profile) []string {
	if p.KeyFile == "" {
		return nil
	}
	return []string{"-i", p.KeyFile}
}
