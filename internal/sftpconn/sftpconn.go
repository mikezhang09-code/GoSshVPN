// Package sftpconn opens the SFTP connection for a VPS profile with the
// profile's SSH engine: an `ssh -s sftp` process for "openssh" (the
// default), the built-in client for "native". The CLI put/get, the web
// Files view and the TUI Files tab all connect through here.
package sftpconn

import (
	"context"
	"os"
	"runtime"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/filetransfer"
	"sshvpn/internal/profiles"
	"sshvpn/internal/sshargs"
	"sshvpn/internal/sshjump"
	"sshvpn/internal/sshnative"
)

// Connect opens one SFTP session to p.
func Connect(ctx context.Context, p profiles.Profile) (*filetransfer.Conn, error) {
	p = p.Defaults()
	cfg := p.ToConfig("")
	if cfg.SSH.EngineOrDefault() == config.EngineNative {
		nc := NativeConfig(p, cfg)
		if err := sshjump.Native(cfg.SSH, &nc); err != nil {
			return nil, filetransfer.Rejected("The jump host's SSH key cannot be used: "+err.Error(), err)
		}
		return filetransfer.ConnectNative(ctx, nc, p.KeyFile)
	}
	args := sshargs.SFTP(p)
	launch := filetransfer.Launch{Executable: sshExecutable(), Args: args[1:], Env: os.Environ()}
	return launch.Connect(ctx)
}

// sshExecutable is the OpenSSH client used for SFTP: /usr/bin/ssh on
// Linux; on Windows ssh.exe from PATH (the built-in client lives in
// C:\Windows\System32\OpenSSH, which is on PATH by default).
func sshExecutable() string {
	if runtime.GOOS == "windows" {
		return "ssh"
	}
	return "/usr/bin/ssh"
}

// NativeConfig is the native client's equivalent of sshargs.SFTP: the
// profile's endpoint and host-key policy, SFTP's own keepalive (5 s x 5)
// and connect timeout (15 s). The key is loaded by ConnectNative.
func NativeConfig(p profiles.Profile, cfg *config.Config) sshnative.Config {
	return sshnative.Config{
		Host:              p.Host,
		Port:              p.Port,
		User:              p.User,
		HostKeyPolicy:     cfg.SSH.StrictHostKeyCheckingMode(),
		ConnectTimeout:    15 * time.Second,
		KeepAliveInterval: 5 * time.Second,
		KeepAliveCountMax: 5,
	}
}
