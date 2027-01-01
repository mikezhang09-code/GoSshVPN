package sftpconn

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sshvpn/internal/filetransfer"
	"sshvpn/internal/profiles"
)

// jumpProfile reaches one throwaway sshd (with SFTP) through another,
// each with its own key.
func jumpProfile(t *testing.T) (target, jump profiles.Profile) {
	jump = startSSHD(t, false)
	target = startSSHD(t, true)
	target.JumpHost, target.JumpPort, target.JumpKeyFile = jump.Host, jump.Port, jump.KeyFile
	return target, jump
}

func TestNativeSFTPThroughJump(t *testing.T) {
	p, _ := jumpProfile(t)
	connect := func(ctx context.Context) (*filetransfer.Conn, error) { return Connect(ctx, p) }
	src, remote, back := t.TempDir(), t.TempDir(), t.TempDir()
	data := writeRandom(t, filepath.Join(src, "d", "f.bin"), 3<<20+7)
	sum, err := filetransfer.NewJob(filetransfer.Upload, []string{filepath.Join(src, "d")}, remote, "test", connect, nil, nil).Run(context.Background())
	if err != nil || sum.Copied != 1 || len(sum.Problems) != 0 {
		t.Fatalf("upload: %+v, %v", sum, err)
	}
	sum, err = filetransfer.NewJob(filetransfer.Download, []string{filepath.Join(remote, "d")}, back, "test", connect, nil, nil).Run(context.Background())
	if err != nil || sum.Copied != 1 {
		t.Fatalf("download: %+v, %v", sum, err)
	}
	sameFile(t, filepath.Join(back, "d", "f.bin"), data)
}

func TestNativeSFTPJumpRejections(t *testing.T) {
	// The jump host refuses the jump key: a rejection naming the jump host.
	p, jump := jumpProfile(t)
	p.JumpKeyFile = p.KeyFile // the target's key, not authorized on the jump host
	_, err := Connect(context.Background(), p)
	if err == nil || !filetransfer.IsRejected(err) || !strings.Contains(err.Error(), "jump host") ||
		!strings.Contains(err.Error(), "login failed") {
		t.Fatalf("jump login: got %v", err)
	}
	// A jump key that cannot be read is a rejection too.
	p.JumpKeyFile = filepath.Join(t.TempDir(), "missing")
	if _, err = Connect(context.Background(), p); err == nil || !filetransfer.IsRejected(err) {
		t.Fatalf("missing jump key: got %v", err)
	}
	_ = jump
}

// vps test through a jump host, with each engine. OpenSSH keeps host
// keys in the passwd home, not $HOME, so a wrapper `ssh` first on PATH
// points both hops at a temporary known_hosts file.
func TestConnectivityThroughJump(t *testing.T) {
	for _, engine := range []string{"native", "openssh"} {
		t.Run(engine, func(t *testing.T) {
			p, jump := jumpProfile(t)
			p.Engine = engine
			if engine == "openssh" {
				if runtime.GOOS == "windows" {
					t.Skip("the wrapper is a shell script")
				}
				real, err := exec.LookPath("ssh")
				if err != nil {
					t.Skip("no ssh")
				}
				bin := t.TempDir()
				kh := filepath.Join(bin, "known_hosts")
				script := "#!/bin/sh\nexec " + real + " -o UserKnownHostsFile=" + kh + " \"$@\"\n"
				if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				defer func() {
					b, _ := os.ReadFile(kh)
					for _, port := range []int{jump.Port, p.Port} {
						if !strings.Contains(string(b), fmt.Sprintf("[127.0.0.1]:%d", port)) {
							t.Errorf("no known_hosts entry for port %d (both hops must check host keys):\n%s", port, b)
						}
					}
				}()
			}
			res := profiles.TestConnectivity(context.Background(), p)
			if !res.Reachable || !res.SSHAuthOK || res.Error != "" {
				t.Fatalf("through the jump host: %+v", res)
			}
			// A jump host that refuses the key fails, and says so.
			bad := p
			bad.JumpKeyFile = p.KeyFile
			res = profiles.TestConnectivity(context.Background(), bad)
			if res.SSHAuthOK || !res.Reachable || res.Error == "" {
				t.Fatalf("refused jump key: %+v", res)
			}
			if engine == "native" && !strings.Contains(res.Error, "jump host") {
				t.Errorf("native error does not name the jump host: %s", res.Error)
			}
			// An unreachable jump host: not reachable, and says it is the jump host.
			l, _ := net.Listen("tcp", "127.0.0.1:0")
			gone := l.Addr().(*net.TCPAddr).Port
			l.Close()
			bad = p
			bad.JumpPort = gone
			res = profiles.TestConnectivity(context.Background(), bad)
			if res.Reachable || !strings.Contains(res.Error, "jump host") {
				t.Fatalf("unreachable jump host: %+v", res)
			}
		})
	}
}
