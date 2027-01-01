package sshjump

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sshvpn/internal/config"
	"sshvpn/internal/sshnative"
)

func TestNoJumpNoArgs(t *testing.T) {
	if a := OpenSSHArgs(config.SSHConfig{Host: "h", KeyFile: "/k"}); a != nil {
		t.Fatalf("args without a jump host: %v", a)
	}
	c := sshnative.Config{Host: "h"}
	if err := Native(config.SSHConfig{Host: "h"}, &c); err != nil || c.Jump != nil {
		t.Fatalf("Native without a jump host: %v %+v", err, c.Jump)
	}
}

func TestHopArgs(t *testing.T) {
	s := config.SSHConfig{Host: "100.64.0.9", Port: 22, User: "alice", KeyFile: "/k",
		JumpHost: "203.0.113.5", JumpPort: 2200, JumpUser: "bob", JumpKeyFile: "/jump key",
		StrictHostKeyChecking: "yes", ServerAliveInterval: 7, ServerAliveCountMax: 4}
	j, _ := s.Jump()
	args := hopArgs(s, j, "/usr/bin/ssh")
	joined := strings.Join(args, " ")
	for _, want := range []string{"/usr/bin/ssh -F " + os.DevNull, "-o BatchMode=yes",
		"-o StrictHostKeyChecking=yes", "-o IdentitiesOnly=yes", "-o ServerAliveInterval=7",
		"-o ServerAliveCountMax=4", "-i /jump key", "-p 2200", "-l bob", "-W [%h]:%p", "-- 203.0.113.5"} {
		if !strings.Contains(joined, want) {
			t.Errorf("hop args %q miss %q", joined, want)
		}
	}
	if args[len(args)-1] != "203.0.113.5" {
		t.Errorf("host is not last: %v", args)
	}
	// The outer connection's target and key never reach the hop.
	if strings.Contains(joined, "100.64.0.9") || strings.Contains(joined, "-i /k ") {
		t.Errorf("hop args carry the target: %q", joined)
	}
	// Defaults: the profile's user and key, port 22, accept-new.
	d := config.SSHConfig{Host: "10.0.0.2", User: "alice", KeyFile: "/k", JumpHost: "j"}
	dj, _ := d.Jump()
	dargs := strings.Join(hopArgs(d, dj, "ssh"), " ")
	for _, want := range []string{"-i /k", "-p 22", "-l alice", "StrictHostKeyChecking=accept-new", "ServerAliveInterval=10"} {
		if !strings.Contains(dargs, want) {
			t.Errorf("default hop args %q miss %q", dargs, want)
		}
	}
}

func TestJoinCommandPOSIX(t *testing.T) {
	got := joinCommand([]string{"/usr/bin/ssh", "-i", "/home/a b/it's 100%", "-W", wTarget, "--", "h"}, false)
	want := `/usr/bin/ssh -i '/home/a b/it'\''s 100%%' -W '[%h]:%p' -- h`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// The shell must see exactly the original arguments (after ssh
	// turns %% back into %).
	if runtime.GOOS == "windows" {
		return
	}
	out, err := exec.Command("/bin/sh", "-c", "printf '%s\\n' "+strings.TrimPrefix(got, "/usr/bin/ssh ")).Output()
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	wantArgs := []string{"-i", "/home/a b/it's 100%%", "-W", "[%h]:%p", "--", "h"}
	if strings.Join(lines, "|") != strings.Join(wantArgs, "|") {
		t.Fatalf("shell split %q, want %q", lines, wantArgs)
	}
}

func TestJoinCommandWindows(t *testing.T) {
	got := joinCommand([]string{`C:\Windows\System32\OpenSSH\ssh.exe`, "-F", "NUL", "-i",
		`C:\Users\Some Name\.ssh\key`, "-W", wTarget, "--", "h"}, true)
	want := `C:\Windows\System32\OpenSSH\ssh.exe -F NUL -i "C:\Users\Some Name\.ssh\key" -W [%h]:%p -- h`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	for in, out := range map[string]string{
		`a"b`:          `"a\"b"`,
		`C:\dir with\`: `"C:\dir with\\"`,
		``:             `""`,
	} {
		if q := winQuote(in); q != out {
			t.Errorf("winQuote(%q) = %s, want %s", in, q, out)
		}
	}
}

func TestNativeJumpSigner(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
	signer, err := LoadSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	s := config.SSHConfig{Host: "10.0.0.2", Port: 22, User: "alice", KeyFile: key, JumpHost: "203.0.113.5",
		StrictHostKeyChecking: "yes"}
	target := sshnative.Config{Host: "10.0.0.2", Port: 22, User: "alice", Signer: signer,
		HostKeyPolicy: "yes", KnownHostsFile: "/kh", KeepAliveInterval: 5}
	if err := Native(s, &target); err != nil {
		t.Fatal(err)
	}
	j := target.Jump
	if j == nil || j.Host != "203.0.113.5" || j.Port != 22 || j.User != "alice" || j.Signer == nil || string(j.Signer.PublicBlob()) != string(signer.PublicBlob()) ||
		j.HostKeyPolicy != "yes" || j.KnownHostsFile != "/kh" || j.KeepAliveInterval != 5 || j.Jump != nil {
		t.Fatalf("jump config: %+v", j)
	}
	// A separate jump key is loaded from its file.
	s.JumpKeyFile = filepath.Join(dir, "missing")
	if err := Native(s, &target); err == nil || !strings.Contains(err.Error(), "jump host key") {
		t.Fatalf("missing jump key: %v", err)
	}
}

func TestHopSSHWindowsPathWithSpace(t *testing.T) {
	if got := hopSSH(`C:\Program Files\Git\usr\bin\ssh.exe`, true); got != "ssh" {
		t.Fatalf("got %q", got)
	}
	if got := hopSSH(`C:\Windows\System32\OpenSSH\ssh.exe`, true); got != `C:\Windows\System32\OpenSSH\ssh.exe` {
		t.Fatalf("got %q", got)
	}
	if got := hopSSH("/opt/my ssh/ssh", false); got != "/opt/my ssh/ssh" {
		t.Fatalf("POSIX path changed: %q", got)
	}
}
