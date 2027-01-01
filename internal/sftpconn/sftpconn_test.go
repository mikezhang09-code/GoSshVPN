package sftpconn

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/filetransfer"
	"sshvpn/internal/profiles"
)

// These tests run SFTP over the native engine against a throwaway
// OpenSSH sshd on loopback (SSHVPN_TEST_SSHD overrides the binary,
// SSHVPN_TEST_SFTP_SERVER the sftp-server; without them they skip).
// HOME points at a temp dir so known_hosts writes stay there.

func keygen(t *testing.T, path string) {
	t.Helper()
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", path).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v: %s", err, out)
	}
}

func findBin(t *testing.T, env string, paths ...string) string {
	if p := os.Getenv(env); p != "" {
		return p
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skipf("not found (set %s)", env)
	return ""
}

// startSSHD returns a native-engine profile for a fresh sshd. With
// sftp false the server has no sftp subsystem.
func startSSHD(t *testing.T, sftp bool) profiles.Profile {
	t.Helper()
	sshd := findBin(t, "SSHVPN_TEST_SSHD", "/usr/sbin/sshd", "/usr/local/sbin/sshd")
	extra := []string{}
	if sftp {
		extra = append(extra, "Subsystem sftp "+findBin(t, "SSHVPN_TEST_SFTP_SERVER",
			"/usr/lib/openssh/sftp-server", "/usr/libexec/sftp-server", "/usr/lib/ssh/sftp-server"))
	}
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	key := filepath.Join(dir, "user")
	keygen(t, filepath.Join(dir, "host"))
	keygen(t, key)
	pub, _ := os.ReadFile(key + ".pub")
	os.WriteFile(filepath.Join(dir, "authorized_keys"), pub, 0o600)
	user := os.Getenv("USER")
	if user == "" {
		out, err := exec.Command("id", "-un").Output()
		if err != nil {
			t.Skip(err)
		}
		user = strings.TrimSpace(string(out))
	}
	for attempt := 0; attempt < 5; attempt++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		conf := filepath.Join(dir, "sshd_config")
		lines := append([]string{
			"Port " + strconv.Itoa(port), "ListenAddress 127.0.0.1",
			"HostKey " + filepath.Join(dir, "host"),
			"AuthorizedKeysFile " + filepath.Join(dir, "authorized_keys"),
			"PidFile " + filepath.Join(dir, "sshd.pid"),
			"UsePAM no", "StrictModes no", "PasswordAuthentication no",
			"KbdInteractiveAuthentication no", "LogLevel ERROR",
		}, extra...)
		os.WriteFile(conf, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
		var logBuf bytes.Buffer
		cmd := exec.Command(sshd, "-D", "-e", "-f", conf)
		cmd.Stderr = &logBuf
		if err := cmd.Start(); err != nil {
			t.Skipf("start sshd: %v", err)
		}
		exited := make(chan struct{})
		go func() { cmd.Wait(); close(exited) }()
		up := false
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && !up; time.Sleep(20 * time.Millisecond) {
			select {
			case <-exited:
				deadline = time.Now()
				continue
			default:
			}
			if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
				c.Close()
				up = true
			}
		}
		if up {
			t.Cleanup(func() {
				cmd.Process.Kill()
				<-exited
				if t.Failed() {
					t.Logf("sshd log:\n%s", logBuf.String())
				}
			})
			return profiles.Profile{Name: "test", Host: "127.0.0.1", Port: port, User: user,
				KeyFile: key, Engine: config.EngineNative}
		}
		cmd.Process.Kill()
		<-exited
		if !strings.Contains(logBuf.String(), "Address already in use") {
			t.Skipf("sshd did not start: %s", logBuf.String())
		}
	}
	t.Skip("sshd could not get a port")
	return profiles.Profile{}
}

func writeRandom(t *testing.T, path string, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	rand.Read(b)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return b
}

func sameFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: content differs (%d bytes, want %d)", path, len(got), len(want))
	}
}

func TestNativeSFTPRoundTrip(t *testing.T) {
	p := startSSHD(t, true)
	connect := func(ctx context.Context) (*filetransfer.Conn, error) { return Connect(ctx, p) }
	src, remote, back := t.TempDir(), t.TempDir(), t.TempDir()
	small := map[string][]byte{}
	for i := 0; i < 20; i++ {
		rel := filepath.Join("tree", fmt.Sprintf("d%d", i%3), fmt.Sprintf("f%02d", i))
		small[rel] = writeRandom(t, filepath.Join(src, rel), 500+i*301)
	}
	// Bigger than the 16 MiB pipeline, so the in-flight limit cycles.
	big := writeRandom(t, filepath.Join(src, "big.bin"), 20<<20+12345)

	sources := []string{filepath.Join(src, "tree"), filepath.Join(src, "big.bin")}
	sum, err := filetransfer.NewJob(filetransfer.Upload, sources, remote, "test", connect, nil, nil).Run(context.Background())
	if err != nil || sum.Copied != 21 || len(sum.Problems) != 0 {
		t.Fatalf("upload: %+v, %v", sum, err)
	}
	for rel, data := range small {
		sameFile(t, filepath.Join(remote, rel), data)
	}
	sameFile(t, filepath.Join(remote, "big.bin"), big)

	sources = []string{filepath.Join(remote, "tree"), filepath.Join(remote, "big.bin")}
	sum, err = filetransfer.NewJob(filetransfer.Download, sources, back, "test", connect, nil, nil).Run(context.Background())
	if err != nil || sum.Copied != 21 || len(sum.Problems) != 0 {
		t.Fatalf("download: %+v, %v", sum, err)
	}
	for rel, data := range small {
		sameFile(t, filepath.Join(back, rel), data)
	}
	sameFile(t, filepath.Join(back, "big.bin"), big)
	for _, d := range []string{remote, back} {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".sshvpn-") {
				t.Fatalf("partial left in %s: %s", d, e.Name())
			}
		}
	}
}

func TestNativeSFTPRejections(t *testing.T) {
	t.Run("sftp off", func(t *testing.T) {
		p := startSSHD(t, false)
		_, err := Connect(context.Background(), p)
		if err == nil || !filetransfer.IsRejected(err) || !strings.Contains(err.Error(), "SFTP is turned off") {
			t.Fatalf("got %v, want a rejection saying SFTP is off", err)
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		p := startSSHD(t, true)
		other := filepath.Join(t.TempDir(), "other")
		keygen(t, other)
		p.KeyFile = other
		_, err := Connect(context.Background(), p)
		if err == nil || !filetransfer.IsRejected(err) || !strings.Contains(err.Error(), "login failed") {
			t.Fatalf("got %v, want a login rejection", err)
		}
	})
	t.Run("host key changed", func(t *testing.T) {
		p := startSSHD(t, true)
		if c, err := Connect(context.Background(), p); err != nil {
			t.Fatal(err)
		} else {
			c.Close()
		}
		// Pin a different key for this host:port.
		kh := filepath.Join(os.Getenv("HOME"), ".ssh", "known_hosts")
		other := filepath.Join(t.TempDir(), "h")
		keygen(t, other)
		pub, _ := os.ReadFile(other + ".pub")
		f := strings.Fields(string(pub))
		os.WriteFile(kh, []byte(fmt.Sprintf("[127.0.0.1]:%d %s %s\n", p.Port, f[0], f[1])), 0o600)
		_, err := Connect(context.Background(), p)
		if err == nil || !filetransfer.IsRejected(err) || !strings.Contains(err.Error(), "host key") {
			t.Fatalf("got %v, want a host-key rejection", err)
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		p := startSSHD(t, true)
		p.Port = port
		_, err := Connect(context.Background(), p)
		if err == nil || filetransfer.IsRejected(err) {
			t.Fatalf("got %v, want a retryable connection error", err)
		}
	})
}

func TestOpenSSHEngineUnchanged(t *testing.T) {
	// On Linux the default engine still launches /usr/bin/ssh: a
	// profile with no engine must not go native. On Windows the
	// default is native.
	p := profiles.Profile{Name: "x", Host: "127.0.0.1", Port: 1, User: "u"}
	want := config.EngineOpenSSH
	if runtime.GOOS == "windows" {
		want = config.EngineNative
	}
	if got := p.Defaults().ToConfig("").SSH.EngineOrDefault(); got != want {
		t.Fatalf("default engine = %q, want %q", got, want)
	}
}

// cutProxy forwards to target; the first connection is cut after it
// has carried cutAfter bytes from the server, later ones run freely.
func cutProxy(t *testing.T, target string, cutAfter int64) (port int, conns func() int) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	count := make(chan int, 1)
	count <- 0
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n := <-count
			count <- n + 1
			go func(c net.Conn, first bool) {
				defer c.Close()
				s, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer s.Close()
				go func() { io.Copy(s, c); s.Close() }()
				if first {
					io.CopyN(c, s, cutAfter)
					return // closes both: the connection drops mid-transfer
				}
				io.Copy(c, s)
			}(c, n == 0)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() int { n := <-count; count <- n; return n }
}

func TestNativeSFTPResumeAfterDrop(t *testing.T) {
	p := startSSHD(t, true)
	remote, back := t.TempDir(), t.TempDir()
	data := writeRandom(t, filepath.Join(remote, "big.bin"), 24<<20)
	port, conns := cutProxy(t, fmt.Sprintf("127.0.0.1:%d", p.Port), 9<<20)
	p.Port = port
	connect := func(ctx context.Context) (*filetransfer.Conn, error) { return Connect(ctx, p) }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sum, err := filetransfer.NewJob(filetransfer.Download, []string{filepath.Join(remote, "big.bin")}, back, "test", connect, nil, nil).Run(ctx)
	if err != nil || sum.Copied != 1 {
		t.Fatalf("download: %+v, %v", sum, err)
	}
	if conns() < 2 {
		t.Fatalf("only %d connection(s): the drop did not happen", conns())
	}
	sameFile(t, filepath.Join(back, "big.bin"), data)
}
