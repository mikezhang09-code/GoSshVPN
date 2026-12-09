package filetransfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// These tests run against a real OpenSSH sftp-server, the same server
// ssh -s sftp talks to on a VPS. They skip where it is not installed.

func sftpServerPath(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("SSHVPN_TEST_SFTP_SERVER"); p != "" {
		return p
	}
	for _, p := range []string{"/usr/lib/openssh/sftp-server", "/usr/libexec/sftp-server", "/usr/lib/ssh/sftp-server"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("no sftp-server found")
	return ""
}

func testConnect(t *testing.T) func(context.Context) (*Conn, error) {
	launch := Launch{Executable: sftpServerPath(t)}
	return launch.Connect
}

func writeRandom(t *testing.T, path string, size int, seed int64) []byte {
	t.Helper()
	data := make([]byte, size)
	rand.New(rand.NewSource(seed)).Read(data)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return data
}

func assertSameFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if sha256.Sum256(got) != sha256.Sum256(want) {
		t.Fatalf("%s content differs (%d bytes, want %d)", path, len(got), len(want))
	}
}

func noPartials(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sshvpn-") {
			t.Fatalf("partial left behind: %s", filepath.Join(dir, e.Name()))
		}
	}
}

func TestUploadDownloadRoundTrip(t *testing.T) {
	connect := testConnect(t)
	src := t.TempDir()
	remote := t.TempDir()
	back := t.TempDir()

	var files []struct {
		rel  string
		data []byte
	}
	for i := 0; i < 50; i++ {
		rel := filepath.Join("tree", fmt.Sprintf("sub%d", i%5), fmt.Sprintf("file-%02d.txt", i))
		data := writeRandom(t, filepath.Join(src, rel), 1000+i*137, int64(i))
		files = append(files, struct {
			rel  string
			data []byte
		}{rel, data})
	}
	big := writeRandom(t, filepath.Join(src, "big.bin"), 5*1024*1024, 99)
	mtime := time.Unix(1700000000, 0)
	if err := os.Chtimes(filepath.Join(src, "big.bin"), mtime, mtime); err != nil {
		t.Fatal(err)
	}

	job := NewJob(Upload, []string{filepath.Join(src, "tree"), filepath.Join(src, "big.bin")}, remote, "test", connect, nil, nil)
	summary, err := job.Run(context.Background())
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if summary.Copied != 51 || len(summary.Problems) != 0 {
		t.Fatalf("upload summary = %+v", summary)
	}
	for _, f := range files {
		assertSameFile(t, filepath.Join(remote, f.rel), f.data)
	}
	assertSameFile(t, filepath.Join(remote, "big.bin"), big)
	if st, err := os.Stat(filepath.Join(remote, "big.bin")); err != nil || st.ModTime().Unix() != mtime.Unix() {
		t.Fatalf("big.bin mtime = %v, %v", st.ModTime(), err)
	}
	noPartials(t, remote)

	job = NewJob(Download, []string{filepath.Join(remote, "tree"), filepath.Join(remote, "big.bin")}, back, "test", connect, nil, nil)
	summary, err = job.Run(context.Background())
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if summary.Copied != 51 || len(summary.Problems) != 0 {
		t.Fatalf("download summary = %+v", summary)
	}
	for _, f := range files {
		assertSameFile(t, filepath.Join(back, f.rel), f.data)
	}
	assertSameFile(t, filepath.Join(back, "big.bin"), big)
	noPartials(t, back)
}

func TestConflictsSkipReplaceKeepBoth(t *testing.T) {
	connect := testConnect(t)
	src := t.TempDir()
	remote := t.TempDir()
	writeRandom(t, filepath.Join(src, "a.txt"), 2048, 1)
	newData, _ := os.ReadFile(filepath.Join(src, "a.txt"))

	run := func(choice ConflictChoice) Summary {
		job := NewJob(Upload, []string{filepath.Join(src, "a.txt")}, remote, "test", connect,
			func(cs []Conflict) (map[int]ConflictChoice, bool) {
				m := make(map[int]ConflictChoice)
				for _, c := range cs {
					m[c.ID] = choice
				}
				return m, true
			}, nil)
		summary, err := job.Run(context.Background())
		if err != nil {
			t.Fatalf("run %v: %v", choice, err)
		}
		return summary
	}

	// Existing file with tighter permissions.
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if s := run(Skip); s.Skipped != 1 || s.Copied != 0 {
		t.Fatalf("skip summary = %+v", s)
	}
	if got, _ := os.ReadFile(filepath.Join(remote, "a.txt")); string(got) != "old" {
		t.Fatalf("skip overwrote destination: %q", got)
	}

	if s := run(Replace); s.Copied != 1 {
		t.Fatalf("replace summary = %+v", s)
	}
	assertSameFile(t, filepath.Join(remote, "a.txt"), newData)
	if st, _ := os.Stat(filepath.Join(remote, "a.txt")); st.Mode().Perm() != 0o640 {
		t.Fatalf("replace changed permissions to %o, want 640", st.Mode().Perm())
	}

	if s := run(KeepBoth); s.Copied != 1 {
		t.Fatalf("keep-both summary = %+v", s)
	}
	assertSameFile(t, filepath.Join(remote, "a 2.txt"), newData)
	noPartials(t, remote)
}

func TestSymlinkProblems(t *testing.T) {
	connect := testConnect(t)
	src := t.TempDir()
	remote := t.TempDir()
	data := writeRandom(t, filepath.Join(src, "real.txt"), 512, 7)
	if err := os.Symlink("real.txt", filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(src, "folder"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("folder", filepath.Join(src, "folder-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", filepath.Join(src, "broken")); err != nil {
		t.Fatal(err)
	}

	job := NewJob(Upload, []string{src}, remote, "test", connect, nil, nil)
	summary, err := job.Run(context.Background())
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	// real.txt + link.txt contents; folder-link and broken are problems.
	if summary.Copied != 2 || len(summary.Problems) != 2 {
		t.Fatalf("summary = %+v", summary)
	}
	assertSameFile(t, filepath.Join(remote, filepath.Base(src), "link.txt"), data)
}

// cutTransport kills the sftp-server process once the client has written
// limit bytes, simulating a connection drop mid-file.
type cutTransport struct {
	in      io.WriteCloser
	out     io.ReadCloser
	cmd     *exec.Cmd
	limit   int64
	written atomic.Int64
	once    sync.Once
}

func (c *cutTransport) Read(b []byte) (int, error) { return c.out.Read(b) }
func (c *cutTransport) Write(b []byte) (int, error) {
	if c.written.Add(int64(len(b))) > c.limit {
		c.once.Do(func() { _ = c.cmd.Process.Kill() })
	}
	return c.in.Write(b)
}
func (c *cutTransport) Close() error {
	_ = c.in.Close()
	_ = c.out.Close()
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	_ = c.cmd.Wait()
	return nil
}

func startSftp(serverPath string, wrap func(*cutTransport) io.ReadWriteCloser) (*Conn, error) {
	cmd := exec.Command(serverPath)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	transport := &cutTransport{in: stdin, out: stdout, cmd: cmd, limit: 1 << 62}
	return NewConn(wrap(transport))
}

func TestResumeAfterConnectionCut(t *testing.T) {
	serverPath := sftpServerPath(t)
	src := t.TempDir()
	remote := t.TempDir()
	data := writeRandom(t, filepath.Join(src, "big.bin"), 8*1024*1024, 42)

	var calls atomic.Int32
	connect := func(ctx context.Context) (*Conn, error) {
		if calls.Add(1) == 1 {
			return startSftp(serverPath, func(c *cutTransport) io.ReadWriteCloser {
				c.limit = 3 * 1024 * 1024
				return c
			})
		}
		return startSftp(serverPath, func(c *cutTransport) io.ReadWriteCloser { return c })
	}
	job := NewJob(Upload, []string{filepath.Join(src, "big.bin")}, remote, "test", connect, nil, nil)
	summary, err := job.Run(context.Background())
	if err != nil {
		t.Fatalf("upload with cut: %v", err)
	}
	if summary.Copied != 1 || len(summary.Problems) != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	if calls.Load() < 2 {
		t.Fatalf("expected a reconnect, connect called %d times", calls.Load())
	}
	assertSameFile(t, filepath.Join(remote, "big.bin"), data)
	noPartials(t, remote)
}

func TestRejectedLoginNotRetried(t *testing.T) {
	var calls atomic.Int32
	connect := func(ctx context.Context) (*Conn, error) {
		calls.Add(1)
		return nil, classifySSHError(errors.New("exit status 255"), []byte("Permission denied (publickey)."))
	}
	job := NewJob(Upload, []string{"/tmp/x"}, "/tmp", "test", connect, nil, nil)
	if _, err := job.Run(context.Background()); err == nil || !IsRejected(err) {
		t.Fatalf("Run error = %v, want rejected", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("rejected login retried: %d connects", calls.Load())
	}
}

// stallTransport blocks writes past limit until Close, simulating a
// hung connection the user cancels out of.
type stallTransport struct {
	*cutTransport
	done chan struct{}
	once sync.Once
}

func (s *stallTransport) Write(b []byte) (int, error) {
	if s.written.Add(int64(len(b))) > s.limit {
		<-s.done
		return 0, errors.New("transport closed")
	}
	return s.in.Write(b)
}
func (s *stallTransport) Close() error {
	s.once.Do(func() { close(s.done) })
	return s.cutTransport.Close()
}

func TestCancelRemovesPartial(t *testing.T) {
	serverPath := sftpServerPath(t)
	src := t.TempDir()
	remote := t.TempDir()
	writeRandom(t, filepath.Join(src, "big.bin"), 8*1024*1024, 3)

	var calls atomic.Int32
	connect := func(ctx context.Context) (*Conn, error) {
		if calls.Add(1) == 1 {
			return startSftp(serverPath, func(c *cutTransport) io.ReadWriteCloser {
				c.limit = 1024 * 1024
				return &stallTransport{cutTransport: c, done: make(chan struct{})}
			})
		}
		return startSftp(serverPath, func(c *cutTransport) io.ReadWriteCloser { return c })
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	job := NewJob(Upload, []string{filepath.Join(src, "big.bin")}, remote, "test", connect, nil, nil)
	go func() {
		time.Sleep(500 * time.Millisecond)
		cancel()
	}()
	done := make(chan error, 1)
	go func() {
		_, err := job.Run(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v, want canceled", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("cancel did not unblock the transfer")
	}
	noPartials(t, remote)
	if _, err := os.Stat(filepath.Join(remote, "big.bin")); !os.IsNotExist(err) {
		t.Fatalf("cancelled transfer left a final file: %v", err)
	}
}

func TestReadFullAtShortReads(t *testing.T) {
	r := &shortReader{data: bytes.Repeat([]byte("x"), 100), max: 7}
	buf := make([]byte, 100)
	if err := readFullAt(r, buf, 0); err != nil {
		t.Fatal(err)
	}
	if err := readFullAt(r, make([]byte, 101), 0); err != io.ErrUnexpectedEOF {
		t.Fatalf("over-read error = %v", err)
	}
}

type shortReader struct {
	data []byte
	max  int
}

func (s *shortReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(s.data)) {
		return 0, io.EOF
	}
	n := min(len(p), s.max, len(s.data)-int(off))
	copy(p, s.data[off:off+int64(n)])
	return n, nil
}

func TestScanConnectionCutReconnects(t *testing.T) {
	serverPath := sftpServerPath(t)
	remote := t.TempDir()
	back := t.TempDir()
	data := writeRandom(t, filepath.Join(remote, "a.txt"), 4096, 5)

	var calls atomic.Int32
	connect := func(ctx context.Context) (*Conn, error) {
		if calls.Add(1) == 1 {
			// Hand back a dead connection: the scan's first remote
			// request fails as connection-lost and must reconnect
			// and rescan, not record a per-file problem.
			conn, err := startSftp(serverPath, func(c *cutTransport) io.ReadWriteCloser { return c })
			if err != nil {
				return nil, err
			}
			_ = conn.Close()
			return conn, nil
		}
		return startSftp(serverPath, func(c *cutTransport) io.ReadWriteCloser { return c })
	}
	job := NewJob(Download, []string{filepath.Join(remote, "a.txt")}, back, "test", connect, nil, nil)
	summary, err := job.Run(context.Background())
	if err != nil {
		t.Fatalf("download with scan cut: %v", err)
	}
	if summary.Copied != 1 || len(summary.Problems) != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	assertSameFile(t, filepath.Join(back, "a.txt"), data)
}
