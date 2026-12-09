package gui

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sshvpn/internal/control"
	"sshvpn/internal/filetransfer"
	"sshvpn/internal/profiles"
)

type guiSFTPTransport struct {
	in  io.WriteCloser
	out io.ReadCloser
	cmd *exec.Cmd
}

type guiCutTransport struct {
	base    *guiSFTPTransport
	limit   int64
	written atomic.Int64
	once    sync.Once
}

func (t *guiCutTransport) Read(p []byte) (int, error) { return t.base.Read(p) }
func (t *guiCutTransport) Write(p []byte) (int, error) {
	if t.written.Add(int64(len(p))) > t.limit {
		t.once.Do(func() { _ = t.base.cmd.Process.Kill() })
	}
	return t.base.Write(p)
}
func (t *guiCutTransport) Close() error { return t.base.Close() }

func (t *guiSFTPTransport) Read(p []byte) (int, error)  { return t.out.Read(p) }
func (t *guiSFTPTransport) Write(p []byte) (int, error) { return t.in.Write(p) }
func (t *guiSFTPTransport) Close() error {
	_ = t.in.Close()
	_ = t.out.Close()
	if t.cmd.Process != nil {
		_ = t.cmd.Process.Kill()
	}
	return t.cmd.Wait()
}

func guiSFTPServer(t *testing.T) string {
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

func guiSFTPConnect(serverPath, root string) func(context.Context, profiles.Profile) (*filetransfer.Conn, error) {
	return func(ctx context.Context, _ profiles.Profile) (*filetransfer.Conn, error) {
		cmd := exec.Command(serverPath)
		cmd.Dir = root
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			_ = stdin.Close()
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		transport := &guiSFTPTransport{in: stdin, out: stdout, cmd: cmd}
		conn, err := filetransfer.NewConn(transport)
		if err != nil {
			_ = transport.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			_ = conn.Close()
			return nil, ctx.Err()
		default:
			return conn, nil
		}
	}
}

func guiCutSFTPConnect(serverPath, root string, calls *atomic.Int32) func(context.Context, profiles.Profile) (*filetransfer.Conn, error) {
	return func(ctx context.Context, _ profiles.Profile) (*filetransfer.Conn, error) {
		cmd := exec.Command(serverPath)
		cmd.Dir = root
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			_ = stdin.Close()
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		base := &guiSFTPTransport{in: stdin, out: stdout, cmd: cmd}
		var transport io.ReadWriteCloser = base
		if calls.Add(1) == 1 {
			transport = &guiCutTransport{base: base, limit: 3 * 1024 * 1024}
		}
		conn, err := filetransfer.NewConn(transport)
		if err != nil {
			_ = transport.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			_ = conn.Close()
			return nil, ctx.Err()
		default:
			return conn, nil
		}
	}
}

type guiHTTPFixture struct {
	t       *testing.T
	server  *Server
	http    *httptest.Server
	local   string
	remote  string
	profile string
}

func newGUIHTTPFixture(t *testing.T) *guiHTTPFixture {
	t.Helper()
	serverPath := guiSFTPServer(t)
	local := t.TempDir()
	remote := t.TempDir()
	store, err := profiles.Open(filepath.Join(t.TempDir(), "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Upsert(profiles.Profile{Name: "test", Host: "sftp-test", User: "root", KeyFile: "/tmp/test-key"}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer("127.0.0.1:0", control.NewClient(filepath.Join(t.TempDir(), "none.sock")), store)
	srv.files.connect = guiSFTPConnect(serverPath, remote)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	return &guiHTTPFixture{t: t, server: srv, http: httpSrv, local: local, remote: remote, profile: "test"}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func (f *guiHTTPFixture) request(method, path string, body any, origin string) (int, map[string]any) {
	f.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, f.http.URL+path, reader)
	if err != nil {
		f.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var decoded map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&decoded)
	return resp.StatusCode, decoded
}

func (f *guiHTTPFixture) waitTransfer(want string) map[string]any {
	f.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		code, status := f.request(http.MethodGet, "/api/files/transfer", nil, "")
		if code != http.StatusOK {
			f.t.Fatalf("transfer status = %d: %#v", code, status)
		}
		if status["phase"] == want {
			return status
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.t.Fatalf("transfer did not reach %q", want)
	return nil
}

func (f *guiHTTPFixture) start(direction string, sources []string, dest string) int {
	f.t.Helper()
	encoded := make([]string, len(sources))
	for i, source := range sources {
		encoded[i] = b64(source)
	}
	code, _ := f.request(http.MethodPost, "/api/files/transfer", map[string]any{
		"profile": f.profile, "direction": direction, "sources": encoded, "dest_dir": b64(dest),
	}, "http://127.0.0.1:18080")
	return code
}

func TestFilesHTTPIntegration(t *testing.T) {
	f := newGUIHTTPFixture(t)
	localName := string([]byte{'n', 0xff, 'm', 'e'})
	localFile := filepath.Join(f.local, localName)
	if err := os.WriteFile(localFile, []byte("gui-file-data"), 0o640); err != nil {
		t.Fatal(err)
	}

	query := "?path=" + url.QueryEscape(b64(f.local))
	code, listing := f.request(http.MethodGet, "/api/files/local"+query, nil, "")
	if code != http.StatusOK {
		t.Fatalf("local listing = %d: %#v", code, listing)
	}
	entries := listing["entries"].([]any)
	foundRawName := false
	for _, raw := range entries {
		entry := raw.(map[string]any)
		if entry["name_b64"] == b64(localName) {
			foundRawName = true
		}
	}
	if !foundRawName {
		t.Fatalf("non-UTF-8 name did not survive JSON base64 listing: %#v", listing)
	}

	remoteQuery := "?profile=test&path=" + url.QueryEscape(b64(f.remote))
	code, listing = f.request(http.MethodGet, "/api/files/remote"+remoteQuery, nil, "")
	if code != http.StatusOK {
		t.Fatalf("remote listing = %d: %#v", code, listing)
	}

	if code = f.start("upload", []string{localFile}, f.remote); code != http.StatusAccepted {
		t.Fatalf("upload start = %d", code)
	}
	status := f.waitTransfer("completed")
	if status["summary"].(map[string]any)["copied"] != float64(1) {
		t.Fatalf("upload summary = %#v", status["summary"])
	}
	remoteFile := filepath.Join(f.remote, localName)
	data, err := os.ReadFile(remoteFile)
	if err != nil || string(data) != "gui-file-data" {
		t.Fatalf("uploaded file = %q, %v", data, err)
	}

	back := filepath.Join(f.local, "download")
	if err := os.Mkdir(back, 0o755); err != nil {
		t.Fatal(err)
	}
	if code = f.start("download", []string{remoteFile}, back); code != http.StatusAccepted {
		t.Fatalf("download start = %d", code)
	}
	f.waitTransfer("completed")
	data, err = os.ReadFile(filepath.Join(back, localName))
	if err != nil || string(data) != "gui-file-data" {
		t.Fatalf("downloaded file = %q, %v", data, err)
	}
}

func TestFilesHTTPConflictAndCSRF(t *testing.T) {
	f := newGUIHTTPFixture(t)
	source := filepath.Join(f.local, "same.txt")
	if err := os.WriteFile(source, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.remote, "same.txt"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := f.start("upload", []string{source}, f.remote); code != http.StatusAccepted {
		t.Fatalf("conflict start = %d", code)
	}
	f.waitTransfer("awaiting-conflicts")
	if code, _ := f.request(http.MethodPost, "/api/files/transfer/conflicts", map[string]any{"choice": "skip"}, "http://127.0.0.1:18080"); code != http.StatusOK {
		t.Fatalf("skip conflict = %d", code)
	}
	status := f.waitTransfer("completed")
	if status["summary"].(map[string]any)["skipped"] != float64(1) {
		t.Fatalf("skip summary = %#v", status["summary"])
	}

	if code := f.start("upload", []string{source}, f.remote); code != http.StatusAccepted {
		t.Fatalf("replace start = %d", code)
	}
	f.waitTransfer("awaiting-conflicts")
	if code, _ := f.request(http.MethodPost, "/api/files/transfer/conflicts", map[string]any{"choice": "replace"}, "http://127.0.0.1:18080"); code != http.StatusOK {
		t.Fatalf("replace conflict = %d", code)
	}
	status = f.waitTransfer("completed")
	if status["summary"].(map[string]any)["copied"] != float64(1) {
		t.Fatalf("replace summary = %#v", status["summary"])
	}

	if code := f.start("upload", []string{source}, f.remote); code != http.StatusAccepted {
		t.Fatalf("keep-both start = %d", code)
	}
	f.waitTransfer("awaiting-conflicts")
	if code, _ := f.request(http.MethodPost, "/api/files/transfer/conflicts", map[string]any{"choice": "keep-both"}, "http://127.0.0.1:18080"); code != http.StatusOK {
		t.Fatalf("keep-both conflict = %d", code)
	}
	status = f.waitTransfer("completed")
	if status["summary"].(map[string]any)["copied"] != float64(1) {
		t.Fatalf("keep-both summary = %#v", status["summary"])
	}
	if _, err := os.Stat(filepath.Join(f.remote, "same 2.txt")); err != nil {
		t.Fatalf("keep-both destination missing: %v", err)
	}

	mutations := []struct {
		path string
		body any
	}{
		{"/api/files/transfer", map[string]any{}},
		{"/api/files/transfer/conflicts", map[string]any{"choice": "skip"}},
		{"/api/files/transfer/cancel", map[string]any{}},
		{"/api/files/transfer/resume", map[string]any{}},
	}
	for _, mutation := range mutations {
		if code, _ := f.request(http.MethodPost, mutation.path, mutation.body, "https://evil.example"); code != http.StatusForbidden {
			t.Errorf("CSRF %s = %d, want 403", mutation.path, code)
		}
	}
}

func TestFilesHTTPSecondTransferIsBusy(t *testing.T) {
	f := newGUIHTTPFixture(t)
	source := filepath.Join(f.local, "large.bin")
	data := bytes.Repeat([]byte("x"), 8*1024*1024)
	if err := os.WriteFile(source, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := f.start("upload", []string{source}, f.remote); code != http.StatusAccepted {
		t.Fatalf("first transfer = %d", code)
	}
	if code := f.start("upload", []string{source}, f.remote); code != http.StatusConflict {
		t.Fatalf("second transfer = %d, want 409", code)
	}
	f.request(http.MethodPost, "/api/files/transfer/cancel", map[string]any{}, "http://127.0.0.1:18080")
	f.waitTransfer("canceled")
	for _, entry := range []string{".sshvpn-"} {
		matches, _ := filepath.Glob(filepath.Join(f.remote, entry+"*"))
		if len(matches) != 0 {
			t.Fatalf("cancel left partials: %v", matches)
		}
	}
}

func TestFilesHTTPResumeAfterConnectionCut(t *testing.T) {
	f := newGUIHTTPFixture(t)
	var calls atomic.Int32
	serverPath := guiSFTPServer(t)
	f.server.files.connect = guiCutSFTPConnect(serverPath, f.remote, &calls)
	source := filepath.Join(f.local, "resume.bin")
	want := bytes.Repeat([]byte("resume-data"), 800000)
	if err := os.WriteFile(source, want, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := f.start("upload", []string{source}, f.remote); code != http.StatusAccepted {
		t.Fatalf("resume start = %d", code)
	}
	status := f.waitTransfer("completed")
	if status["summary"].(map[string]any)["copied"] != float64(1) || calls.Load() < 2 {
		t.Fatalf("resume status = %#v, connections = %d", status, calls.Load())
	}
	got, err := os.ReadFile(filepath.Join(f.remote, "resume.bin"))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("resumed file mismatch: got %d bytes, err %v", len(got), err)
	}
}
