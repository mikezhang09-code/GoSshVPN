package gui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sshvpn/internal/control"
	"sshvpn/internal/log"
	"sshvpn/internal/profiles"
)

func TestGUIServesIndexAndOfflineVPSCRUD(t *testing.T) {
	dir := t.TempDir()
	store, err := profiles.Open(filepath.Join(dir, "profiles.json"))
	if err != nil {
		t.Fatalf("profiles.Open: %v", err)
	}
	client := control.NewClient(filepath.Join(dir, "nonexistent.sock"))
	srv := NewServer("127.0.0.1:0", client, store)

	// 1. Embedded index.html serves cleanly and includes inline SVG power icon.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "GoSshVPN") {
		t.Fatalf("GET / = %d, body len %d", rec.Code, rec.Body.Len())
	}
	if !strings.Contains(rec.Body.String(), "<svg class=\"power-icon\"") {
		t.Fatalf("index.html missing inline SVG power icon")
	}

	// 2. Cross-origin POST is rejected (CSRF protection).
	req := httptest.NewRequest(http.MethodPost, "/api/vps", bytes.NewBufferString(`{"name":"evil","host":"1.2.3.4","key_file":"/k"}`))
	req.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", rec.Code)
	}

	// 3. Loopback Origin POST succeeds and persists to store.
	req = httptest.NewRequest(http.MethodPost, "/api/vps", bytes.NewBufferString(`{"name":"seoul","host":"158.247.219.151","key_file":"/root/.ssh/id_ed25519"}`))
	req.Header.Set("Origin", "http://127.0.0.1:18080")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback POST /api/vps = %d: %s", rec.Code, rec.Body.String())
	}

	// 3b. Jump host fields are saved; a jump to the VPS itself is refused.
	req = httptest.NewRequest(http.MethodPost, "/api/vps", bytes.NewBufferString(`{"name":"hidden","host":"100.64.0.9","key_file":"/k","jump_host":"203.0.113.5","jump_user":"hop","jump_port":2200}`))
	req.Header.Set("Origin", "http://127.0.0.1:18080")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if p, ok := store.Get("hidden"); rec.Code != http.StatusOK || !ok || p.JumpHost != "203.0.113.5" || p.JumpUser != "hop" || p.JumpPort != 2200 {
		t.Fatalf("POST jump profile = %d %s, stored %+v", rec.Code, rec.Body.String(), p)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/vps", bytes.NewBufferString(`{"name":"loop","host":"203.0.113.5","key_file":"/k","jump_host":"203.0.113.5"}`))
	req.Header.Set("Origin", "http://127.0.0.1:18080")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if _, ok := store.Get("loop"); rec.Code == http.StatusOK || ok {
		t.Fatalf("a jump loop was saved: %d %s", rec.Code, rec.Body.String())
	}
	_ = store.Remove("hidden")

	// 4. GET /api/status reports daemon_online=false cleanly.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st["daemon_online"] != false {
		t.Fatalf("daemon_online = %v, want false", st["daemon_online"])
	}
	// The page hides the TUN controls from these two fields.
	if st["platform"] != runtime.GOOS || st["tun_supported"] != (runtime.GOOS == "linux") {
		t.Fatalf("platform = %v, tun_supported = %v on %s", st["platform"], st["tun_supported"], runtime.GOOS)
	}
}

func TestHandleConnectValidation(t *testing.T) {
	dir := t.TempDir()
	store, err := profiles.Open(filepath.Join(dir, "profiles.json"))
	if err != nil {
		t.Fatalf("profiles.Open: %v", err)
	}
	srv := NewServer("127.0.0.1:0", control.NewClient(filepath.Join(dir, "none.sock")), store)

	// Malformed JSON -> 400
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/connect", bytes.NewBufferString(`{not-json`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON POST /api/connect = %d, want 400", rec.Code)
	}

	// Empty object (missing profile) -> 400
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/connect", bytes.NewBufferString(`{}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty profile POST /api/connect = %d, want 400", rec.Code)
	}

	// Valid profile with daemon offline -> 503
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/connect", bytes.NewBufferString(`{"profile":"seoul"}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("valid profile offline POST /api/connect = %d, want 503", rec.Code)
	}
}

func TestIsLoopbackOrigin(t *testing.T) {
	cases := []struct {
		origin string
		want   bool
	}{
		{"http://localhost:18080", true},
		{"http://127.0.0.1:18080", true},
		{"http://127.0.0.2:9999", true},
		{"http://[::1]:18080", true},
		{"https://evil.example.com", false},
		{"http://192.168.1.10:18080", false},
		{"://not-a-url", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isLoopbackOrigin(tc.origin); got != tc.want {
			t.Errorf("isLoopbackOrigin(%q) = %v, want %v", tc.origin, got, tc.want)
		}
	}
}

func TestHandleVPSGenKeyOffline(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)

	store, err := profiles.Open(filepath.Join(home, "profiles.json"))
	if err != nil {
		t.Fatalf("profiles.Open: %v", err)
	}
	srv := NewServer("127.0.0.1:0", control.NewClient(filepath.Join(home, "none.sock")), store)

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/vps/gen-key", bytes.NewBufferString(`{"name":"seoul"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/vps/gen-key = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		KeyFile string `json:"key_file"`
		PubKey  string `json:"pub_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode gen-key: %v", err)
	}
	if resp.KeyFile == "" || !strings.HasPrefix(resp.PubKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected gen-key response: %+v", resp)
	}
	info, err := os.Stat(resp.KeyFile)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	// Windows has no Unix modes (files read back as 0666); access
	// there is governed by the profile folder's ACL.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestHandleCleanupOfflineAndOnline(t *testing.T) {
	dir := t.TempDir()
	store, err := profiles.Open(filepath.Join(dir, "profiles.json"))
	if err != nil {
		t.Fatalf("profiles.Open: %v", err)
	}
	// Offline daemon -> 503
	offlineSrv := NewServer("127.0.0.1:0", control.NewClient(filepath.Join(dir, "none.sock")), store)
	rec := httptest.NewRecorder()
	offlineSrv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cleanup", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("offline POST /api/cleanup = %d, want 503", rec.Code)
	}

	// Online daemon (disconnected) -> verify request reaches daemon cleanly
	mgr := control.NewManager(store, log.New(log.ErrorLevel))
	defer mgr.Close()
	sock := filepath.Join(dir, "control.sock")
	ctrlSrv := control.NewServer(sock, mgr)
	if err := ctrlSrv.Start(); err != nil {
		t.Fatalf("ctrlSrv.Start: %v", err)
	}
	defer ctrlSrv.Stop()

	onlineSrv := NewServer("127.0.0.1:0", control.NewClient(sock), store)
	rec = httptest.NewRecorder()
	onlineSrv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("online GET /api/status = %d, want 200", rec.Code)
	}
	var online map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &online); err != nil {
		t.Fatal(err)
	}
	if online["platform"] != runtime.GOOS || online["tun_supported"] != (runtime.GOOS == "linux") {
		t.Fatalf("online platform = %v, tun_supported = %v", online["platform"], online["tun_supported"])
	}
}

func TestHandleVPSSSHOnlyOffline(t *testing.T) {
	dir := t.TempDir()
	store, err := profiles.Open(filepath.Join(dir, "profiles.json"))
	if err != nil {
		t.Fatalf("profiles.Open: %v", err)
	}
	if err := store.Upsert(profiles.Profile{Name: "files", Host: "192.0.2.2", KeyFile: "/k"}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer("127.0.0.1:0", control.NewClient(filepath.Join(dir, "nonexistent.sock")), store)
	post := func(body, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/vps/ssh-only", bytes.NewBufferString(body))
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	if rec := post(`{"name":"files","ssh_only":true}`, "https://evil.example.com"); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin = %d, want 403", rec.Code)
	}
	if rec := post(`{"name":"files","ssh_only":true}`, "http://127.0.0.1:18080"); rec.Code != http.StatusOK {
		t.Fatalf("POST ssh-only = %d: %s", rec.Code, rec.Body.String())
	}
	if p, _ := store.Get("files"); !p.SSHOnly {
		t.Fatalf("store not updated")
	}
	if rec := post(`{"name":"missing","ssh_only":true}`, "http://127.0.0.1:18080"); rec.Code != http.StatusConflict {
		t.Fatalf("missing profile = %d, want 409", rec.Code)
	}
	if rec := post(`{"name":""}`, "http://127.0.0.1:18080"); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty name = %d, want 400", rec.Code)
	}

	// The page ships the Use as VPN checkbox.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(rec.Body.String(), `id="use-vpn-input"`) {
		t.Fatalf("index.html missing the Use as VPN checkbox")
	}
}
