package gui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"sshvpn/internal/control"
	"sshvpn/internal/profiles"
)

func postJSON(t *testing.T, h http.Handler, path string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Origin", "http://127.0.0.1:18080")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestExportImportEndpoints(t *testing.T) {
	// Keys are written to $HOME/.ssh on import (USERPROFILE on Windows).
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	src := t.TempDir()
	key := filepath.Join(src, "id_test")
	if err := os.WriteFile(key, []byte("PRIVATE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storeA, err := profiles.Open(filepath.Join(src, "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := storeA.Upsert(profiles.Profile{Name: "one", Host: "192.0.2.5", User: "ops", KeyFile: key}); err != nil {
		t.Fatal(err)
	}
	a := NewServer("127.0.0.1:0", control.NewClient(filepath.Join(src, "none.sock")), storeA).Handler()

	if code, out := postJSON(t, a, "/api/vps/export", map[string]any{"passphrase": "short", "include_keys": true}); code != http.StatusBadRequest {
		t.Fatalf("short passphrase: %d %v", code, out)
	}
	code, out := postJSON(t, a, "/api/vps/export", map[string]any{"names": []string{"one"}, "passphrase": "long passphrase", "include_keys": true})
	if code != http.StatusOK || out["keys"].(float64) != 1 {
		t.Fatalf("export: %d %v", code, out)
	}
	content := out["content"].(string)

	dstDir := t.TempDir()
	storeB, err := profiles.Open(filepath.Join(dstDir, "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := NewServer("127.0.0.1:0", control.NewClient(filepath.Join(dstDir, "none.sock")), storeB).Handler()

	if code, _ := postJSON(t, b, "/api/vps/import", map[string]any{"content": content, "passphrase": "wrong passphrase", "preview": true}); code != http.StatusUnauthorized {
		t.Fatalf("wrong passphrase: %d", code)
	}
	code, out = postJSON(t, b, "/api/vps/import", map[string]any{"content": content, "passphrase": "long passphrase", "preview": true})
	if code != http.StatusOK {
		t.Fatalf("preview: %d %v", code, out)
	}
	items := out["profiles"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["key"] != true || items[0].(map[string]any)["exists"] != false {
		t.Fatalf("preview items: %v", items)
	}
	if _, ok := storeB.Get("one"); ok {
		t.Fatal("preview changed the store")
	}
	code, out = postJSON(t, b, "/api/vps/import", map[string]any{"content": content, "passphrase": "long passphrase", "names": []string{"one"}})
	if code != http.StatusOK || out["imported"].(float64) != 1 {
		t.Fatalf("import: %d %v", code, out)
	}
	p, ok := storeB.Get("one")
	if !ok || p.KeyFile != filepath.Join(home, ".ssh", "sshvpn_one") {
		t.Fatalf("imported profile: %+v", p)
	}
	if got, _ := os.ReadFile(p.KeyFile); string(got) != "PRIVATE\n" {
		t.Fatalf("imported key = %q", got)
	}

	// Cross-origin requests are refused like every other mutation.
	req := httptest.NewRequest(http.MethodPost, "/api/vps/export", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin export: %d", rec.Code)
	}
}
