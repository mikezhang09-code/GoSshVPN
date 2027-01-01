package bundle

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sshvpn/internal/config"
	"sshvpn/internal/profiles"
)

const testIter = minIterations // fast enough for tests, still accepted by Decrypt

// RFC 7914 section 11 / common PBKDF2-HMAC-SHA256 vectors.
func TestPBKDF2Vectors(t *testing.T) {
	cases := []struct {
		pass, salt string
		iter, n    int
		want       string
	}{
		{"password", "salt", 1, 32, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"},
		{"password", "salt", 2, 32, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"},
		{"password", "salt", 4096, 32, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"},
		{"passwd", "salt", 1, 64, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"},
	}
	for _, c := range cases {
		got := hex.EncodeToString(pbkdf2SHA256([]byte(c.pass), []byte(c.salt), c.iter, c.n))
		if got != c.want {
			t.Errorf("pbkdf2(%q,%q,%d) = %s, want %s", c.pass, c.salt, c.iter, got, c.want)
		}
	}
}

// fixture writes two keys and a known_hosts file in a temp home.
func fixture(t *testing.T) (dir string, list []profiles.Profile, kh string) {
	t.Helper()
	dir = t.TempDir()
	for _, n := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, "key_"+n), []byte("PRIVATE-"+n+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "key_a.pub"), []byte("ssh-ed25519 AAAAA a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	kh = filepath.Join(dir, "known_hosts")
	khData := "192.0.2.1 ssh-ed25519 AAAAC3NzaHOSTA\n" +
		"[192.0.2.2]:2222 ssh-ed25519 AAAAC3NzaHOSTB\n" +
		"198.51.100.9 ssh-ed25519 AAAAC3NzaOTHER\n" +
		"@revoked 192.0.2.1 ssh-ed25519 AAAAC3NzaREVOKED\n"
	if err := os.WriteFile(kh, []byte(khData), 0o644); err != nil {
		t.Fatal(err)
	}
	list = []profiles.Profile{
		{Name: "a", Host: "192.0.2.1", Port: 22, User: "root", KeyFile: filepath.Join(dir, "key_a"), Notes: "first", LastRTTMs: 42, LastTested: "x", Engine: config.EngineNative},
		{Name: "b", Host: "192.0.2.2", Port: 2222, User: "ops", KeyFile: filepath.Join(dir, "key_b"), SSHOnly: true, SplitCIDRs: []string{"10.0.0.0/8"}},
	}
	return dir, list, kh
}

func export(t *testing.T, list []profiles.Profile, kh, pass string, keys bool) []byte {
	t.Helper()
	data, err := Export(list, ExportOptions{Passphrase: pass, IncludeKeys: keys, KnownHostsFiles: []string{kh}, SSHVPNVersion: "test", Iterations: testIter})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	return data
}

func TestExportDecryptRoundTrip(t *testing.T) {
	_, list, kh := fixture(t)
	data := export(t, list, kh, "correct horse", true)
	for _, secret := range []string{"192.0.2.1", "PRIVATE-a", "AAAAC3NzaHOSTA", "first"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("export file shows %q in the clear", secret)
		}
	}
	pl, err := Decrypt(data, "correct horse")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if got := strings.Join(pl.Names(), ","); got != "a,b" {
		t.Fatalf("names = %s", got)
	}
	a := pl.Profiles[0]
	if a.Notes != "first" || a.Engine != config.EngineNative || a.LastRTTMs != 0 || a.LastTested != "" {
		t.Fatalf("profile a = %+v", a)
	}
	// b had no engine set: the file carries this platform's default
	// explicitly, so a Linux profile stays openssh on Windows.
	if pl.Profiles[1].Engine != config.DefaultEngine() {
		t.Fatalf("b engine = %q, want %q", pl.Profiles[1].Engine, config.DefaultEngine())
	}
	if !pl.Profiles[1].SSHOnly || pl.Profiles[1].SplitCIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("profile b = %+v", pl.Profiles[1])
	}
	if string(pl.Keys["a"].Private) != "PRIVATE-a\n" || pl.Keys["a"].Public == "" || pl.Keys["b"].Public != "" {
		t.Fatalf("keys = %+v", pl.Keys)
	}
	if got := pl.HostKeys["a"]; len(got) != 1 || !strings.Contains(got[0], "HOSTA") {
		t.Fatalf("host keys a = %q (revoked and other hosts must be left out)", got)
	}
	if got := pl.HostKeys["b"]; len(got) != 1 || !strings.HasPrefix(got[0], "[192.0.2.2]:2222 ") {
		t.Fatalf("host keys b = %q", got)
	}
}

func TestExportWithoutKeys(t *testing.T) {
	_, list, kh := fixture(t)
	pl, err := Decrypt(export(t, list, kh, "correct horse", false), "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if len(pl.Keys) != 0 {
		t.Fatalf("keys exported with IncludeKeys=false: %d", len(pl.Keys))
	}
}

func TestExportRefusals(t *testing.T) {
	_, list, kh := fixture(t)
	if _, err := Export(list, ExportOptions{Passphrase: "short", KnownHostsFiles: []string{kh}}); err == nil {
		t.Fatal("short passphrase accepted")
	}
	if _, err := Export(nil, ExportOptions{Passphrase: "long enough"}); err == nil {
		t.Fatal("empty export accepted")
	}
	list[0].KeyFile = filepath.Join(t.TempDir(), "missing")
	if _, err := Export(list, ExportOptions{Passphrase: "long enough", IncludeKeys: true, KnownHostsFiles: []string{kh}, Iterations: testIter}); err == nil || !strings.Contains(err.Error(), "a: read key") {
		t.Fatalf("unreadable key: err = %v", err)
	}
}

func TestDecryptRejects(t *testing.T) {
	_, list, kh := fixture(t)
	data := export(t, list, kh, "correct horse", true)
	if _, err := Decrypt(data, "wrong horse"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	var f map[string]any
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	f["iterations"] = float64(testIter + 1) // header is bound by the GCM tag
	tampered, _ := json.Marshal(f)
	if _, err := Decrypt(tampered, "correct horse"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered header: %v", err)
	}
	f["iterations"] = float64(1)
	weak, _ := json.Marshal(f)
	if _, err := Decrypt(weak, "correct horse"); err == nil || errors.Is(err, ErrDecrypt) {
		t.Fatalf("weak iteration count: %v", err)
	}
	if _, err := Decrypt([]byte(`{"format":"other"}`), "x"); err == nil {
		t.Fatal("foreign file accepted")
	}
	f["iterations"] = float64(testIter)
	f["version"] = float64(99)
	future, _ := json.Marshal(f)
	if _, err := Decrypt(future, "correct horse"); err == nil || !strings.Contains(err.Error(), "version 99") {
		t.Fatalf("future version: %v", err)
	}
}

// memStore is an in-memory profile store for Import.
type memStore map[string]profiles.Profile

func (m memStore) opts(sshDir string) ImportOptions {
	return ImportOptions{
		SSHDir: sshDir,
		Exists: func(n string) bool { _, ok := m[n]; return ok },
		Upsert: func(p profiles.Profile) error { m[p.Name] = p; return nil },
	}
}

func TestImportWritesKeysAndHostKeys(t *testing.T) {
	_, list, kh := fixture(t)
	pl, err := Decrypt(export(t, list, kh, "correct horse", true), "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), ".ssh") // does not exist yet
	// A different key already sits where a's key would go: it must be
	// kept, and a's key written next to it.
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "sshvpn_a"), []byte("SOMEONE ELSE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "known_hosts"), []byte("192.0.2.1 ssh-ed25519 AAAAC3NzaHOSTA"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := memStore{}
	res, err := Import(pl, store.opts(home))
	if err != nil {
		t.Fatal(err)
	}
	if done, skipped, failed := res.Counts(); done != 2 || skipped != 0 || failed != 0 {
		t.Fatalf("counts = %d/%d/%d, items %+v", done, skipped, failed, res.Items)
	}
	if got := store["a"].KeyFile; got != filepath.Join(home, "sshvpn_a-2") {
		t.Fatalf("a key_file = %s", got)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "sshvpn_a")); string(b) != "SOMEONE ELSE\n" {
		t.Fatal("an existing, different key was overwritten")
	}
	if b, _ := os.ReadFile(store["a"].KeyFile); string(b) != "PRIVATE-a\n" {
		t.Fatalf("a key = %q", b)
	}
	if _, err := os.Stat(store["a"].KeyFile + ".pub"); err != nil {
		t.Fatalf("a .pub: %v", err)
	}
	if got := store["b"].KeyFile; got != filepath.Join(home, "sshvpn_b") {
		t.Fatalf("b key_file = %s", got)
	}
	// HOSTA was already present (without a trailing newline): only
	// HOSTB is added, on its own line.
	if res.KnownHostsAdded != 1 {
		t.Fatalf("known_hosts added = %d", res.KnownHostsAdded)
	}
	khAfter, _ := os.ReadFile(filepath.Join(home, "known_hosts"))
	if want := "192.0.2.1 ssh-ed25519 AAAAC3NzaHOSTA\n[192.0.2.2]:2222 ssh-ed25519 AAAAC3NzaHOSTB\n"; string(khAfter) != want {
		t.Fatalf("known_hosts = %q", khAfter)
	}
	// Importing again reuses the identical keys and adds nothing.
	store2 := memStore{}
	res, err = Import(pl, store2.opts(home))
	if err != nil {
		t.Fatal(err)
	}
	if store2["a"].KeyFile != filepath.Join(home, "sshvpn_a-2") || res.KnownHostsAdded != 0 {
		t.Fatalf("second import: a=%s added=%d", store2["a"].KeyFile, res.KnownHostsAdded)
	}
}

func TestImportSkipReplaceAndOnly(t *testing.T) {
	_, list, kh := fixture(t)
	pl, err := Decrypt(export(t, list, kh, "correct horse", true), "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	store := memStore{"a": {Name: "a", Host: "203.0.113.1", Notes: "mine"}}
	res, err := Import(pl, store.opts(home))
	if err != nil {
		t.Fatal(err)
	}
	if res.Items[0].Action != ActionSkipped || store["a"].Notes != "mine" || res.Items[1].Action != ActionImported {
		t.Fatalf("skip: items %+v", res.Items)
	}
	if _, err := os.Stat(filepath.Join(home, "sshvpn_a")); err == nil {
		t.Fatal("a skipped profile's key was written")
	}
	opts := store.opts(home)
	opts.Replace = true
	opts.Only = []string{"a", "nope"}
	res, err = Import(pl, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Items[0].Action != ActionReplaced || store["a"].Notes != "first" {
		t.Fatalf("replace: items %+v", res.Items)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "nope: not in this export") {
		t.Fatalf("warnings = %q", res.Warnings)
	}
}

func TestImportUpsertFailureIsPerProfile(t *testing.T) {
	_, list, kh := fixture(t)
	pl, err := Decrypt(export(t, list, kh, "correct horse", false), "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	store := memStore{}
	opts := store.opts(t.TempDir())
	opts.Upsert = func(p profiles.Profile) error {
		if p.Name == "a" {
			return errors.New("in use")
		}
		store[p.Name] = p
		return nil
	}
	res, err := Import(pl, opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Items[0].Action != ActionFailed || res.Items[1].Action != ActionImported {
		t.Fatalf("items %+v", res.Items)
	}
	// Without keys in the export the original key_file stays; it
	// exists in this test, so no warning.
	if store["b"].KeyFile != list[1].KeyFile {
		t.Fatalf("b key_file = %s", store["b"].KeyFile)
	}
}
