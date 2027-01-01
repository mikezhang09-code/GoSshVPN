package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sshvpn/internal/profiles"
)

// A jump profile keeps its jump settings, its separate jump key and the
// pins of both hops across export and import. A jump key that is the
// profile's own key is not exported twice and follows key_file.
func TestJumpExportImport(t *testing.T) {
	dir, list, kh := fixture(t)
	if err := os.WriteFile(filepath.Join(dir, "key_jump"), []byte("PRIVATE-jump\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 192.0.2.1 (profile a's host) becomes the jump host for two profiles.
	j := profiles.Profile{Name: "j", Host: "10.9.9.9", Port: 22, User: "alice", KeyFile: list[1].KeyFile,
		JumpHost: "192.0.2.1", JumpUser: "hop", JumpKeyFile: filepath.Join(dir, "key_jump")}
	same := profiles.Profile{Name: "same", Host: "10.9.9.8", Port: 22, User: "alice", KeyFile: list[1].KeyFile,
		JumpHost: "192.0.2.1", JumpKeyFile: list[1].KeyFile}
	f, _ := os.OpenFile(kh, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("10.9.9.9 ssh-ed25519 AAAAC3NzaTARGET\n")
	f.Close()

	pl, err := Decrypt(export(t, []profiles.Profile{j, same}, kh, "correct horse", true), "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	pins := strings.Join(pl.HostKeys["j"], "\n")
	if !strings.Contains(pins, "AAAAC3NzaTARGET") || !strings.Contains(pins, "AAAAC3NzaHOSTA") || strings.Contains(pins, "REVOKED") {
		t.Fatalf("j pins:\n%s", pins)
	}
	if string(pl.JumpKeys["j"].Private) != "PRIVATE-jump\n" {
		t.Fatalf("jump key: %+v", pl.JumpKeys["j"])
	}
	if _, ok := pl.JumpKeys["same"]; ok {
		t.Fatal("a jump key equal to the profile key was exported separately")
	}

	home := filepath.Join(t.TempDir(), ".ssh")
	store := memStore{}
	res, err := Import(pl, store.opts(home))
	if err != nil {
		t.Fatal(err)
	}
	if done, _, failed := res.Counts(); done != 2 || failed != 0 {
		t.Fatalf("items %+v", res.Items)
	}
	got := store["j"]
	if got.JumpHost != "192.0.2.1" || got.JumpUser != "hop" || got.JumpKeyFile != filepath.Join(home, "sshvpn_j-jump") {
		t.Fatalf("imported j: %+v", got)
	}
	if b, _ := os.ReadFile(got.JumpKeyFile); string(b) != "PRIVATE-jump\n" {
		t.Fatalf("jump key file = %q", b)
	}
	if s := store["same"]; s.JumpKeyFile != "" || s.KeyFile != filepath.Join(home, "sshvpn_same") {
		t.Fatalf("imported same: key %s jump key %q", s.KeyFile, s.JumpKeyFile)
	}
	khOut, _ := os.ReadFile(filepath.Join(home, "known_hosts"))
	if !strings.Contains(string(khOut), "AAAAC3NzaTARGET") || !strings.Contains(string(khOut), "AAAAC3NzaHOSTA") {
		t.Fatalf("known_hosts after import:\n%s", khOut)
	}
}
