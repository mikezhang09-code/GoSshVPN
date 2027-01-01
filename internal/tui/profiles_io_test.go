//go:build !windows

package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sshvpn/internal/control"
	"sshvpn/internal/profiles"
)

// typeKeys returns a channel that yields each line's characters
// followed by enter, the way keyReader feeds the TUI.
func typeKeys(lines ...string) chan string {
	ch := make(chan string, 1024)
	for _, l := range lines {
		for _, r := range l {
			ch <- string(r)
		}
		ch <- "enter"
	}
	close(ch)
	return ch
}

func TestProfilesExportImportTUI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	src := t.TempDir()
	key := filepath.Join(src, "id_x")
	if err := os.WriteFile(key, []byte("PRIVATE-X\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storeA, err := profiles.Open(filepath.Join(src, "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"x", "y"} {
		if err := storeA.Upsert(profiles.Profile{Name: n, Host: "192.0.2.7", User: "ops", KeyFile: key}); err != nil {
			t.Fatal(err)
		}
	}
	a := &App{client: control.NewClient(filepath.Join(src, "none.sock")), store: storeA}
	out := filepath.Join(src, "out.sshvpn")

	// [p] e, only x, with keys, to out, passphrase twice (first too
	// short, then a mismatch, then right), Enter at the end.
	ch := make(chan string, 1024)
	ch <- "e"
	for k := range typeKeys("x", "y", out, "short", "long enough", "different!", "long enough", "long enough", "") {
		ch <- k
	}
	close(ch)
	a.runProfilesIO(ch)
	if a.noticeIsErr || !strings.Contains(a.notice, "Exported 1 VPS profile") {
		t.Fatalf("export notice: %q", a.notice)
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("export file: %v %v", fi, err)
	}

	dst := t.TempDir()
	storeB, err := profiles.Open(filepath.Join(dst, "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := &App{client: control.NewClient(filepath.Join(dst, "none.sock")), store: storeB}
	ch = make(chan string, 1024)
	ch <- "i"
	for k := range typeKeys(out, "wrong pass", "long enough", "all", "") {
		ch <- k
	}
	close(ch)
	b.runProfilesIO(ch)
	if b.noticeIsErr || !strings.Contains(b.notice, "Imported 1, skipped 0, failed 0") {
		t.Fatalf("import notice: %q", b.notice)
	}
	p, ok := storeB.Get("x")
	if !ok || p.KeyFile != filepath.Join(home, ".ssh", "sshvpn_x") {
		t.Fatalf("imported: %+v", p)
	}
	if got, _ := os.ReadFile(p.KeyFile); string(got) != "PRIVATE-X\n" {
		t.Fatalf("key = %q", got)
	}
	if _, ok := storeB.Get("y"); ok {
		t.Fatal("y was not selected for export but was imported")
	}
}
