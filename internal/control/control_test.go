package control

import (
	"path/filepath"
	"testing"

	"sshvpn/internal/log"
	"sshvpn/internal/profiles"
)

func TestControlServerClientRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store, err := profiles.Open(filepath.Join(dir, "profiles.json"))
	if err != nil {
		t.Fatalf("profiles.Open: %v", err)
	}
	logger := log.New(log.InfoLevel)
	mgr := NewManager(store, logger)
	defer mgr.Close()

	sock := filepath.Join(dir, "control.sock")
	srv := NewServer(sock, mgr)
	if err := srv.Start(); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	defer srv.Stop()

	cli := NewClient(sock)
	if !cli.Ping() {
		t.Fatalf("expected Ping() == true")
	}

	st, err := cli.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.State != "disconnected" {
		t.Fatalf("State = %q, want disconnected", st.State)
	}

	if err := cli.UpsertVPS(profiles.Profile{
		Name:    "seoul",
		Host:    "158.247.219.151",
		KeyFile: "/root/.ssh/id_ed25519",
	}); err != nil {
		t.Fatalf("UpsertVPS: %v", err)
	}

	list, active, err := cli.ListVPS()
	if err != nil {
		t.Fatalf("ListVPS: %v", err)
	}
	if len(list) != 1 || active != "seoul" {
		t.Fatalf("ListVPS got len=%d active=%q, want 1 seoul", len(list), active)
	}

	if err := cli.RemoveVPS("seoul"); err != nil {
		t.Fatalf("RemoveVPS: %v", err)
	}
	list, _, err = cli.ListVPS()
	if err != nil || len(list) != 0 {
		t.Fatalf("expected empty list after remove, got len=%d err=%v", len(list), err)
	}
}
