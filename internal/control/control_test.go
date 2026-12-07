package control

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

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

func TestManagerCleanupResolvesTunInterfaceAndRejectsActiveSession(t *testing.T) {
	dir := t.TempDir()
	store, err := profiles.Open(filepath.Join(dir, "profiles.json"))
	if err != nil {
		t.Fatalf("profiles.Open: %v", err)
	}
	mgr := NewManager(store, log.New(log.ErrorLevel))
	defer mgr.Close()

	var gotIface, gotProf string
	var calls int
	mgr.cleanupFn = func(iface, profile string) {
		gotIface = iface
		gotProf = profile
		calls++
	}

	// 1. No active profile -> defaults to "tun0".
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup with no profile: %v", err)
	}
	if gotIface != "tun0" || gotProf != "" || calls != 1 {
		t.Fatalf("got (%q, %q, calls=%d), want (tun0, '', 1)", gotIface, gotProf, calls)
	}

	// 2. Active profile with custom tun_interface -> uses "tun1".
	if err := store.Upsert(profiles.Profile{
		Name:         "custom",
		Host:         "203.0.113.10",
		KeyFile:      "/root/.ssh/id_ed25519",
		TunInterface: "tun1",
	}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup with custom iface: %v", err)
	}
	if gotIface != "tun1" || gotProf != "custom" || calls != 2 {
		t.Fatalf("got (%q, %q, calls=%d), want (tun1, custom, 2)", gotIface, gotProf, calls)
	}

	// 3. Active session -> Cleanup must fail and not invoke cleanupFn.
	mgr.mu.Lock()
	mgr.session = &activeSession{}
	mgr.state = "connected"
	mgr.mu.Unlock()
	if err := mgr.Cleanup(); err == nil {
		t.Fatalf("expected Cleanup error while session active, got nil")
	}
	if calls != 2 {
		t.Fatalf("cleanupFn invoked while session active (calls=%d)", calls)
	}

	// 4. Connecting state -> Cleanup must also fail.
	mgr.mu.Lock()
	mgr.session = nil
	mgr.state = "connecting"
	mgr.mu.Unlock()
	if err := mgr.Cleanup(); err == nil {
		t.Fatalf("expected Cleanup error while connecting, got nil")
	}

	// 5. Concurrent Cleanup and state transitions cannot interleave cleanupFn
	// with a live session (verifies m.mu is held for the entire Cleanup).
	mgr.mu.Lock()
	mgr.state = "disconnected"
	mgr.mu.Unlock()
	mgr.cleanupFn = func(iface, profile string) {
		time.Sleep(2 * time.Millisecond)
		if mgr.session != nil || mgr.state == "connecting" {
			t.Errorf("cleanupFn ran while session=%v state=%q", mgr.session != nil, mgr.state)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = mgr.Cleanup()
		}()
		go func() {
			defer wg.Done()
			mgr.mu.Lock()
			mgr.state = "connecting"
			mgr.mu.Unlock()
			time.Sleep(time.Millisecond)
			mgr.mu.Lock()
			mgr.state = "disconnected"
			mgr.mu.Unlock()
		}()
	}
	wg.Wait()
}
