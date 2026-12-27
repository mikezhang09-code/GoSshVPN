package control

import (
	"path/filepath"
	"strings"
	"testing"

	"sshvpn/internal/log"
	"sshvpn/internal/profiles"
)

func newSSHOnlyManager(t *testing.T) (*Manager, *profiles.Store) {
	t.Helper()
	dir := t.TempDir()
	store, err := profiles.Open(filepath.Join(dir, "profiles.json"))
	if err != nil {
		t.Fatalf("profiles.Open: %v", err)
	}
	for _, p := range []profiles.Profile{
		{Name: "vpn1", Host: "192.0.2.1", KeyFile: "/k"},
		{Name: "files", Host: "192.0.2.2", KeyFile: "/k", SSHOnly: true},
	} {
		if err := store.Upsert(p); err != nil {
			t.Fatalf("Upsert %s: %v", p.Name, err)
		}
	}
	mgr := NewManager(store, log.New(log.ErrorLevel))
	t.Cleanup(func() {
		// Drop the fake session before Close, which would stop it.
		mgr.mu.Lock()
		mgr.session = nil
		mgr.mu.Unlock()
		mgr.Close()
	})
	return mgr, store
}

// Connecting an SSH-only profile is refused before anything is torn
// down, so a VPN running on another VPS stays up.
func TestConnectRefusesSSHOnlyAndKeepsRunningVPN(t *testing.T) {
	mgr, store := newSSHOnlyManager(t)
	running := &activeSession{profile: profiles.Profile{Name: "vpn1"}}
	mgr.mu.Lock()
	mgr.session = running
	mgr.state = "connected"
	mgr.mu.Unlock()

	err := mgr.Connect("files", "")
	if err == nil || !strings.Contains(err.Error(), profiles.SSHOnlyLabel) {
		t.Fatalf("Connect(files) err = %v, want SSH-only refusal", err)
	}
	mgr.mu.Lock()
	sess, state, connecting := mgr.session, mgr.state, mgr.connecting
	mgr.mu.Unlock()
	if sess != running || state != "connected" || connecting != "" {
		t.Fatalf("after refusal: session kept=%v state=%q connecting=%q", sess == running, state, connecting)
	}

	// Connect with no name uses the active profile: refused too when it
	// is SSH-only.
	if err := store.SetActive("files"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Connect("", ""); err == nil {
		t.Fatalf("Connect(\"\") with an SSH-only active profile: want refusal")
	}
}

// The VPS in use cannot be made SSH-only under itself; others can, and
// turning SSH-only off is always allowed.
func TestSetSSHOnlyRefusesProfileInUse(t *testing.T) {
	mgr, store := newSSHOnlyManager(t)
	mgr.mu.Lock()
	mgr.session = &activeSession{profile: profiles.Profile{Name: "vpn1"}}
	mgr.state = "connected"
	mgr.mu.Unlock()

	if err := mgr.SetSSHOnly("vpn1", true); err == nil {
		t.Fatalf("SetSSHOnly(vpn1 in use, true): want error")
	}
	if err := mgr.UpsertProfile(profiles.Profile{Name: "vpn1", Host: "192.0.2.1", KeyFile: "/k", SSHOnly: true}); err == nil {
		t.Fatalf("UpsertProfile(vpn1 in use, ssh_only): want error")
	}
	if p, _ := store.Get("vpn1"); p.SSHOnly {
		t.Fatalf("vpn1 was made SSH-only while in use")
	}
	if err := mgr.SetSSHOnly("files", false); err != nil {
		t.Fatalf("SetSSHOnly(files, false): %v", err)
	}
	// Editing or deleting the VPS in use is refused; other VPS are fine.
	if err := mgr.UpsertProfile(profiles.Profile{Name: "vpn1", Host: "198.51.100.1", KeyFile: "/k"}); err == nil {
		t.Fatalf("UpsertProfile(vpn1 in use): want error")
	}
	if p, _ := store.Get("vpn1"); p.Host != "192.0.2.1" {
		t.Fatalf("vpn1 edited while in use: host=%s", p.Host)
	}
	if err := mgr.RemoveProfile("vpn1"); err == nil {
		t.Fatalf("RemoveProfile(vpn1 in use): want error")
	}
	if err := mgr.UpsertProfile(profiles.Profile{Name: "files", Host: "198.51.100.2", KeyFile: "/k"}); err != nil {
		t.Fatalf("UpsertProfile(files idle): %v", err)
	}
	if err := mgr.UpsertProfile(profiles.Profile{Name: "new", Host: "198.51.100.3", KeyFile: "/k"}); err != nil {
		t.Fatalf("UpsertProfile(new): %v", err)
	}
	if err := mgr.RemoveProfile("new"); err != nil {
		t.Fatalf("RemoveProfile(new): %v", err)
	}

	// A profile still connecting counts as in use.
	mgr.mu.Lock()
	mgr.session = nil
	mgr.state = "connecting"
	mgr.connecting = "files"
	mgr.mu.Unlock()
	if err := mgr.SetSSHOnly("files", true); err == nil {
		t.Fatalf("SetSSHOnly(files connecting, true): want error")
	}
	mgr.mu.Lock()
	mgr.state = "disconnected"
	mgr.connecting = ""
	mgr.mu.Unlock()
	if err := mgr.SetSSHOnly("files", true); err != nil {
		t.Fatalf("SetSSHOnly(files idle, true): %v", err)
	}
}

func TestSSHOnlyOverControlSocket(t *testing.T) {
	mgr, store := newSSHOnlyManager(t)
	sock := filepath.Join(t.TempDir(), "control.sock")
	srv := NewServer(sock, mgr)
	if err := srv.Start(); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	defer srv.Stop()
	cli := NewClient(sock)

	if err := cli.SetSSHOnly("vpn1", true); err != nil {
		t.Fatalf("SetSSHOnly: %v", err)
	}
	list, _, err := cli.ListVPS()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.Name == "vpn1" && !p.SSHOnly {
			t.Fatalf("ListVPS: vpn1 not marked ssh_only")
		}
	}
	if _, err := cli.Connect("vpn1", ""); err == nil || !strings.Contains(err.Error(), profiles.SSHOnlyLabel) {
		t.Fatalf("Connect over socket err = %v, want SSH-only refusal", err)
	}
	if err := cli.SetSSHOnly("nope", true); err == nil {
		t.Fatalf("SetSSHOnly on a missing profile: want error")
	}
	if p, _ := store.Get("vpn1"); !p.SSHOnly {
		t.Fatalf("store not updated")
	}
}

// While a connect is in flight, Status names the profile being connected,
// not the store's default (which only moves once the connect succeeds).
func TestStatusReportsConnectingProfile(t *testing.T) {
	mgr, store := newSSHOnlyManager(t)
	def := store.Active()
	other := "vpn1"
	if def == other {
		other = "files"
	}
	mgr.mu.Lock()
	mgr.state = "connecting"
	mgr.connecting = other
	mgr.mu.Unlock()
	if got := mgr.Status().ActiveProfile; got != other {
		t.Fatalf("connecting Status().ActiveProfile = %q, want %q", got, other)
	}
	mgr.mu.Lock()
	mgr.state = "disconnected"
	mgr.connecting = ""
	mgr.mu.Unlock()
	if got := mgr.Status().ActiveProfile; got != def {
		t.Fatalf("idle Status().ActiveProfile = %q, want default %q", got, def)
	}
}
