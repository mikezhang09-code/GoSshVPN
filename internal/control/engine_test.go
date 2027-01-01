package control

import (
	"path/filepath"
	"testing"

	"sshvpn/internal/config"
	"sshvpn/internal/profiles"
)

// The engine of the VPS in use cannot change under the running pool;
// other profiles change over the control socket.
func TestSetEngine(t *testing.T) {
	mgr, store := newSSHOnlyManager(t)
	// A non-default engine is stored on the profile (the default is
	// stored as unset): native on Linux, openssh on Windows.
	other := config.EngineNative
	if config.DefaultEngine() == config.EngineNative {
		other = config.EngineOpenSSH
	}
	mgr.mu.Lock()
	mgr.session = &activeSession{profile: profiles.Profile{Name: "vpn1"}}
	mgr.state = "connected"
	mgr.mu.Unlock()
	if err := mgr.SetEngine("vpn1", other); err == nil {
		t.Fatal("SetEngine on the VPS in use: want error")
	}
	if p, _ := store.Get("vpn1"); p.Engine != "" {
		t.Fatalf("engine changed while in use: %q", p.Engine)
	}

	sock := filepath.Join(t.TempDir(), "control.sock")
	srv := NewServer(sock, mgr)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	cli := NewClient(sock)
	if err := cli.SetEngine("files", other); err != nil {
		t.Fatalf("SetEngine over socket: %v", err)
	}
	if p, _ := store.Get("files"); p.Engine != other {
		t.Fatalf("store engine = %q", p.Engine)
	}
	if err := cli.SetEngine("files", "bogus"); err == nil {
		t.Fatal("SetEngine accepted an unknown engine over the socket")
	}
}
