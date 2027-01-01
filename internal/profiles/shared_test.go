package profiles

import (
	"os"
	"path/filepath"
	"testing"

	"sshvpn/internal/config"
)

// Two stores on one file stand for two processes (the GUI and the
// daemon or CLI): each sees what the other saved, and a save by one
// does not drop the other's profiles.
func TestStoreSeesOtherProcessChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	gui, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := gui.Upsert(Profile{Name: "a", Host: "192.0.2.1", KeyFile: "/k"}); err != nil {
		t.Fatal(err)
	}
	daemon, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Upsert(Profile{Name: "b", Host: "192.0.2.2", KeyFile: "/k"}); err != nil {
		t.Fatal(err)
	}
	// The engine that is not this platform's default, so it is stored.
	other := "native"
	if config.DefaultEngine() == "native" {
		other = "openssh"
	}
	if err := daemon.SetEngine("a", other); err != nil {
		t.Fatal(err)
	}
	if _, ok := gui.Get("b"); !ok {
		t.Fatal("the other store's new profile is not visible")
	}
	if p, _ := gui.Get("a"); p.Engine != other {
		t.Fatalf("engine = %q, want the other store's change (%s)", p.Engine, other)
	}
	if err := gui.Upsert(Profile{Name: "c", Host: "192.0.2.3", KeyFile: "/k"}); err != nil {
		t.Fatal(err)
	}
	list, _ := daemon.List()
	if len(list) != 3 {
		t.Fatalf("daemon sees %d profiles after the GUI's save, want 3", len(list))
	}

	// A damaged file keeps what is in memory; a removed one too.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if list, _ := gui.List(); len(list) != 3 {
		t.Fatalf("damaged file: %d profiles in memory, want 3", len(list))
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, ok := gui.Get("c"); !ok {
		t.Fatal("removed file: profile c is gone from memory")
	}
}
