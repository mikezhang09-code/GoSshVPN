//go:build !windows

package tui

import (
	"os"
	"strings"
	"testing"

	"sshvpn/internal/filetransfer"
)

func entry(name string, dir bool) filetransfer.Info {
	mode := os.FileMode(0644)
	if dir {
		mode = os.ModeDir | 0755
	}
	return filetransfer.Info{Name: name, Path: "/x/" + name, Mode: mode, Size: 10}
}

func TestSortEntriesDirsFirst(t *testing.T) {
	entries := []filetransfer.Info{entry("b.txt", false), entry("Zdir", true), entry("a.txt", false), entry("adir", true)}
	sortEntries(entries)
	got := []string{entries[0].Name, entries[1].Name, entries[2].Name, entries[3].Name}
	want := []string{"adir", "Zdir", "a.txt", "b.txt"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

func TestPaneSourcesMarkedOrCursor(t *testing.T) {
	p := filePane{entries: []filetransfer.Info{entry("a", false), entry("b", false), entry("c", false)}, cursor: 1}
	if got := p.sources(); len(got) != 1 || got[0] != "/x/b" {
		t.Fatalf("cursor sources = %v, want [/x/b]", got)
	}
	p.marked = map[string]bool{"/x/c": true, "/x/a": true}
	got := p.sources()
	if len(got) != 2 || got[0] != "/x/a" || got[1] != "/x/c" {
		t.Fatalf("marked sources = %v, want [/x/a /x/c] in listing order", got)
	}
}

func TestFilesKeyNavigationAndMark(t *testing.T) {
	app := &App{}
	f := newFilesState(app)
	app.files = f
	f.local = filePane{dir: "/x", entries: []filetransfer.Info{entry("a", false), entry("b", false)}}
	f.remote = filePane{dir: "/y", entries: []filetransfer.Info{entry("r", false)}}

	f.handleKey("down")
	if f.local.cursor != 1 {
		t.Fatalf("cursor = %d, want 1", f.local.cursor)
	}
	f.handleKey("down") // clamp at bottom
	if f.local.cursor != 1 {
		t.Fatalf("cursor = %d, want clamped 1", f.local.cursor)
	}
	f.handleKey("up")
	f.handleKey(" ") // mark a, advance to b
	if !f.local.marked["/x/a"] || f.local.cursor != 1 {
		t.Fatalf("marked=%v cursor=%d, want a marked, cursor 1", f.local.marked, f.local.cursor)
	}
	f.handleKey("tab")
	if f.active != paneRemote {
		t.Fatalf("active = %d, want remote", f.active)
	}
	f.handleKey("left")
	if f.active != paneLocal {
		t.Fatalf("active = %d, want local", f.active)
	}
	f.handleKey("right")
	if f.active != paneRemote {
		t.Fatalf("active = %d, want remote", f.active)
	}
}

func TestParseKeysArrowsAndEsc(t *testing.T) {
	keys, rest := parseKeys([]byte{0x1b, '[', 'C', 0x1b, '[', 'D', 0x1b, 'q'})
	want := []string{"right", "left", "esc", "q"}
	if len(keys) != len(want) || len(rest) != 0 {
		t.Fatalf("keys=%v rest=%q, want %v", keys, rest, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("keys=%v, want %v", keys, want)
		}
	}
}

func TestRenderPaneMarksAndDirs(t *testing.T) {
	p := filePane{
		dir:     "/home/mike",
		entries: []filetransfer.Info{entry("docs", true), entry("a.txt", false)},
		marked:  map[string]bool{"/x/a.txt": true},
	}
	lines := renderPane("This machine", p, true, 40, 6)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "docs/") || !strings.Contains(joined, "* a.txt") {
		t.Fatalf("pane render missing dir/mark:\n%s", joined)
	}
}

func TestPadVisibleIgnoresANSI(t *testing.T) {
	s := ansiRed + "abc" + ansiReset
	if got := padVisible(s, 6); !strings.HasSuffix(got, "   ") {
		t.Fatalf("padVisible = %q, want 3 trailing spaces", got)
	}
}
