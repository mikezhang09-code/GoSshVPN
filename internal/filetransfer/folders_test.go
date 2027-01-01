package filetransfer

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A download creates local folders, whose paths use the OS separator
// ("\" on Windows): parents must still be made before their children.
// Before Depth, Windows sorted every local folder to depth 0 and made
// them all at once, so nested folders failed.
func TestEnsureFoldersLocalNested(t *testing.T) {
	root := t.TempDir()
	var folders []transferItem
	// Children listed before parents, several per level.
	for _, rel := range []string{
		"t/a b/c/d", "t/a b/c/e", "t/x/y", "t/a b/c", "t/x", "t/a b", "t",
	} {
		folders = append(folders, transferItem{
			dest: filepath.Join(root, filepath.FromSlash(rel)), name: filepath.Base(rel),
			isDir: true, choice: Replace, info: Info{Mode: os.ModeDir | 0o755},
		})
	}
	j := &Job{dir: Download}
	var total Summary
	if err := j.ensureFolders(context.Background(), &transferPlan{folders: folders}, Local{}, &total); err != nil {
		t.Fatal(err)
	}
	if len(total.Problems) != 0 {
		t.Fatalf("problems: %+v", total.Problems)
	}
	for _, f := range folders {
		if fi, err := os.Stat(f.dest); err != nil || !fi.IsDir() {
			t.Fatalf("%s was not created: %v", f.dest, err)
		}
	}
}

func TestPathOpsDepth(t *testing.T) {
	remote := pathOps{remote: true}
	if got := remote.Depth("/upload/a/b"); got != 3 {
		t.Fatalf("remote depth = %d, want 3", got)
	}
	local := pathOps{}
	p := filepath.Join(string(filepath.Separator)+"x", "y", "z")
	if got := local.Depth(p); got != 3 {
		t.Fatalf("local depth of %q = %d, want 3", p, got)
	}
	if filepath.Separator == '\\' {
		if got := local.Depth(`C:\a/b\c`); got != 3 {
			t.Fatalf("mixed separators: depth = %d, want 3", got)
		}
	}
}
