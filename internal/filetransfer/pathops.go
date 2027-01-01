package filetransfer

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// pathOps splits and joins the paths of one side of a transfer.
// Remote (SFTP) paths always use "/"; local paths follow the OS, so
// on Windows they use "\". On Linux the two are identical.
type pathOps struct{ remote bool }

// destOps and sourceOps pick the rules for each side: an upload
// writes remote paths and reads local ones, a download the reverse.
func destOps(dir Direction) pathOps   { return pathOps{remote: dir == Upload} }
func sourceOps(dir Direction) pathOps { return pathOps{remote: dir == Download} }

func (o pathOps) Dir(p string) string {
	if o.remote {
		return path.Dir(p)
	}
	return filepath.Dir(p)
}

func (o pathOps) Base(p string) string {
	if o.remote {
		return path.Base(p)
	}
	return filepath.Base(p)
}

func (o pathOps) Ext(p string) string {
	if o.remote {
		return path.Ext(p)
	}
	return filepath.Ext(p)
}

func (o pathOps) Join(a, b string) string {
	if o.remote {
		return path.Join(a, b)
	}
	return filepath.Join(a, b)
}

func (o pathOps) sep() string {
	if o.remote {
		return "/"
	}
	return string(filepath.Separator)
}

// Depth counts the separators in p, so a folder sorts after its parent.
// Local paths on Windows may use "\" or "/".
func (o pathOps) Depth(p string) int {
	if o.remote {
		return strings.Count(p, "/")
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if os.IsPathSeparator(p[i]) {
			n++
		}
	}
	return n
}

// HasPrefix reports whether value is prefix or lies inside it.
func (o pathOps) HasPrefix(value, prefix string) bool {
	return value == prefix || strings.HasPrefix(value, prefix+o.sep())
}
