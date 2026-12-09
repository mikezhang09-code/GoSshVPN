package filetransfer

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Side is the common filesystem surface used by the scanner. Paths are raw
// byte strings held in Go strings; no UTF-8 conversion is performed.
type Side interface {
	List(context.Context, string) ([]Info, error)
	Info(context.Context, string) (Info, error)
	RealPath(context.Context, string) (string, error)
	Mkdir(context.Context, string, os.FileMode) error
	Remove(context.Context, string) error
	Move(context.Context, string, string, bool) error
	OpenRead(context.Context, string) (ReadAtCloser, error)
	OpenWrite(context.Context, string, bool, os.FileMode) (WriteAtCloser, error)
	SetInfo(context.Context, string, os.FileMode, time.Time) error
}

type ReadAtCloser interface {
	io.ReaderAt
	io.Closer
}
type WriteAtCloser interface {
	io.WriterAt
	io.Closer
	SetInfo(os.FileMode, time.Time) error
}

// Local implements Side using the local Linux filesystem.
type Local struct{}

func (Local) List(ctx context.Context, name string) ([]Info, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(name)
	if err != nil {
		return nil, err
	}
	out := make([]Info, 0, len(entries))
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p := filepath.Join(name, e.Name())
		i, err := localInfo(p, e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (Local) Info(ctx context.Context, name string) (Info, error) {
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	return localInfo(name, filepath.Base(name))
}

func localInfo(name, stored string) (Info, error) {
	st, err := os.Lstat(name)
	if err != nil {
		return Info{}, err
	}
	i := Info{Name: stored, Path: name, Size: uint64(maxInt64(st.Size())), Mode: st.Mode(), ModTime: st.ModTime()}
	if st.Mode()&os.ModeSymlink != 0 {
		target, readErr := os.Readlink(name)
		if readErr == nil {
			i.LinkTarget = target
		}
		resolved, statErr := os.Stat(name)
		if statErr == nil && resolved.Mode().IsRegular() {
			i.Size = uint64(maxInt64(resolved.Size()))
			i.Mode = resolved.Mode() | os.ModeSymlink
			i.ModTime = resolved.ModTime()
		} else if statErr == nil && resolved.IsDir() {
			i.Mode = os.ModeDir | os.ModeSymlink
			i.ModTime = resolved.ModTime()
		} else {
			// Broken link (or a link to a device/pipe): clear the target
			// so the scanner records it as a problem instead of a file.
			i.Mode = os.ModeSymlink
			i.LinkTarget = ""
		}
	}
	return i, nil
}

func maxInt64(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}
func (Local) RealPath(ctx context.Context, name string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(name)
}
func (Local) Mkdir(ctx context.Context, name string, mode os.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Mkdir(name, mode)
}
func (Local) Remove(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Remove(name)
}
func (Local) Move(ctx context.Context, oldName, newName string, replace bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if replace {
		// POSIX rename replaces the destination atomically: readers see
		// the old file or the complete new one, never an absent name.
		return os.Rename(oldName, newName)
	}
	// No-replace: hard-link claims the name atomically and fails if it
	// was taken after the scan; then drop the partial name.
	if err := os.Link(oldName, newName); err != nil {
		return err
	}
	return os.Remove(oldName)
}
func (Local) OpenRead(ctx context.Context, name string) (ReadAtCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return os.Open(name)
}
func (Local) OpenWrite(ctx context.Context, name string, resume bool, mode os.FileMode) (WriteAtCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Fresh partial: create exclusively. Resume: the partial must still
	// exist — creating a new empty file at a resume offset would leave
	// a zero-filled hole that looks complete. Mirrors the SFTP flags.
	flags := os.O_WRONLY
	if !resume {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(name, flags, 0600)
	if err != nil {
		return nil, err
	}
	return &localWriter{File: f, mode: mode}, nil
}
func (Local) SetInfo(ctx context.Context, name string, mode os.FileMode, mt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Chmod(name, mode.Perm()); err != nil {
		return err
	}
	if !mt.IsZero() {
		return os.Chtimes(name, mt, mt)
	}
	return nil
}

type localWriter struct {
	*os.File
	mode os.FileMode
}

func (w *localWriter) SetInfo(mode os.FileMode, mt time.Time) error {
	if err := w.Chmod(mode.Perm()); err != nil {
		return err
	}
	if !mt.IsZero() {
		return os.Chtimes(w.Name(), mt, mt)
	}
	return nil
}

// Remote implements Side over one SFTP connection.
type Remote struct{ Conn *Conn }

func (r *Remote) List(ctx context.Context, name string) ([]Info, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.Conn.List(name)
}
func (r *Remote) Info(ctx context.Context, name string) (Info, error) {
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	return r.Conn.Info(name)
}
func (r *Remote) RealPath(ctx context.Context, name string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return r.Conn.RealPath(name)
}
func (r *Remote) Mkdir(ctx context.Context, name string, mode os.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.Conn.Mkdir(name, mode)
}
func (r *Remote) Remove(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.Conn.Remove(name)
}
func (r *Remote) Move(ctx context.Context, oldName, newName string, replace bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.Conn.Rename(oldName, newName, replace)
}
func (r *Remote) OpenRead(ctx context.Context, name string) (ReadAtCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.Conn.OpenRead(name)
}
func (r *Remote) OpenWrite(ctx context.Context, name string, resume bool, mode os.FileMode) (WriteAtCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.Conn.OpenWrite(name, resume, mode)
}
func (r *Remote) SetInfo(ctx context.Context, name string, mode os.FileMode, mt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.Conn.SetInfo(name, mode, mt)
}

func rawBase(path string) string {
	b := filepath.Base(path)
	if b == "." || b == string(filepath.Separator) {
		return path
	}
	return b
}

// pathJoin joins a destination directory and one entry name. Upload
// destinations are remote (slash paths, no cleaning); download
// destinations are local.
func pathJoin(dir Direction, destDir, name string) string {
	if dir == Download {
		return filepath.Join(destDir, name)
	}
	return joinRemote(destDir, name)
}

var _ Side = Local{}
var _ Side = (*Remote)(nil)
