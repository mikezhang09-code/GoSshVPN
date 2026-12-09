package filetransfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Job is a single transfer. Run may be called again after a connection error;
// the partial files make the second run resume where the first stopped.
type Job struct {
	dir        Direction
	sources    []string
	destDir    string
	serverName string
	connect    func(context.Context) (*Conn, error)
	resolve    func([]Conflict) (map[int]ConflictChoice, bool)
	onProgress func(Progress)

	mu           sync.Mutex
	partials     []partialRef
	activeRemote *Remote
	progress     Progress
	lastProgress time.Time
}

type partialRef struct {
	path   string
	remote bool
}

func NewJob(dir Direction, sources []string, destDir, serverName string, connect func(context.Context) (*Conn, error), resolve func([]Conflict) (map[int]ConflictChoice, bool), onProgress func(Progress)) *Job {
	return &Job{dir: dir, sources: append([]string(nil), sources...), destDir: destDir, serverName: serverName, connect: connect, resolve: resolve, onProgress: onProgress}
}

func (j *Job) HasPartials() bool { j.mu.Lock(); defer j.mu.Unlock(); return len(j.partials) > 0 }

// RemovePartials removes partials recorded by this job. For uploads server is
// the active remote side; downloads are removed locally.
func (j *Job) RemovePartials(ctx context.Context, server *Remote) {
	j.mu.Lock()
	refs := append([]partialRef(nil), j.partials...)
	j.partials = nil
	j.mu.Unlock()
	for _, r := range refs {
		if r.remote {
			if server != nil {
				_ = server.Remove(ctx, r.path)
			}
		} else {
			_ = os.Remove(r.path)
		}
	}
}

func (j *Job) Run(ctx context.Context) (Summary, error) {
	if len(j.sources) == 0 || j.destDir == "" {
		return Summary{}, errors.New("file transfer needs at least one source and a destination directory")
	}
	if j.connect == nil {
		return Summary{}, errors.New("file transfer has no connection function")
	}
	conn, err := j.connect(ctx)
	if err != nil {
		return Summary{}, err
	}
	first := false // the initial successful connection is eligible for reconnect
	defer func() { _ = conn.Close() }()
	var total Summary
	for {
		if err := ctx.Err(); err != nil {
			j.cleanupCurrent(ctx)
			return total, err
		}
		j.setPhase("scanning", "")
		src, dst := j.sides(conn)
		if err := checkDestination(ctx, j.dir, j.destDir, dst); err != nil {
			if errors.Is(err, ErrConnectionLost) {
				conn, _, err = j.reconnect(ctx, conn, false)
				if err == nil {
					continue
				}
				return total, err
			}
			return total, err
		}
		plan, scanErr := scanPlan(ctx, j.dir, j.sources, j.destDir, src, dst)
		if scanErr != nil {
			if errors.Is(scanErr, ErrConnectionLost) && !IsRejected(scanErr) && !first {
				var ok bool
				conn, ok, err = j.reconnect(ctx, conn, false)
				if !ok {
					return total, err
				}
				continue
			}
			return total, scanErr
		}
		for _, p := range plan.problems {
			total.Problems = append(total.Problems, p)
		}
		if len(plan.conflicts) > 0 {
			j.setPhase("awaiting-conflicts", "")
			choices, ok := map[int]ConflictChoice(nil), true
			if j.resolve != nil {
				choices, ok = j.resolve(plan.conflicts)
			}
			if !ok {
				j.cleanupCurrent(ctx)
				return total, errors.New("file transfer cancelled")
			}
			plan.resolve(choices)
		}
		j.mu.Lock()
		j.activeRemote = &Remote{Conn: conn}
		j.mu.Unlock()
		j.setCounts(plan)
		err = j.execute(ctx, conn, &plan, &total)
		if err == nil {
			j.mu.Lock()
			j.activeRemote = nil
			j.mu.Unlock()
			return total, nil
		}
		if ctx.Err() != nil {
			j.cleanupCurrent(ctx)
			return total, ctx.Err()
		}
		if !errors.Is(err, ErrConnectionLost) || IsRejected(err) {
			return total, err
		}
		if first {
			return total, err
		}
		var ok bool
		var recErr error
		conn, ok, recErr = j.reconnect(ctx, conn, true)
		if !ok {
			return total, recErr
		}
		first = false
	}
}

func (j *Job) sides(conn *Conn) (Side, Side) {
	local := Local{}
	remote := &Remote{Conn: conn}
	if j.dir == Upload {
		return local, remote
	}
	return remote, local
}

func checkDestination(ctx context.Context, dir Direction, name string, dst Side) error {
	i, err := dst.Info(ctx, name)
	if err != nil {
		return fmt.Errorf("destination directory: %w", err)
	}
	if !i.IsDir() {
		return errors.New("destination is not a directory")
	}
	return nil
}

func (j *Job) reconnect(ctx context.Context, old *Conn, progress bool) (*Conn, bool, error) {
	_ = old.Close()
	start := time.Now()
	delays := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second}
	attempts := 0
	lastMoved := j.progress.BytesMoved
	for time.Since(start) < 5*time.Minute && attempts < 30 {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		d := delays[attempts%len(delays)]
		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, false, ctx.Err()
		case <-timer.C:
		}
		attempts++
		j.setPhase("reconnecting", "")
		c, err := j.connect(ctx)
		if err == nil {
			if progress && j.progress.BytesMoved == lastMoved {
				if attempts >= 5 {
					return nil, false, errors.New("file transfer stopped after five reconnects without progress")
				}
			}
			return c, true, nil
		}
		if IsRejected(err) {
			return nil, false, err
		}
	}
	return nil, false, errors.New("file transfer could not reconnect within five minutes")
}

func (j *Job) setPhase(phase, name string) {
	j.mu.Lock()
	j.progress.Phase = phase
	j.progress.CurrentName = name
	p := j.progress
	j.mu.Unlock()
	j.emit(p, true)
}
func (j *Job) setCounts(plan transferPlan) {
	j.mu.Lock()
	j.progress.FilesTotal = len(plan.items)
	j.progress.BytesTotal = 0
	for _, i := range plan.items {
		if i.choice != Skip {
			j.progress.BytesTotal += i.info.Size
		}
	}
	p := j.progress
	j.mu.Unlock()
	j.emit(p, true)
}
func (j *Job) emit(p Progress, force bool) {
	if j.onProgress == nil {
		return
	}
	j.mu.Lock()
	if !force && !j.lastProgress.IsZero() && time.Since(j.lastProgress) < 200*time.Millisecond {
		j.mu.Unlock()
		return
	}
	j.lastProgress = time.Now()
	j.mu.Unlock()
	j.onProgress(p)
}
func (j *Job) progressAdd(done, moved uint64, name string) {
	j.mu.Lock()
	j.progress.BytesDone = done
	j.progress.BytesMoved += moved
	j.progress.CurrentName = name
	p := j.progress
	j.mu.Unlock()
	j.emit(p, false)
}

func (j *Job) execute(ctx context.Context, conn *Conn, plan *transferPlan, total *Summary) error {
	j.setPhase("copying", "")
	_, dst := j.sides(conn)
	for _, folder := range plan.folders {
		if folder.choice == Skip {
			total.Skipped++
			continue
		}
		if err := ensureFolder(ctx, j.dir, folder.dest, folder.info.Mode, dst); err != nil {
			if errors.Is(err, ErrConnectionLost) {
				return err
			}
			total.Problems = append(total.Problems, Problem{Name: folder.name, Reason: err.Error()})
		}
	}
	done := uint64(0)
	for _, item := range plan.items {
		if item.choice == Skip {
			total.Skipped++
			continue
		}
		j.setPhase("copying", item.name)
		n, err := j.copyOne(ctx, conn, item, done)
		if err != nil {
			if errors.Is(err, ErrConnectionLost) {
				return err
			}
			total.Problems = append(total.Problems, Problem{Name: item.name, Reason: err.Error()})
			continue
		}
		done += n
		j.mu.Lock()
		j.progress.FilesDone++
		p := j.progress
		j.mu.Unlock()
		j.emit(p, true)
		total.Copied++
	}
	for _, folder := range plan.folders {
		if folder.choice == Skip {
			continue
		}
		if err := dst.SetInfo(ctx, folder.dest, fileModeFor(folder.info, true), folder.info.ModTime); err != nil {
			if errors.Is(err, ErrConnectionLost) {
				return err
			}
			total.Problems = append(total.Problems, Problem{Name: folder.name, Reason: err.Error()})
		}
	}
	return nil
}

func ensureFolder(ctx context.Context, dir Direction, name string, mode os.FileMode, sidesv Side) error {
	if name == "." || name == "/" || name == "" {
		return nil
	}
	if i, err := sidesv.Info(ctx, name); err == nil {
		if i.IsDir() {
			return nil
		}
		return errors.New("destination path is a file")
	} else if errors.Is(err, ErrConnectionLost) {
		return err
	}
	parent := filepath.Dir(name)
	if parent != name {
		if err := ensureFolder(ctx, dir, parent, mode, sidesv); err != nil {
			return err
		}
	}
	err := sidesv.Mkdir(ctx, name, fileModeFor(Info{Mode: mode}, true))
	if err != nil && !isNotExist(err) && !stringsContains(err.Error(), "exists") {
		return err
	}
	return nil
}
func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func (j *Job) copyOne(ctx context.Context, conn *Conn, item transferItem, priorDone uint64) (uint64, error) {
	src, dst := j.sides(conn)
	destDir := filepath.Dir(item.dest)
	partial := pathJoin(j.dir, destDir, partialName(j.dir, j.serverName, item.source, item.info))
	remotePartial := j.dir == Upload
	j.trackPartial(partial, remotePartial)
	finalName := item.dest
	if final, err := dst.Info(ctx, item.dest); err == nil {
		if final.Size == item.info.Size && !final.ModTime.IsZero() && !item.info.ModTime.IsZero() && final.ModTime.Unix() == item.info.ModTime.Unix() {
			_ = dst.Remove(ctx, partial)
			j.progressAdd(priorDone+item.info.Size, 0, item.name)
			j.untrackPartial(partial)
			return item.info.Size, nil
		}
		if item.choice == Replace && final.IsSymlink() {
			if target, realErr := dst.RealPath(ctx, item.dest); realErr == nil {
				finalName = target
			}
		}
	}
	partSize := uint64(0)
	if pi, err := dst.Info(ctx, partial); err == nil {
		if !pi.IsRegular() || pi.Size > item.info.Size {
			_ = dst.Remove(ctx, partial)
		} else {
			partSize = pi.Size
		}
	}
	offset := uint64(0)
	resume := false
	if partSize > 2*1024*1024 {
		offset = partSize - 2*1024*1024
		resume = true
	} else if partSize > 0 {
		_ = dst.Remove(ctx, partial)
		partSize = 0
	}
	r, err := src.OpenRead(ctx, item.source)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	w, err := dst.OpenWrite(ctx, partial, resume, fileModeFor(item.info, false))
	if err != nil {
		if resume {
			_ = dst.Remove(ctx, partial)
			offset = 0
			w, err = dst.OpenWrite(ctx, partial, false, fileModeFor(item.info, false))
		}
		if err != nil {
			return 0, err
		}
	}
	startDone := offset
	if partSize > 0 {
		j.progressAdd(priorDone+partSize, 0, item.name)
	}
	buf := make([]byte, 32*1024)
	pos := offset
	for pos < item.info.Size || item.info.Size == 0 {
		if err := ctx.Err(); err != nil {
			_ = w.Close()
			return 0, err
		}
		want := len(buf)
		if item.info.Size > 0 && item.info.Size-pos < uint64(want) {
			want = int(item.info.Size - pos)
		}
		n, re := r.ReadAt(buf[:want], int64(pos))
		if n > 0 {
			if _, we := w.WriteAt(buf[:n], int64(pos)); we != nil {
				_ = w.Close()
				return 0, we
			}
			pos += uint64(n)
			j.progressAdd(priorDone+partSize+pos-startDone, uint64(n), item.name)
		}
		if re != nil {
			if re == io.EOF {
				if item.info.Size == 0 {
					break
				}
				if pos >= item.info.Size {
					break
				}
				_ = w.Close()
				return 0, io.ErrUnexpectedEOF
			}
			_ = w.Close()
			return 0, re
		}
		if n == 0 {
			break
		}
	}
	if err := w.SetInfo(fileModeFor(item.info, false), item.info.ModTime); err != nil {
		_ = w.Close()
		return 0, err
	}
	if err := w.Close(); err != nil {
		return 0, err
	}
	if err := dst.Move(ctx, partial, finalName, item.choice == Replace); err != nil {
		return 0, err
	}
	if err := dst.SetInfo(ctx, item.dest, fileModeFor(item.info, false), item.info.ModTime); err != nil {
		return 0, err
	}
	j.untrackPartial(partial)
	return item.info.Size, nil
}

func (j *Job) trackPartial(path string, remote bool) {
	j.mu.Lock()
	for _, p := range j.partials {
		if p.path == path {
			return
		}
	}
	j.partials = append(j.partials, partialRef{path: path, remote: remote})
	j.mu.Unlock()
}
func (j *Job) untrackPartial(path string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for i, p := range j.partials {
		if p.path == path {
			j.partials = append(j.partials[:i], j.partials[i+1:]...)
			return
		}
	}
}
func (j *Job) cleanupCurrent(ctx context.Context) {
	j.mu.Lock()
	r := j.activeRemote
	j.mu.Unlock()
	if ctx.Err() != nil {
		ctx = context.Background()
	}
	if j.dir == Upload {
		j.RemovePartials(ctx, r)
	} else {
		j.RemovePartials(ctx, nil)
	}
}
