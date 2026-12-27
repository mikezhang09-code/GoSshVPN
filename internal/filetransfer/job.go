package filetransfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	chunkSize     = 32 * 1024
	maxInFlight   = 64 // chunks per file: 2 MiB in flight
	maxParallel   = 6  // files at once
	resumeWindow  = 2 * 1024 * 1024
	reconnectSpan = 5 * time.Minute
)

// Job is a single transfer. The scan plan and per-file outcomes survive
// reconnects: after a dropped connection only waiting files are copied,
// resuming inside each file from its partial.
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
	conn         *Conn
	plan         *transferPlan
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
	defer func() { _ = conn.Close() }()
	j.setConn(conn)
	// Cancelling must unblock in-flight SFTP requests, which only
	// closing the connection does.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			j.mu.Lock()
			c := j.conn
			j.mu.Unlock()
			if c != nil {
				_ = c.Close()
			}
		case <-stopWatch:
		}
	}()

	var total Summary
	fruitless := 0
	var movedAtLastDrop uint64
	for {
		err := j.runOnce(ctx, conn, &total)
		if err == nil {
			return total, nil
		}
		if ctx.Err() != nil {
			j.cleanupCurrent()
			return total, ctx.Err()
		}
		if !errors.Is(err, ErrConnectionLost) || IsRejected(err) {
			return total, err
		}
		// The connection dropped. Reconnect for up to five minutes and
		// resume, but stop after five reconnects that move no bytes —
		// something is systematically wrong, not merely flaky.
		j.mu.Lock()
		moved := j.progress.BytesMoved
		j.mu.Unlock()
		if moved == movedAtLastDrop {
			fruitless++
		} else {
			fruitless = 0
			movedAtLastDrop = moved
		}
		if fruitless >= 5 {
			return total, errors.New("file transfer stopped after five reconnects without progress; run it again to resume")
		}
		conn, err = j.reconnect(ctx, conn)
		if err == nil {
			j.setConn(conn)
		}
		if err != nil {
			if ctx.Err() != nil {
				j.cleanupCurrent()
				return total, ctx.Err()
			}
			return total, err
		}
	}
}

// runOnce scans (first time only) and executes the plan on one connection.
// A lost connection returns ErrConnectionLost with the plan intact.
func (j *Job) runOnce(ctx context.Context, conn *Conn, total *Summary) error {
	src, dst := j.sides(conn)
	j.mu.Lock()
	plan := j.plan
	j.mu.Unlock()

	if plan == nil {
		j.setPhase("scanning", "")
		if err := checkDestination(ctx, j.destDir, dst); err != nil {
			return err
		}
		scanned, err := scanPlan(ctx, j.dir, j.sources, j.destDir, src, dst)
		if err != nil {
			return err
		}
		plan = scanned
		total.Problems = append(total.Problems, plan.problems...)
		if len(plan.conflicts) > 0 {
			j.setPhase("awaiting-conflicts", "")
			choices, ok := map[int]ConflictChoice(nil), true
			if j.resolve != nil {
				choices, ok = j.resolve(plan.conflicts)
			}
			if !ok {
				j.cleanupCurrent()
				return fmt.Errorf("file transfer cancelled: %w", context.Canceled)
			}
			plan.resolve(choices)
		}
		j.mu.Lock()
		j.plan = plan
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
	return j.execute(ctx, conn, plan, total)
}

func (j *Job) setConn(c *Conn) {
	j.mu.Lock()
	j.conn = c
	j.mu.Unlock()
}

func (j *Job) sides(conn *Conn) (Side, Side) {
	local := Local{}
	remote := &Remote{Conn: conn}
	if j.dir == Upload {
		return local, remote
	}
	return remote, local
}

func checkDestination(ctx context.Context, name string, dst Side) error {
	i, err := dst.Info(ctx, name)
	if err != nil {
		if errors.Is(err, ErrConnectionLost) {
			return err
		}
		return fmt.Errorf("destination directory: %w", err)
	}
	if !i.IsDir() {
		return errors.New("destination is not a directory")
	}
	return nil
}

func (j *Job) reconnect(ctx context.Context, old *Conn) (*Conn, error) {
	_ = old.Close()
	delays := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second}
	deadline := time.Now().Add(reconnectSpan)
	for attempt := 0; ; attempt++ {
		d := delays[min(attempt, len(delays)-1)]
		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		j.setPhase("reconnecting", "")
		c, err := j.connect(ctx)
		if err == nil {
			return c, nil
		}
		if IsRejected(err) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("file transfer could not reconnect within five minutes: %w", err)
		}
	}
}

func (j *Job) setPhase(phase, name string) {
	j.mu.Lock()
	j.progress.Phase = phase
	if name != "" {
		j.progress.CurrentName = name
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

// progressMoved records bytes actually written and the item's done count.
func (j *Job) progressMoved(item *transferItem, doneBytes, moved uint64) {
	j.mu.Lock()
	if doneBytes > item.doneBytes {
		item.doneBytes = doneBytes
	}
	j.progress.BytesMoved += moved
	if j.plan != nil {
		var done uint64
		for i := range j.plan.items {
			if j.plan.items[i].choice != Skip {
				done += j.plan.items[i].doneBytes
			}
		}
		j.progress.BytesDone = done
	}
	j.progress.CurrentName = item.name
	p := j.progress
	j.mu.Unlock()
	j.emit(p, false)
}

func (j *Job) execute(ctx context.Context, conn *Conn, plan *transferPlan, total *Summary) error {
	j.setPhase("copying", "")
	_, dst := j.sides(conn)
	if err := j.ensureFolders(ctx, plan, dst, total); err != nil {
		return err
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxParallel)
	var errMu sync.Mutex
	var lostErr error
	for i := range plan.items {
		item := &plan.items[i]
		if item.done {
			continue
		}
		if item.choice == Skip {
			item.done = true
			total.Skipped++
			j.fileFinished()
			continue
		}
		wg.Add(1)
		go func(item *transferItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			err := j.copyOne(ctx, conn, item)
			switch {
			case err == nil:
				item.done = true
				errMu.Lock()
				total.Copied++
				errMu.Unlock()
				j.fileFinished()
			case errors.Is(err, ErrConnectionLost):
				errMu.Lock()
				if lostErr == nil {
					lostErr = err
				}
				errMu.Unlock()
			case ctx.Err() != nil:
				// Cancelled mid-file; Run cleans up partials.
			default:
				item.done = true
				errMu.Lock()
				total.Problems = append(total.Problems, Problem{Name: item.name, Reason: err.Error()})
				errMu.Unlock()
				j.fileFinished()
			}
		}(item)
	}
	wg.Wait()
	if lostErr != nil {
		return lostErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Folder attributes last, so creating children does not dirty the
	// modification times. Only folders this job created are stamped;
	// merged existing folders keep theirs. Failures are not fatal: the
	// contents are already complete.
	for i := range plan.folders {
		folder := &plan.folders[i]
		if folder.choice == Skip || folder.existing != nil {
			continue
		}
		_ = dst.SetInfo(ctx, folder.dest, fileModeFor(folder.info, true), folder.info.ModTime)
	}
	return nil
}

func (j *Job) fileFinished() {
	j.mu.Lock()
	j.progress.FilesDone++
	p := j.progress
	j.mu.Unlock()
	j.emit(p, true)
}

// ensureFolders creates destination folders depth by depth, in parallel
// within a depth, so parents exist before children are attempted.
func (j *Job) ensureFolders(ctx context.Context, plan *transferPlan, dst Side, total *Summary) error {
	folders := make([]*transferItem, 0, len(plan.folders))
	for i := range plan.folders {
		folders = append(folders, &plan.folders[i])
	}
	sort.SliceStable(folders, func(a, b int) bool {
		return strings.Count(folders[a].dest, "/") < strings.Count(folders[b].dest, "/")
	})
	for start := 0; start < len(folders); {
		depth := strings.Count(folders[start].dest, "/")
		end := start
		for end < len(folders) && strings.Count(folders[end].dest, "/") == depth {
			end++
		}
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)
		var errMu sync.Mutex
		var lostErr error
		for _, folder := range folders[start:end] {
			if folder.done || folder.choice == Skip {
				continue
			}
			wg.Add(1)
			go func(folder *transferItem) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				err := ensureFolder(ctx, folder, dst)
				switch {
				case err == nil:
					folder.done = true
				case errors.Is(err, ErrConnectionLost):
					errMu.Lock()
					if lostErr == nil {
						lostErr = err
					}
					errMu.Unlock()
				case ctx.Err() != nil:
				default:
					folder.done = true
					errMu.Lock()
					total.Problems = append(total.Problems, Problem{Name: folder.name, Reason: err.Error()})
					errMu.Unlock()
				}
			}(folder)
		}
		wg.Wait()
		if lostErr != nil {
			return lostErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		start = end
	}
	return nil
}

func ensureFolder(ctx context.Context, folder *transferItem, dst Side) error {
	if folder.existing != nil {
		return nil // merged into the folder that was already there
	}
	if i, err := dst.Info(ctx, folder.dest); err == nil {
		if i.IsDir() {
			folder.existing = &i
			return nil
		}
		return errors.New("destination path is a file")
	} else if errors.Is(err, ErrConnectionLost) {
		return err
	}
	err := dst.Mkdir(ctx, folder.dest, fileModeFor(folder.info, true))
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "exist") {
		if i, ierr := dst.Info(ctx, folder.dest); ierr == nil && i.IsDir() {
			folder.existing = &i
			return nil
		}
	}
	return err
}

// copyOne copies one file through its partial. A lost connection keeps the
// partial for resume; any other failure removes it.
func (j *Job) copyOne(ctx context.Context, conn *Conn, item *transferItem) error {
	src, dst := j.sides(conn)
	destDir := filepath.Dir(item.dest)
	partial := pathJoin(j.dir, destDir, partialName(j.dir, j.serverName, item.source, item.info))
	j.trackPartial(partial, j.dir == Upload)

	finalName := item.dest
	finalMode := fileModeFor(item.info, false)
	if item.choice == Replace && item.existing != nil {
		// A replaced file keeps the permissions it already had.
		finalMode = item.existing.Mode.Perm()
		if item.existing.IsSymlink() {
			// Replace the link's target and keep the link itself.
			if target, err := dst.RealPath(ctx, item.dest); err == nil {
				finalName = target
			}
		}
	}

	if item.renamed {
		// A previous attempt renamed the partial and then the
		// connection dropped before confirmation. If the destination
		// already matches the source, the file is complete.
		if final, err := dst.Info(ctx, finalName); err == nil &&
			final.Size == item.info.Size && final.ModTime.Unix() == item.info.ModTime.Unix() {
			_ = dst.Remove(ctx, partial)
			j.untrackPartial(partial)
			j.progressMoved(item, item.info.Size, 0)
			return nil
		}
	}

	partSize := uint64(0)
	if pi, err := dst.Info(ctx, partial); err == nil {
		if !pi.IsRegular() || pi.Size > item.info.Size {
			_ = dst.Remove(ctx, partial)
		} else {
			partSize = pi.Size
		}
	} else if errors.Is(err, ErrConnectionLost) {
		return err
	}

	offset := uint64(0)
	resume := false
	if partSize > resumeWindow {
		// Continue inside the file, repeating the last window in case
		// its tail never reached the disk.
		offset = partSize - resumeWindow
		resume = true
	} else if partSize > 0 {
		_ = dst.Remove(ctx, partial)
		partSize = 0
	}

	r, err := src.OpenRead(ctx, item.source)
	if err != nil {
		return j.failCopy(ctx, dst, partial, err)
	}
	defer r.Close()
	w, err := dst.OpenWrite(ctx, partial, resume, finalMode)
	if err != nil && resume && !errors.Is(err, ErrConnectionLost) {
		// The partial vanished between sizing and opening; start over.
		offset, resume = 0, false
		w, err = dst.OpenWrite(ctx, partial, false, finalMode)
	}
	if err != nil {
		return j.failCopy(ctx, dst, partial, err)
	}
	j.progressMoved(item, offset, 0)

	if err := j.copyBytes(ctx, item, r, w, offset, conn.inFlightChunks()); err != nil {
		_ = w.Close()
		return j.failCopy(ctx, dst, partial, err)
	}
	// Attributes are best-effort: the contents are complete either way.
	_ = w.SetInfo(finalMode, item.info.ModTime)
	if err := w.Close(); err != nil && errors.Is(err, ErrConnectionLost) {
		return err
	}
	if err := dst.Move(ctx, partial, finalName, item.choice == Replace); err != nil {
		if errors.Is(err, ErrConnectionLost) {
			item.renamed = true
			return err
		}
		return j.failCopy(ctx, dst, partial, err)
	}
	item.renamed = true
	_ = dst.SetInfo(ctx, finalName, finalMode, item.info.ModTime)
	j.untrackPartial(partial)
	j.progressMoved(item, item.info.Size, 0)
	return nil
}

// failCopy removes the partial for a definitive failure and keeps it when
// the connection dropped or the user cancelled (Run removes those).
func (j *Job) failCopy(ctx context.Context, dst Side, partial string, err error) error {
	if errors.Is(err, ErrConnectionLost) || ctx.Err() != nil {
		return err
	}
	_ = dst.Remove(context.Background(), partial)
	j.untrackPartial(partial)
	return err
}

// copyBytes moves the file contents with up to depth chunks in flight
// (the connection's setting, maxInFlight by default). Offset-addressed
// reads and writes make chunk order irrelevant.
func (j *Job) copyBytes(ctx context.Context, item *transferItem, r ReadAtCloser, w WriteAtCloser, offset uint64, depth int) error {
	if item.info.Size == 0 {
		return j.copyUnsized(ctx, item, r, w)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var written atomic.Uint64
	var wg sync.WaitGroup
	if depth <= 0 {
		depth = maxInFlight
	}
	sem := make(chan struct{}, depth)
	var errMu sync.Mutex
	var firstErr error
	ordered := newOrderedWriter(w, offset)
	fail := func(err error) {
		ordered.Fail(err)
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
		cancel()
	}
	for pos := offset; pos < item.info.Size; pos += chunkSize {
		if ctx.Err() != nil {
			break
		}
		want := min(uint64(chunkSize), item.info.Size-pos)
		wg.Add(1)
		sem <- struct{}{}
		go func(pos, want uint64) {
			defer wg.Done()
			defer func() { <-sem }()
			buf := make([]byte, want)
			if err := readFullAt(r, buf, int64(pos)); err != nil {
				fail(err)
				return
			}
			if _, err := ordered.WriteAt(buf, int64(pos)); err != nil {
				fail(err)
				return
			}
			done := written.Add(want)
			j.progressMoved(item, offset+done, want)
		}(pos, want)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

// orderedWriter issues offset-addressed writes in offset order while
// reads remain pipelined. A partial's length is the resume boundary, so
// an out-of-order write could otherwise extend the file past a hole and
// repeating only the last resumeWindow bytes would not repair it.
//
// Order is enforced at issue time, not completion time: an async writer
// (SFTP) sends its packet, releases the turn, and waits for the reply
// outside the lock, so up to maxInFlight writes stay in flight. The
// server applies requests in arrival order, keeping the partial
// contiguous. A synchronous writer (local file) writes under the lock;
// that is a local syscall, not a round trip.
type orderedWriter struct {
	w    WriteAtCloser
	mu   sync.Mutex
	cond *sync.Cond
	next uint64
	err  error
}

type asyncWriter interface {
	WriteAtAsync(p []byte, off int64) (<-chan Reply, error)
}

func newOrderedWriter(w WriteAtCloser, offset uint64) *orderedWriter {
	ow := &orderedWriter{w: w, next: offset}
	ow.cond = sync.NewCond(&ow.mu)
	return ow
}

func (w *orderedWriter) WriteAt(p []byte, off int64) (int, error) {
	w.mu.Lock()
	for w.err == nil && uint64(off) != w.next {
		w.cond.Wait()
	}
	if w.err != nil {
		err := w.err
		w.mu.Unlock()
		return 0, err
	}
	if aw, ok := w.w.(asyncWriter); ok {
		ch, err := aw.WriteAtAsync(p, off)
		if err != nil {
			w.err = err
			w.cond.Broadcast()
			w.mu.Unlock()
			return 0, err
		}
		w.next += uint64(len(p))
		w.cond.Broadcast()
		w.mu.Unlock()
		r := <-ch
		if r.Err != nil {
			w.Fail(r.Err)
			return 0, r.Err
		}
		return len(p), nil
	}
	n, err := w.w.WriteAt(p, off)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.err = err
	} else {
		w.next += uint64(n)
	}
	w.cond.Broadcast()
	w.mu.Unlock()
	return n, err
}

func (w *orderedWriter) Fail(err error) {
	if err == nil {
		return
	}
	w.mu.Lock()
	if w.err == nil {
		w.err = err
		w.cond.Broadcast()
	}
	w.mu.Unlock()
}

// copyUnsized copies a file whose size reads as zero but which may still
// produce bytes (for example /proc entries), until EOF.
func (j *Job) copyUnsized(ctx context.Context, item *transferItem, r ReadAtCloser, w WriteAtCloser) error {
	buf := make([]byte, chunkSize)
	var pos uint64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, re := r.ReadAt(buf, int64(pos))
		if n > 0 {
			if _, err := w.WriteAt(buf[:n], int64(pos)); err != nil {
				return err
			}
			pos += uint64(n)
			j.progressMoved(item, pos, uint64(n))
		}
		if re != nil {
			if re == io.EOF {
				return nil
			}
			return re
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
}

// readFullAt fills buf from offset pos. A short DATA reply is normal in
// SFTP; only EOF before the buffer is full means the file shrank.
func readFullAt(r io.ReaderAt, buf []byte, pos int64) error {
	got := 0
	for got < len(buf) {
		n, err := r.ReadAt(buf[got:], pos+int64(got))
		got += n
		if err != nil {
			if err == io.EOF && got == len(buf) {
				return nil
			}
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func (j *Job) trackPartial(path string, remote bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, p := range j.partials {
		if p.path == path {
			return
		}
	}
	j.partials = append(j.partials, partialRef{path: path, remote: remote})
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

// cleanupCurrent removes this job's partials after a cancel. Upload
// partials live on the server and the transfer connection is already
// closed to unblock requests, so removal uses a fresh connection.
func (j *Job) cleanupCurrent() {
	if j.dir != Upload {
		j.RemovePartials(context.Background(), nil)
		return
	}
	if !j.HasPartials() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := j.connect(ctx)
	if err != nil {
		return // partial stays; a later run resumes or replaces it
	}
	defer conn.Close()
	j.RemovePartials(ctx, &Remote{Conn: conn})
}
