package filetransfer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

type Direction int

const (
	Upload Direction = iota
	Download
)

type ConflictChoice int

const (
	Replace ConflictChoice = iota
	Skip
	KeepBoth
)

type Conflict struct {
	ID               int
	Name             string
	Source, Existing Info
}
type Problem struct{ Name, Reason string }
type Progress struct {
	Phase                             string
	FilesTotal, FilesDone             int
	BytesTotal, BytesDone, BytesMoved uint64
	CurrentName                       string
}
type Summary struct {
	Copied, Skipped int
	Problems        []Problem
}

type transferItem struct {
	source, dest string
	name         string
	info         Info
	isDir        bool
	choice       ConflictChoice
	conflictID   int   // 0 = no conflict
	existing     *Info // destination entry at scan time, if any

	// Execution state, kept across reconnects so a resumed run only
	// copies what is still waiting.
	done      bool
	renamed   bool
	doneBytes uint64
}

type transferPlan struct {
	mu        sync.Mutex
	items     []transferItem
	folders   []transferItem
	conflicts []Conflict
	problems  []Problem
	used      map[string]map[string]bool // dir -> names present or claimed
	claimed   map[string]map[string]bool
	existing  map[string]map[string]Info // dir -> name -> destination entry
	reserving map[string]*reserveCall
	listSem   chan struct{}
}

type reserveCall struct {
	done chan struct{}
	err  error
}

// scanPlan walks every source and the matching destination folders before
// anything is written, collecting conflicts and problems for one decision.
func scanPlan(ctx context.Context, dir Direction, sources []string, dest string, src, dst Side) (*transferPlan, error) {
	p := &transferPlan{
		used:      make(map[string]map[string]bool),
		claimed:   make(map[string]map[string]bool),
		existing:  make(map[string]map[string]Info),
		reserving: make(map[string]*reserveCall),
		listSem:   make(chan struct{}, 8),
	}
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return p, err
		}
		info, err := src.Info(ctx, source)
		if err != nil {
			if errors.Is(err, ErrConnectionLost) {
				return p, err // reconnect and rescan; not a per-file problem
			}
			p.problems = append(p.problems, Problem{Name: source, Reason: err.Error()})
			continue
		}
		name := info.Name
		if name == "" || name == "." || name == "/" {
			name = rawBase(source)
		}
		if err := p.scanNode(ctx, dir, source, pathJoin(dir, dest, name), name, info, true, src, dst); err != nil {
			return p, err
		}
	}
	p.sortConflicts()
	return p, nil
}

// sortConflicts presents conflicts in name order regardless of the order
// parallel scanning found them, renumbering IDs to match.
func (p *transferPlan) sortConflicts() {
	sort.Slice(p.conflicts, func(i, j int) bool { return p.conflicts[i].Name < p.conflicts[j].Name })
	remap := make(map[int]int, len(p.conflicts))
	for i := range p.conflicts {
		remap[p.conflicts[i].ID] = i + 1
		p.conflicts[i].ID = i + 1
	}
	for i := range p.items {
		if p.items[i].conflictID != 0 {
			p.items[i].conflictID = remap[p.items[i].conflictID]
		}
	}
	for i := range p.folders {
		if p.folders[i].conflictID != 0 {
			p.folders[i].conflictID = remap[p.folders[i].conflictID]
		}
	}
}

func (p *transferPlan) scanNode(ctx context.Context, dir Direction, source, destPath, name string, info Info, chosen bool, src, dst Side) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent := filepath.Dir(destPath)
	if err := p.reserveDestination(ctx, parent, dst); err != nil {
		return err
	}
	p.mu.Lock()
	destPath = p.claimLocked(destPath)
	name = filepath.Base(destPath)
	var existing *Info
	if e, ok := p.existing[parent][name]; ok {
		ee := e
		existing = &ee
	}
	p.mu.Unlock()

	if info.IsSymlink() {
		switch {
		case info.LinkTarget == "":
			p.addProblem(name, "broken symlink")
			return nil
		case info.Mode&os.ModeDir != 0 && !chosen:
			p.addProblem(name, "symlink to a folder")
			return nil
		}
		// A link to a file copies the target's contents; a chosen link
		// to a folder copies the folder.
		info.Mode &^= os.ModeSymlink
	}

	if info.IsDir() {
		if existing != nil && !existing.IsDir() {
			p.addProblem(name, "a file with this folder's name is already there")
			return nil
		}
		p.mu.Lock()
		p.folders = append(p.folders, transferItem{source: source, dest: destPath, name: name, info: info, isDir: true, choice: Replace, existing: existing})
		p.mu.Unlock()
		entries, err := p.list(ctx, src, source)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, ErrConnectionLost) {
				return err
			}
			p.addProblem(name, err.Error())
			return nil
		}
		return p.scanChildren(ctx, dir, entries, destPath, src, dst)
	}

	if !info.IsRegular() {
		p.addProblem(name, "not a regular file")
		return nil
	}
	if existing != nil && existing.IsDir() {
		p.addProblem(name, "a folder with this file's name is already there")
		return nil
	}
	item := transferItem{source: source, dest: destPath, name: name, info: info, choice: Replace, existing: existing}
	if existing != nil {
		p.mu.Lock()
		id := len(p.conflicts) + 1
		p.conflicts = append(p.conflicts, Conflict{ID: id, Name: name, Source: info, Existing: *existing})
		p.mu.Unlock()
		item.conflictID = id
		item.choice = Skip // until the user decides; Skip is the safe default
	}
	p.mu.Lock()
	p.items = append(p.items, item)
	p.mu.Unlock()
	return nil
}

func (p *transferPlan) scanChildren(ctx context.Context, dir Direction, entries []Info, destDir string, src, dst Side) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	for _, child := range entries {
		wg.Add(1)
		go func(child Info) {
			defer wg.Done()
			if err := p.scanNode(ctx, dir, child.Path, pathJoin(dir, destDir, child.Name), child.Name, child, false, src, dst); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				cancel()
			}
		}(child)
	}
	wg.Wait()
	return firstErr
}

// list bounds concurrent directory listings so a wide tree does not open
// hundreds of SFTP requests at once, while still overlapping round trips.
func (p *transferPlan) list(ctx context.Context, side Side, name string) ([]Info, error) {
	select {
	case p.listSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-p.listSem }()
	return side.List(ctx, name)
}

func (p *transferPlan) addProblem(name, reason string) {
	p.mu.Lock()
	p.problems = append(p.problems, Problem{Name: name, Reason: reason})
	p.mu.Unlock()
}

// reserveDestination lists a destination folder once; the listing answers
// both "does this name exist" and keep-both naming for everything in it.
func (p *transferPlan) reserveDestination(ctx context.Context, dir string, dst Side) error {
	p.mu.Lock()
	if p.used[dir] != nil {
		p.mu.Unlock()
		return nil
	}
	if call, ok := p.reserving[dir]; ok {
		// A sibling is already listing this folder; wait for its result
		// rather than deciding conflicts against an empty listing.
		p.mu.Unlock()
		select {
		case <-call.done:
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	call := &reserveCall{done: make(chan struct{})}
	p.reserving[dir] = call
	p.mu.Unlock()

	entries, err := p.list(ctx, dst, dir)
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.reserving, dir)
	defer close(call.done)
	if err != nil {
		if isNotExist(err) || isNoSuch(err) {
			p.used[dir] = make(map[string]bool)
			p.existing[dir] = make(map[string]Info)
			return nil // folder does not exist yet; nothing is in use
		}
		call.err = err
		return err
	}
	p.used[dir] = make(map[string]bool)
	p.existing[dir] = make(map[string]Info)
	for _, entry := range entries {
		p.used[dir][entry.Name] = true
		p.existing[dir][entry.Name] = entry
	}
	return nil
}

// claimLocked reserves a destination path within this transfer. A second
// source with the same name gets a keep-both name instead of overwriting
// the first. Caller holds p.mu.
func (p *transferPlan) claimLocked(name string) string {
	dir, base := filepath.Dir(name), filepath.Base(name)
	if p.claimed[dir] == nil {
		p.claimed[dir] = make(map[string]bool)
	}
	if p.claimed[dir][base] {
		name = keepBothPath(name, p.used)
		dir, base = filepath.Dir(name), filepath.Base(name)
		if p.claimed[dir] == nil {
			p.claimed[dir] = make(map[string]bool)
		}
	}
	p.claimed[dir][base] = true
	if p.used[dir] == nil {
		p.used[dir] = make(map[string]bool)
	}
	p.used[dir][base] = true
	return name
}

func isNotExist(err error) bool {
	return err != nil && (os.IsNotExist(err) || strings.Contains(strings.ToLower(err.Error()), "no such file"))
}

func (p *transferPlan) resolve(choices map[int]ConflictChoice) {
	apply := func(items []transferItem) {
		for i := range items {
			if items[i].conflictID == 0 {
				continue
			}
			if c, ok := choices[items[i].conflictID]; ok {
				items[i].choice = c
			} else {
				items[i].choice = Skip
			}
		}
	}
	apply(p.items)
	apply(p.folders)
	for i := range p.items {
		if p.items[i].choice == KeepBoth && p.items[i].conflictID != 0 {
			p.items[i].dest = keepBothPath(p.items[i].dest, p.used)
			p.items[i].name = filepath.Base(p.items[i].dest)
			p.items[i].existing = nil
		}
	}
	for i := range p.folders {
		if p.folders[i].choice == KeepBoth && p.folders[i].conflictID != 0 {
			old := p.folders[i].dest
			p.folders[i].dest = keepBothPath(old, p.used)
			p.folders[i].name = filepath.Base(p.folders[i].dest)
			p.folders[i].existing = nil
			for j := range p.items {
				if hasPathPrefix(p.items[j].dest, old) {
					p.items[j].dest = p.folders[i].dest + strings.TrimPrefix(p.items[j].dest, old)
				}
			}
			for j := range p.folders {
				if j != i && hasPathPrefix(p.folders[j].dest, old) {
					p.folders[j].dest = p.folders[i].dest + strings.TrimPrefix(p.folders[j].dest, old)
				}
			}
		}
	}
}

func hasPathPrefix(value, prefix string) bool {
	return value == prefix || strings.HasPrefix(value, prefix+"/")
}

// keepBothPath finds "photo 2.jpg" / ".profile 2" style names not in use
// in the destination folder, marking the chosen name used.
func keepBothPath(name string, used map[string]map[string]bool) string {
	dir, base := filepath.Dir(name), filepath.Base(name)
	if dir == "." {
		dir = ""
	}
	stem, ext := base, ""
	if !strings.HasPrefix(base, ".") {
		if x := filepath.Ext(base); x != "" {
			stem, ext = strings.TrimSuffix(base, x), x
		}
	}
	for n := 2; ; n++ {
		candidate := fmt.Sprintf("%s %d%s", stem, n, ext)
		if used[dir] == nil {
			used[dir] = map[string]bool{}
		}
		if !used[dir][candidate] {
			used[dir][candidate] = true
			if dir == "" {
				return candidate
			}
			return filepath.Join(dir, candidate)
		}
	}
}

func fileModeFor(info Info, dir bool) os.FileMode {
	if dir {
		return info.Mode.Perm()&0755 | 0700
	}
	return info.Mode.Perm()&0755 | 0600
}

// partialName identifies one source file version: direction, server,
// size, modification time and the raw source path. A later transfer of
// the same unchanged file finds and resumes the same partial.
func partialName(dir Direction, server, source string, info Info) string {
	var h uint64 = 14695981039346656037
	data := []byte(fmt.Sprintf("%d|%s|%d|%d|", dir, server, info.Size, info.ModTime.UnixNano()))
	for _, b := range append(data, []byte(source)...) {
		h ^= uint64(b)
		h *= 1099511628211
	}
	return fmt.Sprintf(".sshvpn-%016x.part", h)
}
