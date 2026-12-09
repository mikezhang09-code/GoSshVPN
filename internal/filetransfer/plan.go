package filetransfer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
}

type transferPlan struct {
	items     []transferItem
	folders   []transferItem
	conflicts []Conflict
	problems  []Problem
	used      map[string]map[string]bool
	claimed   map[string]map[string]bool
}

func scanPlan(ctx context.Context, dir Direction, sources []string, dest string, src, dst Side) (transferPlan, error) {
	p := transferPlan{used: make(map[string]map[string]bool), claimed: make(map[string]map[string]bool)}
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return p, err
		}
		info, err := src.Info(ctx, source)
		if err != nil {
			p.problems = append(p.problems, Problem{Name: source, Reason: err.Error()})
			continue
		}
		name := info.Name
		if name == "" {
			name = filepath.Base(source)
		}
		if err := p.scanNode(ctx, dir, source, pathJoin(dir, dest, name), name, info, src, dst); err != nil {
			return p, err
		}
	}
	return p, nil
}

func (p *transferPlan) scanNode(ctx context.Context, dir Direction, source, destPath, name string, info Info, src, dst Side) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent := filepath.Dir(destPath)
	if err := p.reserveDestination(ctx, parent, dst); err != nil {
		return err
	}
	destPath = p.claim(destPath)
	name = filepath.Base(destPath)
	if info.IsSymlink() {
		if info.Mode&os.ModeDir != 0 || info.LinkTarget == "" {
			p.problems = append(p.problems, Problem{Name: name, Reason: "symlink to a folder or broken symlink"})
			return nil
		}
		info.Mode &^= os.ModeSymlink
	}
	if info.IsDir() {
		existing, err := dst.Info(ctx, destPath)
		exists := err == nil
		if err != nil && !isNotExist(err) && !isNoSuch(err) {
			return err
		}
		if exists && !existing.IsDir() {
			id := len(p.conflicts) + 1
			p.conflicts = append(p.conflicts, Conflict{ID: id, Name: name, Source: info, Existing: existing})
			p.folders = append(p.folders, transferItem{source: source, dest: destPath, name: name, info: info, isDir: true, choice: ConflictChoice(id)})
			return nil
		}
		p.folders = append(p.folders, transferItem{source: source, dest: destPath, name: name, info: info, isDir: true, choice: Replace})
		entries, err := src.List(ctx, source)
		if err != nil {
			p.problems = append(p.problems, Problem{Name: name, Reason: err.Error()})
			return nil
		}
		for _, child := range entries {
			if err := p.scanNode(ctx, dir, child.Path, pathJoin(dir, destPath, child.Name), child.Name, child, src, dst); err != nil {
				return err
			}
		}
		return nil
	}
	if !info.IsRegular() {
		p.problems = append(p.problems, Problem{Name: name, Reason: "not a regular file"})
		return nil
	}
	existing, err := dst.Info(ctx, destPath)
	exists := err == nil
	if err != nil && !isNotExist(err) && !isNoSuch(err) {
		return err
	}
	item := transferItem{source: source, dest: destPath, name: name, info: info, choice: Replace}
	if exists {
		id := len(p.conflicts) + 1
		p.conflicts = append(p.conflicts, Conflict{ID: id, Name: name, Source: info, Existing: existing})
		item.choice = ConflictChoice(id)
	}
	p.items = append(p.items, item)
	return nil
}

func (p *transferPlan) reserveDestination(ctx context.Context, dir string, dst Side) error {
	if p.used[dir] != nil {
		return nil
	}
	p.used[dir] = make(map[string]bool)
	entries, err := dst.List(ctx, dir)
	if err != nil {
		if isNotExist(err) || isNoSuch(err) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		p.used[dir][entry.Name] = true
	}
	return nil
}

func (p *transferPlan) claim(name string) string {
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
	for i := range p.items {
		if int(p.items[i].choice) >= 1 && int(p.items[i].choice) <= len(p.conflicts) {
			if c, ok := choices[int(p.items[i].choice)]; ok {
				p.items[i].choice = c
			} else {
				p.items[i].choice = Skip
			}
		}
	}
	for i := range p.folders {
		if int(p.folders[i].choice) >= 1 && int(p.folders[i].choice) <= len(p.conflicts) {
			id := int(p.folders[i].choice)
			if c, ok := choices[id]; ok {
				p.folders[i].choice = c
			} else {
				p.folders[i].choice = Skip
			}
		}
	}
	for i := range p.items {
		if p.items[i].choice == KeepBoth {
			p.items[i].dest = keepBothPath(p.items[i].dest, p.used)
			p.items[i].name = filepath.Base(p.items[i].dest)
		}
	}
	for i := range p.folders {
		if p.folders[i].choice == KeepBoth {
			old := p.folders[i].dest
			p.folders[i].dest = keepBothPath(old, p.used)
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
	return value == prefix || strings.HasPrefix(value, prefix+string(filepath.Separator)) || strings.HasPrefix(value, prefix+"/")
}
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
func partialName(dir Direction, server, source string, info Info) string {
	var h uint64 = 14695981039346656037
	data := []byte(fmt.Sprintf("%d|%s|%d|%d|", dir, server, info.Size, info.ModTime.UnixNano()))
	for _, b := range append(data, []byte(source)...) {
		h ^= uint64(b)
		h *= 1099511628211
	}
	return fmt.Sprintf(".sshvpn-%016x.part", h)
}
