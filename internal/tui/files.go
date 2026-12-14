package tui

// Files tab: dual-pane local/remote browsing with upload/download,
// reusing the same SFTP engine (internal/filetransfer) as the CLI
// put/get commands and the web GUI Files view. Browsing runs over its
// own SFTP connection, separate from any transfer job, so transfers
// work with the VPN disconnected — same model as the GUI.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/filetransfer"
	"sshvpn/internal/profiles"
	"sshvpn/internal/sshargs"
)

const (
	paneLocal = iota
	paneRemote
)

type filePane struct {
	dir     string
	entries []filetransfer.Info
	cursor  int
	marked  map[string]bool // full paths
	err     string
	loading bool
}

func (p *filePane) selected() (filetransfer.Info, bool) {
	if p.cursor < 0 || p.cursor >= len(p.entries) {
		return filetransfer.Info{}, false
	}
	return p.entries[p.cursor], true
}

// sources returns the marked paths in listing order, or the cursor
// entry when nothing is marked.
func (p *filePane) sources() []string {
	var out []string
	for _, e := range p.entries {
		if p.marked[e.Path] {
			out = append(out, e.Path)
		}
	}
	if len(out) == 0 {
		if e, ok := p.selected(); ok {
			out = append(out, e.Path)
		}
	}
	return out
}

func sortEntries(entries []filetransfer.Info) {
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir()
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
}

type filesState struct {
	app *App

	// mu guards the view state below; browseMu serializes the browsing
	// connection across network round trips (mirrors the GUI split, so
	// a slow listing never blocks transfer progress or cancel).
	mu       sync.Mutex
	browseMu sync.Mutex

	profile    profiles.Profile
	hasProfile bool
	active     int
	local      filePane
	remote     filePane
	browseConn *filetransfer.Conn

	connect func(context.Context, profiles.Profile) (*filetransfer.Conn, error)

	running   bool
	cancel    context.CancelFunc
	progress  filetransfer.Progress
	conflicts []filetransfer.Conflict
	answer    chan fileConflictAnswer
	status    string
	statusErr bool

	lastProgressRender time.Time
}

type fileConflictAnswer struct {
	choice filetransfer.ConflictChoice
	cancel bool
}

func newFilesState(app *App) *filesState {
	return &filesState{
		app:    app,
		active: paneLocal,
		connect: func(ctx context.Context, p profiles.Profile) (*filetransfer.Conn, error) {
			args := sshargs.SFTP(p)
			launch := filetransfer.Launch{
				Executable: "/usr/bin/ssh",
				Args:       args[1:],
				Env:        os.Environ(),
			}
			return launch.Connect(ctx)
		},
	}
}

// localHomeDir mirrors the GUI: the TUI often runs under sudo without
// $HOME pointing at the invoking user, so fall back to passwd, then /.
func localHomeDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	return "/"
}

// open binds the Files tab to the currently selected VPS profile and
// loads both panes. Switching profile resets the remote pane and drops
// the browsing connection.
func (f *filesState) open() {
	p, ok := f.app.selectedProfile()
	f.mu.Lock()
	if !ok {
		f.hasProfile = false
		f.status = "No VPS selected. Go to tab [1], select a VPS, then press f."
		f.statusErr = true
		f.mu.Unlock()
		return
	}
	sameProfile := f.hasProfile && f.profile.Name == p.Name
	f.profile = p
	f.hasProfile = true
	if f.local.dir == "" {
		f.local.dir = localHomeDir()
	}
	if !sameProfile {
		f.remote = filePane{loading: true}
		f.status = fmt.Sprintf("Connecting to %s (%s@%s:%d)...", p.Name, p.User, p.Host, p.Port)
		f.statusErr = false
	}
	localDir, remoteDir := f.local.dir, f.remote.dir
	f.mu.Unlock()

	if !sameProfile {
		f.browseMu.Lock()
		if f.browseConn != nil {
			_ = f.browseConn.Close()
			f.browseConn = nil
		}
		f.browseMu.Unlock()
	}
	f.loadLocal(localDir)
	if !sameProfile || remoteDir == "" {
		go f.loadRemote("")
	}
}

func (f *filesState) loadLocal(dir string) {
	entries, err := (filetransfer.Local{}).List(context.Background(), dir)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.local.loading = false
	if err != nil {
		f.local.err = err.Error()
		return
	}
	sortEntries(entries)
	f.local.dir = dir
	f.local.entries = entries
	f.local.err = ""
	f.clampCursor(&f.local)
}

func (f *filesState) clampCursor(p *filePane) {
	if p.cursor >= len(p.entries) {
		p.cursor = len(p.entries) - 1
	}
	if p.cursor < 0 {
		p.cursor = 0
	}
}

// loadRemote lists dir ("" = remote home) over the browsing
// connection, reconnecting once if the connection dropped — same
// recovery as the GUI's remoteList.
func (f *filesState) loadRemote(dir string) {
	f.mu.Lock()
	p := f.profile
	f.remote.loading = true
	f.mu.Unlock()
	f.app.render()

	resolved, entries, err := f.remoteList(p, dir)

	f.mu.Lock()
	f.remote.loading = false
	if err != nil {
		f.remote.err = err.Error()
		f.status = "Remote listing failed: " + err.Error()
		f.statusErr = true
	} else {
		sortEntries(entries)
		f.remote.dir = resolved
		f.remote.entries = entries
		f.remote.err = ""
		f.clampCursor(&f.remote)
		if strings.HasPrefix(f.status, "Connecting to") {
			f.status = ""
		}
	}
	f.mu.Unlock()
	f.app.render()
}

func (f *filesState) browseConnectLocked(ctx context.Context, p profiles.Profile) (*filetransfer.Conn, error) {
	if f.browseConn != nil {
		return f.browseConn, nil
	}
	conn, err := f.connect(ctx, p)
	if err != nil {
		return nil, err
	}
	f.browseConn = conn
	return conn, nil
}

func (f *filesState) remoteList(p profiles.Profile, dir string) (string, []filetransfer.Info, error) {
	f.browseMu.Lock()
	defer f.browseMu.Unlock()
	ctx := context.Background()
	list := func(c *filetransfer.Conn) (string, []filetransfer.Info, error) {
		resolved := dir
		if resolved == "" {
			var err error
			resolved, err = c.RealPath(".")
			if err != nil {
				return "", nil, err
			}
		}
		entries, err := c.List(resolved)
		return resolved, entries, err
	}
	conn, err := f.browseConnectLocked(ctx, p)
	if err != nil {
		return "", nil, err
	}
	resolved, entries, err := list(conn)
	if errors.Is(err, filetransfer.ErrConnectionLost) && !filetransfer.IsRejected(err) {
		_ = conn.Close()
		f.browseConn = nil
		conn, err = f.browseConnectLocked(ctx, p)
		if err != nil {
			return "", nil, err
		}
		resolved, entries, err = list(conn)
	}
	return resolved, entries, err
}

// handleKey processes one keypress while the Files tab is active.
// Returns false for keys the main loop should handle itself.
func (f *filesState) handleKey(key string) bool {
	f.mu.Lock()
	awaiting := f.answer != nil
	f.mu.Unlock()
	if awaiting {
		switch key {
		case "s":
			f.answerConflict(fileConflictAnswer{choice: filetransfer.Skip})
		case "r":
			f.answerConflict(fileConflictAnswer{choice: filetransfer.Replace})
		case "k":
			f.answerConflict(fileConflictAnswer{choice: filetransfer.KeepBoth})
		case "c":
			f.answerConflict(fileConflictAnswer{cancel: true})
		}
		return true
	}

	switch key {
	case "tab", "left", "right":
		f.mu.Lock()
		if key == "left" {
			f.active = paneLocal
		} else if key == "right" {
			f.active = paneRemote
		} else {
			f.active = 1 - f.active
		}
		f.mu.Unlock()
	case "up", "k":
		f.move(-1)
	case "down", "j":
		f.move(1)
	case "enter":
		f.enter()
	case "h", "\x7f", "\b":
		f.parent()
	case " ":
		f.toggleMark()
	case "u":
		f.startTransfer(filetransfer.Upload)
	case "g":
		f.startTransfer(filetransfer.Download)
	case "x":
		f.cancelTransfer()
	case "r":
		f.refreshPanes()
	default:
		return false
	}
	return true
}

func (f *filesState) activePane() *filePane {
	if f.active == paneRemote {
		return &f.remote
	}
	return &f.local
}

func (f *filesState) move(delta int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.activePane()
	p.cursor += delta
	f.clampCursor(p)
}

func (f *filesState) toggleMark() {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.activePane()
	e, ok := p.selected()
	if !ok {
		return
	}
	if p.marked == nil {
		p.marked = map[string]bool{}
	}
	if p.marked[e.Path] {
		delete(p.marked, e.Path)
	} else {
		p.marked[e.Path] = true
	}
	if p.cursor < len(p.entries)-1 {
		p.cursor++
	}
}

func (f *filesState) enter() {
	f.mu.Lock()
	active := f.active
	p := f.activePane()
	e, ok := p.selected()
	f.mu.Unlock()
	if !ok {
		return
	}
	if e.IsDir() {
		if active == paneLocal {
			f.loadLocal(e.Path)
		} else {
			go f.loadRemote(e.Path)
		}
		return
	}
	// Enter on a file transfers it toward the other pane.
	if active == paneLocal {
		f.startTransfer(filetransfer.Upload)
	} else {
		f.startTransfer(filetransfer.Download)
	}
}

func (f *filesState) parent() {
	f.mu.Lock()
	active := f.active
	dir := f.activePane().dir
	f.mu.Unlock()
	if dir == "" {
		return
	}
	if active == paneLocal {
		parent := filepath.Dir(dir)
		if parent != dir {
			f.loadLocal(parent)
		}
	} else {
		parent := path.Dir(dir)
		if parent != dir {
			go f.loadRemote(parent)
		}
	}
}

func (f *filesState) refreshPanes() {
	f.mu.Lock()
	localDir, remoteDir := f.local.dir, f.remote.dir
	f.mu.Unlock()
	if localDir != "" {
		f.loadLocal(localDir)
	}
	go f.loadRemote(remoteDir)
}

func (f *filesState) setStatus(msg string, isErr bool) {
	f.mu.Lock()
	f.status = msg
	f.statusErr = isErr
	f.mu.Unlock()
}

func (f *filesState) startTransfer(dir filetransfer.Direction) {
	f.mu.Lock()
	if !f.hasProfile {
		f.mu.Unlock()
		f.setStatus("No VPS selected. Go to tab [1], select a VPS, then press f.", true)
		return
	}
	if f.running {
		f.mu.Unlock()
		f.setStatus("A transfer is already running — press x to cancel it first.", true)
		return
	}
	var sources []string
	var dest string
	if dir == filetransfer.Upload {
		sources = f.local.sources()
		dest = f.remote.dir
	} else {
		sources = f.remote.sources()
		dest = f.local.dir
	}
	p := f.profile
	f.mu.Unlock()

	if len(sources) == 0 {
		f.setStatus("Nothing selected to transfer.", true)
		return
	}
	if dest == "" {
		f.setStatus("Destination folder not loaded yet.", true)
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	connect := func(ctx context.Context) (*filetransfer.Conn, error) {
		return f.connect(ctx, p)
	}
	job := filetransfer.NewJob(dir, sources, dest,
		fmt.Sprintf("%s %s@%s:%d", p.Name, p.User, p.Host, p.Port),
		connect,
		func(conflicts []filetransfer.Conflict) (map[int]filetransfer.ConflictChoice, bool) {
			return f.resolve(ctx, conflicts)
		},
		func(pr filetransfer.Progress) {
			f.mu.Lock()
			f.progress = pr
			throttled := time.Since(f.lastProgressRender) < 150*time.Millisecond
			if !throttled {
				f.lastProgressRender = time.Now()
			}
			f.mu.Unlock()
			if !throttled {
				f.app.render()
			}
		})

	f.mu.Lock()
	f.running = true
	f.cancel = cancel
	f.progress = filetransfer.Progress{Phase: "connecting"}
	verb := "Uploading"
	if dir == filetransfer.Download {
		verb = "Downloading"
	}
	f.status = fmt.Sprintf("%s %d item(s) to %s ...", verb, len(sources), dest)
	f.statusErr = false
	f.mu.Unlock()
	f.app.render()

	go func() {
		summary, err := job.Run(ctx)
		f.mu.Lock()
		f.running = false
		f.cancel = nil
		f.conflicts = nil
		f.answer = nil
		switch {
		case err == nil:
			f.status = fmt.Sprintf("Done: copied %d, skipped %d, problems %d.",
				summary.Copied, summary.Skipped, len(summary.Problems))
			if len(summary.Problems) > 0 {
				f.status += " First: " + summary.Problems[0].Name + ": " + summary.Problems[0].Reason
			}
			f.statusErr = len(summary.Problems) > 0
			if dir == filetransfer.Upload {
				f.local.marked = nil
			} else {
				f.remote.marked = nil
			}
		case errors.Is(err, context.Canceled):
			f.status = "Transfer cancelled."
			f.statusErr = true
			if dir == filetransfer.Download {
				job.RemovePartials(context.Background(), nil)
			}
		default:
			f.status = "Transfer failed: " + err.Error()
			f.statusErr = true
			if dir == filetransfer.Download {
				job.RemovePartials(context.Background(), nil)
			}
		}
		f.mu.Unlock()
		f.refreshPanes()
		f.app.render()
	}()
}

func (f *filesState) resolve(ctx context.Context, conflicts []filetransfer.Conflict) (map[int]filetransfer.ConflictChoice, bool) {
	answer := make(chan fileConflictAnswer, 1)
	f.mu.Lock()
	f.conflicts = append([]filetransfer.Conflict(nil), conflicts...)
	f.answer = answer
	f.mu.Unlock()
	f.app.render()
	select {
	case result := <-answer:
		f.mu.Lock()
		f.conflicts = nil
		f.answer = nil
		f.mu.Unlock()
		if result.cancel {
			return nil, false
		}
		choices := make(map[int]filetransfer.ConflictChoice, len(conflicts))
		for _, c := range conflicts {
			choices[c.ID] = result.choice
		}
		return choices, true
	case <-ctx.Done():
		f.mu.Lock()
		f.conflicts = nil
		f.answer = nil
		f.mu.Unlock()
		return nil, false
	}
}

func (f *filesState) answerConflict(answer fileConflictAnswer) {
	f.mu.Lock()
	ch := f.answer
	f.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- answer:
	default:
	}
}

func (f *filesState) cancelTransfer() {
	f.mu.Lock()
	cancel := f.cancel
	running := f.running
	f.mu.Unlock()
	if running && cancel != nil {
		cancel()
		f.setStatus("Cancelling...", false)
	}
}

func (f *filesState) close() {
	f.cancelTransfer()
	f.browseMu.Lock()
	if f.browseConn != nil {
		_ = f.browseConn.Close()
		f.browseConn = nil
	}
	f.browseMu.Unlock()
}

// renderFilesTab draws the two panes side by side. Caller holds no locks.
func (f *filesState) renderFilesTab(b *strings.Builder, cols, rows int) {
	f.mu.Lock()
	profile, hasProfile := f.profile, f.hasProfile
	active := f.active
	local, remote := f.local, f.remote
	running, progress := f.running, f.progress
	conflicts := append([]filetransfer.Conflict(nil), f.conflicts...)
	status, statusErr := f.status, f.statusErr
	f.mu.Unlock()

	if !hasProfile {
		b.WriteString(fmt.Sprintf(" %sNo VPS selected. Go to tab [1], select a VPS, then press f.%s%s\n", ansiDim, ansiReset, ansiClrEOL))
		return
	}

	paneWidth := (cols - 3) / 2
	if paneWidth < 24 {
		paneWidth = 24
	}
	bodyRows := rows - 9
	if bodyRows < 4 {
		bodyRows = 4
	}

	remoteTitle := fmt.Sprintf("%s (%s@%s)", profile.Name, profile.User, profile.Host)
	left := renderPane("This machine", local, active == paneLocal, paneWidth, bodyRows)
	right := renderPane(remoteTitle, remote, active == paneRemote, paneWidth, bodyRows)
	for i := 0; i < len(left) || i < len(right); i++ {
		l, r := "", ""
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		b.WriteString(" " + padVisible(l, paneWidth) + " │ " + r + ansiClrEOL + "\n")
	}

	// Transfer / status area under the panes.
	b.WriteString(ansiClrEOL + "\n")
	switch {
	case len(conflicts) > 0:
		names := make([]string, 0, len(conflicts))
		for _, c := range conflicts {
			names = append(names, c.Name)
		}
		b.WriteString(fmt.Sprintf(" %s%d conflict(s): %s%s%s\n",
			ansiYellow, len(conflicts), truncate(strings.Join(names, ", "), cols-24), ansiReset, ansiClrEOL))
		b.WriteString(fmt.Sprintf(" %s[s]%s Skip  %s[r]%s Replace  %s[k]%s Keep both  %s[c]%s Cancel transfer%s\n",
			ansiBold, ansiReset, ansiBold, ansiReset, ansiBold, ansiReset, ansiBold, ansiReset, ansiClrEOL))
	case running:
		pct := 0
		if progress.BytesTotal > 0 {
			pct = int(progress.BytesDone * 100 / progress.BytesTotal)
		}
		barWidth := 24
		filled := barWidth * pct / 100
		bar := strings.Repeat("█", filled) + strings.Repeat("░", barWidth-filled)
		b.WriteString(fmt.Sprintf(" %s %s %d%%  %s/%s  files %d/%d  %s%s\n",
			progress.Phase, bar, pct,
			formatBytes(progress.BytesDone), formatBytes(progress.BytesTotal),
			progress.FilesDone, progress.FilesTotal,
			truncate(progress.CurrentName, 32), ansiClrEOL))
		b.WriteString(fmt.Sprintf(" %s[x]%s Cancel transfer%s\n", ansiBold, ansiReset, ansiClrEOL))
	case status != "":
		color := ansiGreen
		if statusErr {
			color = ansiRed
		}
		b.WriteString(fmt.Sprintf(" %s%s%s%s\n", color, truncate(status, cols-3), ansiReset, ansiClrEOL))
		b.WriteString(ansiClrEOL + "\n")
	default:
		b.WriteString(ansiClrEOL + "\n" + ansiClrEOL + "\n")
	}
}

func renderPane(title string, p filePane, active bool, width, bodyRows int) []string {
	lines := make([]string, 0, bodyRows+2)
	head := title
	if active {
		head = ansiReverse + ansiBold + " " + truncate(title, width-2) + " " + ansiReset
	} else {
		head = ansiDim + " " + truncate(title, width-2) + " " + ansiReset
	}
	lines = append(lines, head)
	dir := p.dir
	if dir == "" {
		dir = "…"
	}
	lines = append(lines, ansiCyan+truncate(dir, width)+ansiReset)

	switch {
	case p.loading:
		lines = append(lines, ansiDim+"loading..."+ansiReset)
	case p.err != "":
		lines = append(lines, ansiRed+truncate(p.err, width)+ansiReset)
	case len(p.entries) == 0:
		lines = append(lines, ansiDim+"(empty)"+ansiReset)
	default:
		start := 0
		if p.cursor >= bodyRows {
			start = p.cursor - bodyRows + 1
		}
		for i := start; i < len(p.entries) && len(lines) < bodyRows+2; i++ {
			e := p.entries[i]
			name := e.Name
			if e.IsDir() {
				name += "/"
			}
			mark := " "
			if p.marked[e.Path] {
				mark = "*"
			}
			size := ""
			if !e.IsDir() {
				size = formatBytes(e.Size)
			}
			nameWidth := width - 12
			if nameWidth < 8 {
				nameWidth = 8
			}
			line := fmt.Sprintf("%s %-*s %9s", mark, nameWidth, truncate(name, nameWidth), size)
			if i == p.cursor && active {
				line = ansiReverse + line + ansiReset
			} else if i == p.cursor {
				line = ansiBold + line + ansiReset
			} else if e.IsDir() {
				line = ansiCyan + line + ansiReset
			}
			lines = append(lines, line)
		}
	}
	for len(lines) < bodyRows+2 {
		lines = append(lines, "")
	}
	return lines
}

// padVisible pads s with spaces to the given visible width, ignoring
// ANSI escape sequences.
func padVisible(s string, width int) string {
	visible := 0
	inEsc := false
	for _, r := range s {
		switch {
		case r == 0x1b:
			inEsc = true
		case inEsc:
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				inEsc = false
			}
		default:
			visible++
		}
	}
	if visible >= width {
		return s
	}
	return s + strings.Repeat(" ", width-visible)
}
