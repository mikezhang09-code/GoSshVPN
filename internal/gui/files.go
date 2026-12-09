package gui

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/filetransfer"
	"sshvpn/internal/profiles"
	"sshvpn/internal/sshargs"
)

const defaultFilePhase = "idle"

type fileManager struct {
	// mu guards transfer state and is only held for short critical
	// sections. browseMu serializes the browsing connection and is
	// held across network round trips, so browsing a slow VPS never
	// blocks transfer status, conflict answers, or cancel.
	mu       sync.Mutex
	browseMu sync.Mutex

	store *profiles.Store

	browseProfile string
	browseConn    *filetransfer.Conn
	connect       func(context.Context, profiles.Profile) (*filetransfer.Conn, error)

	active *fileTransferState
}

type fileTransferState struct {
	profile   profiles.Profile
	direction filetransfer.Direction
	job       *filetransfer.Job

	ctx    context.Context
	cancel context.CancelFunc

	running  bool
	phase    string
	progress filetransfer.Progress

	conflicts []filetransfer.Conflict
	answer    chan fileConflictAnswer

	canResume bool
	summary   *filetransfer.Summary
	err       string
}

type fileConflictAnswer struct {
	choice filetransfer.ConflictChoice
	cancel bool
}

func newFileManager(store *profiles.Store) *fileManager {
	return &fileManager{
		store: store,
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

func pathB64(path string) string {
	return base64.StdEncoding.EncodeToString([]byte(path))
}

func decodePath(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return "", fmt.Errorf("invalid base64 path: %w", err)
	}
	return string(b), nil
}

type fileInfoJSON struct {
	Name          string `json:"name"`
	NameB64       string `json:"name_b64"`
	Path          string `json:"path"`
	PathB64       string `json:"path_b64"`
	Size          uint64 `json:"size"`
	Mode          uint64 `json:"mode"`
	Type          string `json:"type"`
	IsDir         bool   `json:"is_dir"`
	ModTime       string `json:"mod_time"`
	LinkTarget    string `json:"link_target"`
	LinkTargetB64 string `json:"link_target_b64"`
}

func infoJSON(info filetransfer.Info) fileInfoJSON {
	typ := "other"
	switch {
	case info.IsSymlink():
		typ = "link"
	case info.IsDir():
		typ = "folder"
	case info.IsRegular():
		typ = "file"
	}
	return fileInfoJSON{
		Name:          string(info.Name),
		NameB64:       pathB64(info.Name),
		Path:          string(info.Path),
		PathB64:       pathB64(info.Path),
		Size:          info.Size,
		Mode:          uint64(info.Mode),
		Type:          typ,
		IsDir:         info.IsDir(),
		ModTime:       info.ModTime.Format(time.RFC3339Nano),
		LinkTarget:    string(info.LinkTarget),
		LinkTargetB64: pathB64(info.LinkTarget),
	}
}

type fileListingJSON struct {
	Path          string         `json:"path"`
	PathB64       string         `json:"path_b64"`
	ParentPath    string         `json:"parent_path"`
	ParentPathB64 string         `json:"parent_path_b64"`
	Entries       []fileInfoJSON `json:"entries"`
}

func listingJSON(path string, entries []filetransfer.Info) fileListingJSON {
	parent := filepath.Dir(path)
	out := make([]fileInfoJSON, 0, len(entries))
	for _, entry := range entries {
		out = append(out, infoJSON(entry))
	}
	return fileListingJSON{
		Path:          path,
		PathB64:       pathB64(path),
		ParentPath:    parent,
		ParentPathB64: pathB64(parent),
		Entries:       out,
	}
}

// guiHomeDir is the local pane's starting folder. The systemd GUI
// service runs without $HOME, so fall back to the passwd entry and
// finally to the filesystem root rather than failing the listing.
func guiHomeDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	return "/"
}

func (s *Server) handleFilesLocal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	path, err := decodePath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if path == "" {
		path = guiHomeDir()
	}
	entries, err := (filetransfer.Local{}).List(r.Context(), path)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, listingJSON(path, entries))
}

func (s *Server) handleFilesRemote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	profileName := strings.TrimSpace(r.URL.Query().Get("profile"))
	if profileName == "" {
		profileName = s.store.Active()
	}
	p, ok := s.store.Get(profileName)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "profile not found"})
		return
	}
	path, err := decodePath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	path, entries, err := s.files.remoteList(r.Context(), p, path)
	if err != nil {
		code := http.StatusBadGateway
		if filetransfer.IsRejected(err) {
			code = http.StatusUnauthorized
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profile": profileName,
		"listing": listingJSON(path, entries),
	})
}

func (fm *fileManager) browseConnectLocked(ctx context.Context, p profiles.Profile) (*filetransfer.Conn, error) {
	if fm.browseConn != nil && fm.browseProfile == p.Name {
		return fm.browseConn, nil
	}
	if fm.browseConn != nil {
		_ = fm.browseConn.Close()
		fm.browseConn = nil
	}
	conn, err := fm.connect(ctx, p)
	if err != nil {
		return nil, err
	}
	fm.browseProfile = p.Name
	fm.browseConn = conn
	return conn, nil
}

func (fm *fileManager) remoteList(ctx context.Context, p profiles.Profile, path string) (string, []filetransfer.Info, error) {
	fm.browseMu.Lock()
	defer fm.browseMu.Unlock()
	conn, err := fm.browseConnectLocked(ctx, p)
	if err != nil {
		return "", nil, err
	}
	list := func(c *filetransfer.Conn) (string, []filetransfer.Info, error) {
		resolved := path
		if resolved == "" {
			resolved, err = c.RealPath(".")
			if err != nil {
				return "", nil, err
			}
		}
		entries, listErr := c.List(resolved)
		return resolved, entries, listErr
	}
	resolved, entries, err := list(conn)
	if errors.Is(err, filetransfer.ErrConnectionLost) && !filetransfer.IsRejected(err) {
		_ = conn.Close()
		fm.browseConn = nil
		conn, err = fm.browseConnectLocked(ctx, p)
		if err != nil {
			return "", nil, err
		}
		resolved, entries, err = list(conn)
	}
	return resolved, entries, err
}

type fileTransferRequest struct {
	Profile    string   `json:"profile"`
	Direction  string   `json:"direction"`
	Sources    []string `json:"sources"`
	SourcesB64 []string `json:"sources_b64"`
	DestDir    string   `json:"dest_dir"`
	DestDirB64 string   `json:"dest_dir_b64"`
}

func decodeTransferRequest(req fileTransferRequest) (filetransfer.Direction, []string, string, error) {
	var dir filetransfer.Direction
	switch strings.ToLower(strings.TrimSpace(req.Direction)) {
	case "upload":
		dir = filetransfer.Upload
	case "download":
		dir = filetransfer.Download
	default:
		return 0, nil, "", errors.New("direction must be upload or download")
	}
	encoded := req.Sources
	if len(req.SourcesB64) > 0 {
		encoded = req.SourcesB64
	}
	if len(encoded) == 0 {
		return 0, nil, "", errors.New("at least one source is required")
	}
	sources := make([]string, len(encoded))
	for i, value := range encoded {
		decoded, err := decodePath(value)
		if err != nil || decoded == "" {
			if err == nil {
				err = errors.New("path is empty")
			}
			return 0, nil, "", fmt.Errorf("source %d: %w", i+1, err)
		}
		sources[i] = decoded
	}
	destEncoded := req.DestDir
	if req.DestDirB64 != "" {
		destEncoded = req.DestDirB64
	}
	dest, err := decodePath(destEncoded)
	if err != nil || dest == "" {
		if err == nil {
			err = errors.New("destination directory is required")
		}
		return 0, nil, "", err
	}
	return dir, sources, dest, nil
}

func (s *Server) handleFilesTransfer(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.files.writeStatus(w)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req fileTransferRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	profileName := strings.TrimSpace(req.Profile)
	p, ok := s.store.Get(profileName)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "profile not found"})
		return
	}
	dir, sources, dest, err := decodeTransferRequest(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.files.startTransfer(p, dir, sources, dest); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errTransferBusy) {
			code = http.StatusConflict
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

var errTransferBusy = errors.New("a file transfer is already running")

func (fm *fileManager) startTransfer(p profiles.Profile, dir filetransfer.Direction, sources []string, dest string) error {
	fm.mu.Lock()
	if fm.active != nil && fm.active.running {
		fm.mu.Unlock()
		return errTransferBusy
	}
	ctx, cancel := context.WithCancel(context.Background())
	ts := &fileTransferState{profile: p, direction: dir, ctx: ctx, cancel: cancel, running: true, phase: "connecting"}
	serverName := fmt.Sprintf("%s %s@%s:%d", p.Name, p.User, p.Host, p.Port)
	connectProfile := fm.connect
	connect := func(ctx context.Context) (*filetransfer.Conn, error) {
		if connectProfile != nil {
			return connectProfile(ctx, p)
		}
		args := sshargs.SFTP(p)
		launch := filetransfer.Launch{Executable: "/usr/bin/ssh", Args: args[1:], Env: os.Environ()}
		return launch.Connect(ctx)
	}
	job := filetransfer.NewJob(dir, sources, dest, serverName, connect,
		func(conflicts []filetransfer.Conflict) (map[int]filetransfer.ConflictChoice, bool) {
			return fm.resolve(ts, conflicts)
		}, func(progress filetransfer.Progress) {
			fm.mu.Lock()
			if fm.active == ts {
				ts.progress = progress
				ts.phase = progress.Phase
			}
			fm.mu.Unlock()
		})
	ts.job = job
	fm.active = ts
	fm.mu.Unlock()
	go fm.runTransfer(ts)
	return nil
}

func (fm *fileManager) runTransfer(ts *fileTransferState) {
	summary, err := ts.job.Run(ts.ctx)
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if fm.active != ts {
		return
	}
	ts.summary = &summary
	ts.err = ""
	ts.canResume = false
	if err == nil {
		ts.phase = "completed"
		ts.progress.Phase = ts.phase
	} else if errors.Is(err, context.Canceled) {
		ts.phase = "canceled"
		ts.progress.Phase = ts.phase
	} else {
		ts.err = err.Error()
		ts.canResume = ts.phase == "reconnecting" || ts.job.HasPartials()
		ts.phase = "error"
		ts.progress.Phase = ts.phase
	}
	ts.running = false
	ts.cancel = nil
	ts.answer = nil
	ts.conflicts = nil
}

func (fm *fileManager) resolve(ts *fileTransferState, conflicts []filetransfer.Conflict) (map[int]filetransfer.ConflictChoice, bool) {
	answer := make(chan fileConflictAnswer, 1)
	fm.mu.Lock()
	if fm.active != ts {
		fm.mu.Unlock()
		return nil, false
	}
	ts.conflicts = append([]filetransfer.Conflict(nil), conflicts...)
	ts.answer = answer
	ts.phase = "awaiting-conflicts"
	ts.progress.Phase = ts.phase
	ts.progress.CurrentName = ""
	ctx := ts.ctx
	fm.mu.Unlock()
	select {
	case result := <-answer:
		fm.mu.Lock()
		ts.conflicts = nil
		ts.answer = nil
		fm.mu.Unlock()
		if result.cancel {
			return nil, false
		}
		choices := make(map[int]filetransfer.ConflictChoice, len(conflicts))
		for _, conflict := range conflicts {
			choices[conflict.ID] = result.choice
		}
		return choices, true
	case <-ctx.Done():
		fm.mu.Lock()
		ts.conflicts = nil
		ts.answer = nil
		fm.mu.Unlock()
		return nil, false
	}
}

func (fm *fileManager) writeStatus(w http.ResponseWriter) {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	status := map[string]any{
		"phase":      defaultFilePhase,
		"running":    false,
		"can_resume": false,
		"conflicts":  []any{},
	}
	if fm.active != nil {
		ts := fm.active
		status["phase"] = ts.phase
		status["running"] = ts.running
		status["can_resume"] = ts.canResume
		status["profile"] = ts.profile.Name
		status["direction"] = directionName(ts.direction)
		status["progress"] = progressJSON(ts.progress)
		conflicts := make([]conflictJSON, 0, len(ts.conflicts))
		for _, conflict := range ts.conflicts {
			conflicts = append(conflicts, conflictJSON{
				ID: conflict.ID, Name: string(conflict.Name), NameB64: pathB64(conflict.Name),
				Source: infoJSON(conflict.Source), Existing: infoJSON(conflict.Existing),
			})
		}
		status["conflicts"] = conflicts
		if ts.summary != nil {
			status["summary"] = summaryJSON(*ts.summary)
		}
		if ts.err != "" {
			status["error"] = ts.err
		}
	}
	writeJSON(w, http.StatusOK, status)
}

type progressJSONValue struct {
	Phase          string `json:"phase"`
	FilesTotal     int    `json:"files_total"`
	FilesDone      int    `json:"files_done"`
	BytesTotal     uint64 `json:"bytes_total"`
	BytesDone      uint64 `json:"bytes_done"`
	BytesMoved     uint64 `json:"bytes_moved"`
	CurrentName    string `json:"current_name"`
	CurrentNameB64 string `json:"current_name_b64"`
}

func progressJSON(p filetransfer.Progress) progressJSONValue {
	return progressJSONValue{
		Phase: p.Phase, FilesTotal: p.FilesTotal, FilesDone: p.FilesDone,
		BytesTotal: p.BytesTotal, BytesDone: p.BytesDone, BytesMoved: p.BytesMoved,
		CurrentName: string(p.CurrentName), CurrentNameB64: pathB64(p.CurrentName),
	}
}

type conflictJSON struct {
	ID       int          `json:"id"`
	Name     string       `json:"name"`
	NameB64  string       `json:"name_b64"`
	Source   fileInfoJSON `json:"source"`
	Existing fileInfoJSON `json:"existing"`
}

type problemJSON struct {
	Name    string `json:"name"`
	NameB64 string `json:"name_b64"`
	Reason  string `json:"reason"`
}

type summaryJSONValue struct {
	Copied   int           `json:"copied"`
	Skipped  int           `json:"skipped"`
	Problems []problemJSON `json:"problems"`
}

func summaryJSON(summary filetransfer.Summary) summaryJSONValue {
	problems := make([]problemJSON, 0, len(summary.Problems))
	for _, problem := range summary.Problems {
		problems = append(problems, problemJSON{
			Name: string(problem.Name), NameB64: pathB64(problem.Name), Reason: problem.Reason,
		})
	}
	return summaryJSONValue{Copied: summary.Copied, Skipped: summary.Skipped, Problems: problems}
}

func directionName(dir filetransfer.Direction) string {
	if dir == filetransfer.Download {
		return "download"
	}
	return "upload"
}

type conflictsRequest struct {
	Choice string `json:"choice"`
	Cancel bool   `json:"cancel"`
}

func (s *Server) handleFilesConflicts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req conflictsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	choice := filetransfer.Skip
	switch strings.ToLower(strings.TrimSpace(req.Choice)) {
	case "replace":
		choice = filetransfer.Replace
	case "skip", "":
	case "keep-both", "keep_both", "keepboth":
		choice = filetransfer.KeepBoth
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "choice must be replace, skip, or keep-both"})
		return
	}
	if err := s.files.answerConflict(fileConflictAnswer{choice: choice, cancel: req.Cancel}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (fm *fileManager) answerConflict(answer fileConflictAnswer) error {
	fm.mu.Lock()
	if fm.active == nil || !fm.active.running || fm.active.answer == nil {
		fm.mu.Unlock()
		return errors.New("no transfer is waiting for a conflict answer")
	}
	ch := fm.active.answer
	fm.mu.Unlock()
	select {
	case ch <- answer:
		return nil
	default:
		return errors.New("conflict answer already received")
	}
}

func (s *Server) handleFilesCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	s.files.cancelTransfer()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

func (fm *fileManager) cancelTransfer() {
	fm.mu.Lock()
	var cancel context.CancelFunc
	if fm.active != nil && fm.active.running {
		cancel = fm.active.cancel
	}
	fm.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Server) handleFilesResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if err := s.files.resumeTransfer(); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

func (fm *fileManager) resumeTransfer() error {
	fm.mu.Lock()
	if fm.active == nil || fm.active.running || !fm.active.canResume || fm.active.job == nil {
		fm.mu.Unlock()
		return errors.New("no resumable transfer is available")
	}
	ctx, cancel := context.WithCancel(context.Background())
	fm.active.ctx = ctx
	fm.active.cancel = cancel
	fm.active.running = true
	fm.active.phase = "connecting"
	fm.active.err = ""
	fm.active.summary = nil
	fm.active.canResume = false
	ts := fm.active
	fm.mu.Unlock()
	go fm.runTransfer(ts)
	return nil
}
