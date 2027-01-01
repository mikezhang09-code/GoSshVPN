// Package gui serves an embedded, zero-dependency local web GUI for managing
// sshvpn VPS profiles, connections, live throughput, and logs. It communicates
// with the privileged sshvpn daemon over its Unix control socket and enforces
// strict loopback Origin checks on mutating API requests.
package gui

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"sshvpn/internal/control"
	"sshvpn/internal/profiles"
)

//go:embed web/*
var webFS embed.FS

// Server serves the embedded GUI and /api/* bridge to the sshvpn daemon.
type Server struct {
	addr    string
	client  *control.Client
	store   *profiles.Store
	files   *fileManager
	handler http.Handler
}

// NewServer constructs a GUI Server bound to addr (default "127.0.0.1:18080").
func NewServer(addr string, client *control.Client, store *profiles.Store) *Server {
	if addr == "" {
		addr = "127.0.0.1:18080"
	}
	s := &Server{addr: addr, client: client, store: store}
	s.files = newFileManager(store)
	s.handler = s.routes()
	return s
}

// Handler returns the HTTP handler (useful for unit tests with httptest).
func (s *Server) Handler() http.Handler { return s.handler }

// Addr returns the configured listen address.
func (s *Server) Addr() string { return s.addr }

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic("embedded web FS missing: " + err.Error())
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/vps", s.guardMutate(s.handleVPS))
	mux.HandleFunc("/api/vps/test", s.guardMutate(s.handleVPSTest))
	mux.HandleFunc("/api/vps/gen-key", s.guardMutate(s.handleVPSGenKey))
	mux.HandleFunc("/api/vps/ssh-only", s.guardMutate(s.handleVPSSSHOnly))
	mux.HandleFunc("/api/vps/export", s.guardMutate(s.handleVPSExport))
	mux.HandleFunc("/api/vps/import", s.guardMutate(s.handleVPSImport))
	mux.HandleFunc("/api/connect", s.guardMutate(s.handleConnect))
	mux.HandleFunc("/api/disconnect", s.guardMutate(s.handleDisconnect))
	mux.HandleFunc("/api/reload-split", s.guardMutate(s.handleReloadSplit))
	mux.HandleFunc("/api/cleanup", s.guardMutate(s.handleCleanup))
	mux.HandleFunc("/api/files/local", s.handleFilesLocal)
	mux.HandleFunc("/api/files/remote", s.handleFilesRemote)
	mux.HandleFunc("/api/files/transfer", s.guardMutate(s.handleFilesTransfer))
	mux.HandleFunc("/api/files/transfer/conflicts", s.guardMutate(s.handleFilesConflicts))
	mux.HandleFunc("/api/files/transfer/cancel", s.guardMutate(s.handleFilesCancel))
	mux.HandleFunc("/api/files/transfer/resume", s.guardMutate(s.handleFilesResume))
	return mux
}

// guardMutate prevents cross-site request forgery from arbitrary browser tabs
// by requiring mutating requests (POST/DELETE/PUT) to carry either no Origin
// (direct curl/local client) or a loopback Origin matching 127.0.0.1/localhost.
func (s *Server) guardMutate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" && !isLoopbackOrigin(origin) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden cross-origin request"})
				return
			}
		}
		next(w, r)
	}
}

func isLoopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// tunSupported says whether this build has TUN mode (full VPN, kill
// switch, route cleanup). The page hides those controls when it is
// false, which is on Windows: proxy mode only.
const tunSupported = runtime.GOOS == "linux"

// daemonStartCmd is how to start the daemon on this platform.
func daemonStartCmd() string {
	if runtime.GOOS == "windows" {
		return "sshvpn start"
	}
	return "sudo sshvpn daemon"
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	online := s.client.Ping()
	if !online {
		writeJSON(w, http.StatusOK, map[string]any{
			"daemon_online":  false,
			"socket_path":    s.client.SocketPath(),
			"state":          "offline",
			"active_profile": s.store.Active(),
			"platform":       runtime.GOOS,
			"tun_supported":  tunSupported,
		})
		return
	}
	st, err := s.client.Status()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"daemon_online":    true,
		"platform":         runtime.GOOS,
		"tun_supported":    tunSupported,
		"socket_path":      s.client.SocketPath(),
		"state":            st.State,
		"active_profile":   st.ActiveProfile,
		"host":             st.Host,
		"port":             st.Port,
		"user":             st.User,
		"mode":             st.Mode,
		"kill_switch":      st.KillSwitch,
		"started_at":       st.StartedAt,
		"uptime_seconds":   st.UptimeSeconds,
		"socks5_listen":    st.SOCKS5Listen,
		"http_listen":      st.HTTPListen,
		"dns_listen":       st.DNSListen,
		"disconnects":      st.Disconnects,
		"healthy_tunnels":  st.HealthyTunnels,
		"total_tunnels":    st.TotalTunnels,
		"tunnels":          st.Tunnels,
		"tx_bytes":         st.TXBytes,
		"rx_bytes":         st.RXBytes,
		"tx_bytes_per_sec": st.TXBytesPerSec,
		"rx_bytes_per_sec": st.RXBytesPerSec,
		"active_tun_conns": st.ActiveTUNConns,
		"dns_queries":      st.DNSQueries,
		"dns_cache_hits":   st.DNSCacheHits,
		"dns_outstanding":  st.DNSOutstanding,
		"split_cidrs":      st.SplitCIDRs,
		"last_error":       st.LastError,
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if !s.client.Ping() {
		writeJSON(w, http.StatusOK, map[string]any{"lines": []string{}})
		return
	}
	lines, err := s.client.Logs()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if lines == nil {
		lines = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines})
}

func (s *Server) handleVPS(w http.ResponseWriter, r *http.Request) {
	online := s.client.Ping()
	switch r.Method {
	case http.MethodGet:
		var list []profiles.Profile
		var active string
		if online {
			var err error
			list, active, err = s.client.ListVPS()
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
		} else {
			list, active = s.store.List()
		}
		if list == nil {
			list = []profiles.Profile{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"active": active, "profiles": list})
	case http.MethodPost:
		var p profiles.Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		var err error
		if online {
			err = s.client.UpsertVPS(p)
		} else {
			err = s.store.Upsert(p)
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profile": p.Defaults()})
	case http.MethodDelete:
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing name"})
			return
		}
		var err error
		if online {
			err = s.client.RemoveVPS(name)
		} else {
			err = s.store.Remove(name)
		}
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleVPSTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.client.Ping() {
		res, err := s.client.TestVPS(req.Name)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	p, ok := s.store.Get(req.Name)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "profile not found"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res := profiles.TestConnectivity(ctx, p)
	if res.Reachable {
		_ = s.store.UpdateRTT(p.Name, res.TCPRTTMs)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleVPSGenKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile name is required"})
		return
	}
	var priv, pub string
	var err error
	if s.client.Ping() {
		priv, pub, err = s.client.GenerateKey(req.Name)
	} else {
		priv, pub, err = profiles.GenerateKey(req.Name)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"key_file": priv, "pub_key": pub})
}

// handleVPSSSHOnly turns a profile's SSH-only setting ("Use as VPN" off)
// on or off. With the daemon online it decides (and refuses the VPS in
// use); offline nothing is connected, so the store is changed directly.
func (s *Server) handleVPSSSHOnly(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Name    string `json:"name"`
		SSHOnly bool   `json:"ssh_only"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	var err error
	if s.client.Ping() {
		err = s.client.SetSSHOnly(req.Name, req.SSHOnly)
	} else {
		err = s.store.SetSSHOnly(req.Name, req.SSHOnly)
	}
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Profile string `json:"profile"`
		Mode    string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	req.Profile = strings.TrimSpace(req.Profile)
	if req.Profile == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile is required"})
		return
	}
	if !s.client.Ping() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sshvpn daemon is offline; start it with: " + daemonStartCmd()})
		return
	}
	st, err := s.client.Connect(req.Profile, req.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.client.Ping() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sshvpn daemon is offline"})
		return
	}
	st, err := s.client.Disconnect()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleReloadSplit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.client.Ping() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sshvpn daemon is offline"})
		return
	}
	n, err := s.client.ReloadSplit()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cidrs": n})
}

func (s *Server) handleCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.client.Ping() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sshvpn daemon is offline"})
		return
	}
	if err := s.client.Cleanup(); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ListenAndServe runs the GUI HTTP server until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	err = srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// OpenBrowser opens url in a frameless desktop app window (Chromium/Chrome
// --app mode) when available, falling back to xdg-open.
func OpenBrowser(targetURL string) {
	if runtime.GOOS == "windows" {
		// The default browser, via the shell's URL handler.
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL).Start()
		return
	}
	for _, bin := range []string{"google-chrome", "chromium", "chromium-browser", "brave-browser"} {
		if path, err := exec.LookPath(bin); err == nil {
			_ = exec.Command(path, "--app="+targetURL).Start()
			return
		}
	}
	if path, err := exec.LookPath("xdg-open"); err == nil {
		_ = exec.Command(path, targetURL).Start()
	}
}
