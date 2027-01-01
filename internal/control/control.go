// Package control implements the persistent sshvpn daemon manager and
// local Unix-socket HTTP control API used by the CLI and interactive TUI.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/dns"
	"sshvpn/internal/httpproxy"
	"sshvpn/internal/killswitch"
	"sshvpn/internal/log"
	"sshvpn/internal/pool"
	"sshvpn/internal/profiles"
	"sshvpn/internal/relay"
	"sshvpn/internal/socks5"
	"sshvpn/internal/split"
	"sshvpn/internal/tun"
	"sshvpn/internal/tunmode"
)

// DefaultSocketPath returns the Unix domain socket path for the control API.
func DefaultSocketPath() string {
	if env := strings.TrimSpace(os.Getenv("SSHVPN_SOCKET")); env != "" {
		return env
	}
	if runtime.GOOS == "windows" {
		// %LocalAppData%\sshvpn: the folder is private to the user,
		// like $XDG_RUNTIME_DIR on Linux.
		if dir, err := os.UserCacheDir(); err == nil && dir != "" {
			return filepath.Join(dir, "sshvpn", "control.sock")
		}
	}
	if os.Geteuid() == 0 {
		return "/run/sshvpn/control.sock"
	}
	if rt := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); rt != "" {
		return filepath.Join(rt, "sshvpn.sock")
	}
	return fmt.Sprintf("/tmp/sshvpn-%d.sock", os.Getuid())
}

// StatusSnapshot is the JSON payload returned by GET /v1/status.
type StatusSnapshot struct {
	State          string              `json:"state"` // "disconnected", "connecting", "connected", "error"
	ActiveProfile  string              `json:"active_profile"`
	Host           string              `json:"host,omitempty"`
	Port           int                 `json:"port,omitempty"`
	User           string              `json:"user,omitempty"`
	Mode           string              `json:"mode,omitempty"` // "proxy" or "tun"
	KillSwitch     bool                `json:"kill_switch"`
	Engine         string              `json:"engine,omitempty"` // tunnel SSH engine: "openssh" or "native"
	StartedAt      string              `json:"started_at,omitempty"`
	UptimeSeconds  int64               `json:"uptime_seconds"`
	SOCKS5Listen   string              `json:"socks5_listen,omitempty"`
	HTTPListen     string              `json:"http_listen,omitempty"`
	DNSListen      string              `json:"dns_listen,omitempty"`
	Disconnects    uint64              `json:"disconnects"`
	HealthyTunnels int                 `json:"healthy_tunnels"`
	TotalTunnels   int                 `json:"total_tunnels"`
	Tunnels        []pool.TunnelStatus `json:"tunnels,omitempty"`
	TXBytes        uint64              `json:"tx_bytes"`
	RXBytes        uint64              `json:"rx_bytes"`
	TXBytesPerSec  uint64              `json:"tx_bytes_per_sec"`
	RXBytesPerSec  uint64              `json:"rx_bytes_per_sec"`
	ActiveTUNConns int                 `json:"active_tun_conns"`
	DNSQueries     uint64              `json:"dns_queries"`
	DNSCacheHits   uint64              `json:"dns_cache_hits"`
	DNSOutstanding int                 `json:"dns_outstanding"`
	SplitCIDRs     int                 `json:"split_cidrs"`
	LastError      string              `json:"last_error,omitempty"`
}

type activeSession struct {
	profile     profiles.Profile
	cfg         *config.Config
	startedAt   time.Time
	pool        *pool.Pool
	dns         *dns.Server
	socks5      *socks5.Server
	http        *httpproxy.Server
	router      *split.Router
	tunMode     *tunmode.Mode
	watchCancel context.CancelFunc
}

// Manager coordinates the active VPN session, profile store, and live metrics.
type Manager struct {
	store *profiles.Store
	log   *log.Logger

	mu        sync.Mutex
	state     string
	lastError string
	session   *activeSession
	// connecting is the profile Connect is starting (outside m.mu),
	// so SetSSHOnly can refuse it.
	connecting string
	// cleanupFn executes the actual route/nft teardown; defaults to
	// tun.CleanupAll + killswitch.Disarm and is overridable in tests.
	cleanupFn func(iface, profile string)

	// Throughput rate sampler (updated every 1s).
	rateMu   sync.Mutex
	lastTX   uint64
	lastRX   uint64
	txRate   uint64
	rxRate   uint64
	stopRate chan struct{}
}

// NewManager creates a Manager backed by store and logger.
func NewManager(store *profiles.Store, logger *log.Logger) *Manager {
	m := &Manager{
		store:    store,
		log:      logger,
		state:    "disconnected",
		stopRate: make(chan struct{}),
	}
	go m.sampleRates()
	return m
}

// Close stops the active session and background rate sampler.
func (m *Manager) Close() {
	select {
	case <-m.stopRate:
	default:
		close(m.stopRate)
	}
	m.Disconnect()
}

func (m *Manager) sampleRates() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopRate:
			return
		case <-ticker.C:
			tx, rx := m.rawByteTotals()
			m.rateMu.Lock()
			if tx >= m.lastTX {
				m.txRate = tx - m.lastTX
			} else {
				m.txRate = 0
			}
			if rx >= m.lastRX {
				m.rxRate = rx - m.lastRX
			} else {
				m.rxRate = 0
			}
			m.lastTX = tx
			m.lastRX = rx
			m.rateMu.Unlock()
		}
	}
}

func (m *Manager) rawByteTotals() (tx, rx uint64) {
	ptx, prx := relay.Totals()
	m.mu.Lock()
	sess := m.session
	m.mu.Unlock()
	if sess != nil && sess.tunMode != nil {
		_, ttx, trx := sess.tunMode.Stats()
		return ptx + ttx, prx + trx
	}
	return ptx, prx
}

// Connect starts (or switches to) the named VPS profile. An SSH-only
// profile is refused before anything is torn down, so a VPN running on
// another VPS stays up.
func (m *Manager) Connect(profileName, modeOverride string) error {
	m.mu.Lock()
	if profileName == "" {
		profileName = m.store.Active()
	}
	if profileName == "" {
		m.mu.Unlock()
		return fmt.Errorf("no VPS profile specified and no active profile set")
	}
	// Read the profile under m.mu: SetSSHOnly and UpsertProfile check
	// m.connecting under the same lock, so a profile cannot be turned
	// SSH-only between this check and the session start.
	prof, ok := m.store.Get(profileName)
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("VPS profile %q not found", profileName)
	}
	if reason := prof.VPNRefusal(); reason != "" {
		m.mu.Unlock()
		m.log.Warn("connect refused", "profile", prof.Name, "reason", "ssh-only")
		return errors.New(reason)
	}
	cfg := prof.ToConfig(modeOverride)
	// A platform without TUN support (Windows) refuses TUN mode here,
	// before the running session is torn down.
	if cfg.Tun.Enabled {
		if err := tun.CheckSupported(); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	if m.session != nil {
		m.stopSessionLocked()
	}
	m.state = "connecting"
	m.connecting = prof.Name
	m.lastError = ""
	m.mu.Unlock()

	m.log.Info("connecting to VPS", "profile", prof.Name, "host", prof.Host, "mode", modeLabel(cfg.Tun.Enabled))
	sess, err := m.startSession(prof, cfg)
	if err != nil {
		m.mu.Lock()
		m.state = "error"
		m.connecting = ""
		m.lastError = err.Error()
		m.mu.Unlock()
		m.log.Error("connect failed", "profile", prof.Name, "err", err)
		return err
	}

	_ = m.store.SetActive(prof.Name)
	m.mu.Lock()
	m.session = sess
	m.state = "connected"
	m.connecting = ""
	m.lastError = ""
	m.mu.Unlock()
	m.log.Info("connected to VPS", "profile", prof.Name, "host", prof.Host, "tun", cfg.Tun.Enabled)
	return nil
}

// inUseLocked reports whether name is the connected or connecting
// profile. Caller holds m.mu.
func (m *Manager) inUseLocked(name string) bool {
	return m.connecting == name || (m.session != nil && m.session.profile.Name == name)
}

// SetSSHOnly turns SSH-only on or off for a saved profile. A profile in
// use as the VPN cannot be made SSH-only under itself: disconnect first.
func (m *Manager) SetSSHOnly(name string, on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if on && m.inUseLocked(name) {
		return fmt.Errorf("%s is the VPN in use; disconnect before setting it to %s", name, profiles.SSHOnlyLabel)
	}
	if err := m.store.SetSSHOnly(name, on); err != nil {
		return err
	}
	m.log.Info("VPS use changed", "profile", name, "ssh_only", on)
	return nil
}

// SetEngine sets a saved profile's tunnel SSH engine ("openssh" or
// "native"). Like an edit, it is refused for the VPS in use: the
// running pool would keep its engine until the next connect.
func (m *Manager) SetEngine(name, engine string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inUseLocked(name) {
		return fmt.Errorf("%s is the VPN in use; disconnect before changing its SSH engine", name)
	}
	if err := m.store.SetEngine(name, engine); err != nil {
		return err
	}
	m.log.Info("VPS SSH engine changed", "profile", name, "engine", engine)
	return nil
}

// UpsertProfile adds a profile or replaces a saved one. The VPS in use
// cannot be replaced (edited) until it is disconnected: the running
// session would keep its old settings, and an edit could make it
// SSH-only under itself.
func (m *Manager) UpsertProfile(p profiles.Profile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	name := strings.TrimSpace(p.Name)
	if m.inUseLocked(name) {
		return fmt.Errorf("%s is the VPN in use; disconnect before editing it", name)
	}
	return m.store.Upsert(p)
}

// RemoveProfile deletes a saved profile; the VPS in use cannot be
// deleted until it is disconnected.
func (m *Manager) RemoveProfile(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inUseLocked(name) {
		return fmt.Errorf("%s is the VPN in use; disconnect before deleting it", name)
	}
	return m.store.Remove(name)
}

// Disconnect tears down the active VPN session cleanly.
func (m *Manager) Disconnect() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session != nil {
		m.stopSessionLocked()
		m.log.Info("disconnected")
	}
	m.state = "disconnected"
	m.lastError = ""
}

// Cleanup removes stale TUN routes and nftables kill-switch artefacts when
// no VPN session is currently active. Holds m.mu for the entire check and
// teardown so a concurrent Connect cannot start a live session and lose its
// kill switch mid-cleanup.
func (m *Manager) Cleanup() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session != nil || m.state == "connecting" {
		return fmt.Errorf("cannot cleanup while connected; disconnect first")
	}
	profName := m.store.Active()
	iface := "tun0"
	if profName != "" {
		if p, ok := m.store.Get(profName); ok {
			if cfgIface := p.ToConfig("").Tun.Interface; cfgIface != "" {
				iface = cfgIface
			}
		}
	}
	if m.cleanupFn != nil {
		m.cleanupFn(iface, profName)
	} else if tun.CheckSupported() != nil {
		// No TUN mode on this platform: nothing can be left behind.
		return nil
	} else {
		tun.CleanupAll(iface, profName)
		killswitch.Disarm()
	}
	m.log.Info("stale TUN/nft artefacts cleaned up", "iface", iface, "profile", profName)
	return nil
}

// ReloadSplit reloads the split-tunnel CIDR list on the active session.
func (m *Manager) ReloadSplit() (int, error) {
	m.mu.Lock()
	sess := m.session
	m.mu.Unlock()
	if sess == nil {
		return 0, fmt.Errorf("not connected")
	}
	if sess.tunMode != nil {
		if err := sess.tunMode.ReloadSplit(); err != nil {
			return 0, err
		}
		return sess.router.Count(), nil
	}
	n, err := sess.router.Load(sess.cfg.Split.Direct, sess.cfg.Split.DirectFile)
	if err != nil {
		return 0, err
	}
	m.log.Info("split list reloaded", "cidrs", n)
	return n, nil
}

func (m *Manager) startSession(prof profiles.Profile, cfg *config.Config) (*activeSession, error) {
	p := pool.New(cfg.SSH, m.log)
	if err := p.Start(); err != nil {
		return nil, fmt.Errorf("pool start: %w", err)
	}
	if !p.WaitHealthy(45 * time.Second) {
		p.Stop()
		return nil, fmt.Errorf("no healthy SSH tunnel to %s after 45s", cfg.SSH.Host)
	}

	router := split.New(m.log)
	if _, err := router.Load(cfg.Split.Direct, cfg.Split.DirectFile); err != nil {
		p.Stop()
		return nil, fmt.Errorf("split list load: %w", err)
	}
	poolDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return p.DialContext(ctx, network, address)
	}
	routeDial := &split.Dialer{Pool: poolDial, Router: router, DNSAddr: cfg.DNS.Listen, Log: m.log}
	routeDialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
		return routeDial.Dial(ctx, network, address)
	}

	ds := &dns.Server{
		Addr:      cfg.DNS.Listen,
		Upstreams: cfg.DNS.Upstreams,
		Dial:      poolDial,
		CacheSize: cfg.DNS.CacheSize,
		Log:       m.log,
	}
	if err := ds.Start(); err != nil {
		p.Stop()
		return nil, fmt.Errorf("DNS start (%s): %w", cfg.DNS.Listen, err)
	}

	s5 := &socks5.Server{
		Addr:             cfg.SOCKS5.Listen,
		Dial:             routeDialFn,
		Log:              m.log,
		MaxConns:         cfg.SOCKS5.MaxConns,
		RelayIdleTimeout: time.Duration(cfg.SOCKS5.RelayIdleTimeoutSeconds) * time.Second,
	}
	if err := s5.Start(); err != nil {
		ds.Stop()
		p.Stop()
		return nil, fmt.Errorf("SOCKS5 start (%s): %w", cfg.SOCKS5.Listen, err)
	}

	hp := &httpproxy.Server{
		Addr:             cfg.HTTP.Listen,
		Dial:             routeDialFn,
		Log:              m.log,
		MaxConns:         cfg.HTTP.MaxConns,
		RelayIdleTimeout: time.Duration(cfg.HTTP.RelayIdleTimeoutSeconds) * time.Second,
	}
	if err := hp.Start(); err != nil {
		s5.Stop()
		ds.Stop()
		p.Stop()
		return nil, fmt.Errorf("HTTP proxy start (%s): %w", cfg.HTTP.Listen, err)
	}

	sess := &activeSession{
		profile:   prof,
		cfg:       cfg,
		startedAt: time.Now(),
		pool:      p,
		dns:       ds,
		socks5:    s5,
		http:      hp,
		router:    router,
	}
	if cfg.Tun.Enabled {
		tm, err := tunmode.Start(cfg, p, ds, router, m.log)
		if err != nil {
			hp.Stop()
			s5.Stop()
			ds.Stop()
			p.Stop()
			return nil, fmt.Errorf("TUN mode start: %w", err)
		}
		sess.tunMode = tm
	} else {
		watchCtx, watchCancel := context.WithCancel(context.Background())
		sess.watchCancel = watchCancel
		hop, _ := cfg.SSH.FirstHop()
		go tun.WatchNetworkChanges(watchCtx, 2*time.Second, hop, false, func(gw net.IP, dev string, _ bool) {
			m.log.Info("network change detected (proxy mode)", "gateway", gw.String(), "dev", dev)
			p.Nudge()
		})
	}
	return sess, nil
}

func (m *Manager) stopSessionLocked() {
	s := m.session
	if s == nil {
		return
	}
	m.session = nil
	if s.watchCancel != nil {
		s.watchCancel()
	}
	if s.tunMode != nil {
		s.tunMode.Stop()
	}
	s.http.Stop()
	s.socks5.Stop()
	s.dns.Stop()
	s.pool.Stop()
}

// Status returns a full point-in-time StatusSnapshot.
func (m *Manager) Status() StatusSnapshot {
	m.mu.Lock()
	state := m.state
	lastErr := m.lastError
	sess := m.session
	connecting := m.connecting
	m.mu.Unlock()

	m.rateMu.Lock()
	txRate := m.txRate
	rxRate := m.rxRate
	m.rateMu.Unlock()

	tx, rx := m.rawByteTotals()
	snap := StatusSnapshot{
		State:         state,
		ActiveProfile: m.store.Active(),
		TXBytes:       tx,
		RXBytes:       rx,
		TXBytesPerSec: txRate,
		RXBytesPerSec: rxRate,
		LastError:     lastErr,
	}
	if sess == nil {
		// While connecting, report the profile being connected, not the
		// store's default (which only moves once the connect succeeds).
		if state == "connecting" && connecting != "" {
			snap.ActiveProfile = connecting
		}
		return snap
	}
	snap.ActiveProfile = sess.profile.Name
	snap.Host = sess.cfg.SSH.Host
	snap.Port = sess.cfg.SSH.Port
	snap.User = sess.cfg.SSH.User
	snap.Mode = modeLabel(sess.cfg.Tun.Enabled)
	snap.KillSwitch = sess.cfg.Tun.Enabled && sess.cfg.Tun.KillSwitch
	snap.Engine = sess.cfg.SSH.EngineOrDefault()
	snap.StartedAt = sess.startedAt.UTC().Format(time.RFC3339)
	snap.UptimeSeconds = int64(time.Since(sess.startedAt).Seconds())
	snap.SOCKS5Listen = sess.cfg.SOCKS5.Listen
	snap.HTTPListen = sess.cfg.HTTP.Listen
	snap.DNSListen = sess.cfg.DNS.Listen
	snap.Disconnects = sess.pool.Disconnects()
	snap.HealthyTunnels = sess.pool.HealthyCount()
	snap.TotalTunnels = sess.cfg.SSH.PoolSize
	snap.Tunnels = sess.pool.Snapshot()
	snap.SplitCIDRs = sess.router.Count()

	ds := sess.dns.Stats()
	snap.DNSQueries = ds.Queries
	snap.DNSCacheHits = ds.CacheHits
	snap.DNSOutstanding = ds.Outstanding
	if sess.tunMode != nil {
		active, _, _ := sess.tunMode.Stats()
		snap.ActiveTUNConns = active
	}
	return snap
}

func modeLabel(tunEnabled bool) string {
	if tunEnabled {
		return "tun"
	}
	return "proxy"
}

// Server serves the JSON-over-HTTP control API over a Unix domain socket.
type Server struct {
	sockPath string
	mgr      *Manager
	ln       net.Listener
	httpSrv  *http.Server
}

// NewServer constructs a control API Server.
func NewServer(sockPath string, mgr *Manager) *Server {
	if sockPath == "" {
		sockPath = DefaultSocketPath()
	}
	s := &Server{sockPath: sockPath, mgr: mgr}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/logs", s.handleLogs)
	mux.HandleFunc("/v1/vps", s.handleVPS)
	mux.HandleFunc("/v1/vps/test", s.handleVPSTest)
	mux.HandleFunc("/v1/vps/gen-key", s.handleVPSGenKey)
	mux.HandleFunc("/v1/vps/ssh-only", s.handleVPSSSHOnly)
	mux.HandleFunc("/v1/vps/engine", s.handleVPSEngine)
	mux.HandleFunc("/v1/connect", s.handleConnect)
	mux.HandleFunc("/v1/switch", s.handleConnect)
	mux.HandleFunc("/v1/disconnect", s.handleDisconnect)
	mux.HandleFunc("/v1/reload-split", s.handleReloadSplit)
	mux.HandleFunc("/v1/cleanup", s.handleCleanup)
	s.httpSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return s
}

// Start binds the Unix socket and starts serving requests in the background.
func (s *Server) Start() error {
	if dir := filepath.Dir(s.sockPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	// Remove a stale socket if no live server answers it. Dial
	// first rather than stat: on Windows os.Stat can fail on an
	// AF_UNIX socket file, which would leave a stale one in place.
	if c, derr := net.DialTimeout("unix", s.sockPath, 300*time.Millisecond); derr == nil {
		c.Close()
		return fmt.Errorf("control socket %s is already active", s.sockPath)
	}
	_ = os.Remove(s.sockPath)
	ln, err := net.Listen("unix", s.sockPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(s.sockPath, 0o660)
	s.ln = ln
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.mgr.log.Warn("control server stopped", "err", err)
		}
	}()
	s.mgr.log.Info("control socket listening", "path", s.sockPath)
	return nil
}

// Stop shuts down the HTTP server and removes the socket file.
func (s *Server) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.httpSrv.Shutdown(ctx)
	if s.ln != nil {
		_ = s.ln.Close()
	}
	_ = os.Remove(s.sockPath)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.mgr.Status())
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	lines := s.mgr.log.Recent(100)
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines})
}

func (s *Server) handleVPS(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, active := s.mgr.store.List()
		writeJSON(w, http.StatusOK, map[string]any{"active": active, "profiles": list})
	case http.MethodPost:
		var p profiles.Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := s.mgr.UpsertProfile(p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profile": p.Defaults()})
	case http.MethodDelete:
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing name query param"})
			return
		}
		if err := s.mgr.RemoveProfile(name); err != nil {
			code := http.StatusNotFound
			if !strings.Contains(err.Error(), "not found") {
				code = http.StatusConflict
			}
			writeJSON(w, code, map[string]string{"error": err.Error()})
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
	p, ok := s.mgr.store.Get(req.Name)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("profile %q not found", req.Name)})
		return
	}
	res := profiles.TestConnectivity(r.Context(), p)
	if res.Reachable {
		_ = s.mgr.store.UpdateRTT(p.Name, res.TCPRTTMs)
	}
	writeJSON(w, http.StatusOK, res)
}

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
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.mgr.SetSSHOnly(strings.TrimSpace(req.Name), req.SSHOnly); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleVPSEngine(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Name   string `json:"name"`
		Engine string `json:"engine"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.mgr.SetEngine(strings.TrimSpace(req.Name), strings.TrimSpace(req.Engine)); err != nil {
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
	_ = json.NewDecoder(r.Body).Decode(&req)
	if err := s.mgr.Connect(req.Profile, req.Mode); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.mgr.Status())
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	s.mgr.Disconnect()
	writeJSON(w, http.StatusOK, s.mgr.Status())
}

func (s *Server) handleReloadSplit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	n, err := s.mgr.ReloadSplit()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cidrs": n})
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
	priv, pub, err := profiles.GenerateKey(req.Name)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"key_file": priv, "pub_key": pub})
}

func (s *Server) handleCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if err := s.mgr.Cleanup(); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
