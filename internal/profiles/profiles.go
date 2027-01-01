// Package profiles manages a multi-VPS profile store so users can add,
// test, list, remove, and switch SSH VPN endpoints without editing JSON
// files by hand.
package profiles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/config"
)

// Profile describes one saved VPS endpoint and its preferred VPN settings.
type Profile struct {
	Name         string   `json:"name"`
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	User         string   `json:"user"`
	KeyFile      string   `json:"key_file"`
	PoolSize     int      `json:"pool_size,omitempty"`
	Mode         string   `json:"mode,omitempty"` // "proxy" (default) or "tun"
	TunInterface string   `json:"tun_interface,omitempty"`
	KillSwitch   bool     `json:"kill_switch,omitempty"`
	UDPRelay     bool     `json:"udp_relay,omitempty"`
	SplitFile    string   `json:"split_file,omitempty"`
	SplitCIDRs   []string `json:"split_cidrs,omitempty"`
	Notes        string   `json:"notes,omitempty"`
	LastRTTMs    int64    `json:"last_rtt_ms,omitempty"`
	LastTested   string   `json:"last_tested,omitempty"`
	// SSHOnly marks a VPS used for the SSH terminal and file transfer
	// only ("Use as VPN" off). The daemon never connects it as a VPN
	// or proxy; `sshvpn ssh`, put/get and the Files views work as
	// before. False (the zero value) keeps profiles saved before this
	// field existed as VPN profiles.
	SSHOnly bool `json:"ssh_only,omitempty"`
	// Engine is the tunnel pool's SSH engine for this VPS: "" or
	// "openssh" (the ssh binary) or "native" (built-in client). It
	// overrides Base's ssh.engine when set.
	Engine string `json:"engine,omitempty"`
	// Base is the full runtime config this profile was imported from
	// (a legacy config.json via ImportLegacyConfig). ToConfig starts
	// from a clone of Base so non-default tunables — DNS upstreams,
	// listen addresses, probe address, keepalives, max_conns, TUN
	// interface/address/MTU — survive the profile round-trip instead
	// of being silently reset to defaults. Profiles created by
	// `vps add` have no Base and use the defaults. Only the
	// endpoint/mode/split fields above override Base.
	Base *config.Config `json:"base,omitempty"`
}

// Defaults fills in omitted fields on a Profile without mutating the receiver.
func (p Profile) Defaults() Profile {
	if p.Port <= 0 {
		p.Port = 22
	}
	if p.User == "" {
		p.User = "root"
	}
	if p.PoolSize <= 0 {
		p.PoolSize = 2
	}
	if p.PoolSize > 4 {
		p.PoolSize = 4
	}
	if p.Mode != "tun" {
		p.Mode = "proxy"
	}
	return p
}

// SSHOnlyLabel is how an SSH-only profile is shown in place of its mode.
const SSHOnlyLabel = "SSH and files only"

// ModeLabel is the profile's mode for display: "proxy", "tun" or, for an
// SSH-only profile, "ssh-only".
func (p Profile) ModeLabel() string {
	if p.SSHOnly {
		return "ssh-only"
	}
	return p.Defaults().Mode
}

// VPNRefusal explains why the profile cannot be connected as a VPN, or
// returns "" when it can.
func (p Profile) VPNRefusal() string {
	if !p.SSHOnly {
		return ""
	}
	return fmt.Sprintf("%s is set to %s; turn on Use as VPN for it to connect (sshvpn vps ssh-only %s off)", p.Name, SSHOnlyLabel, p.Name)
}

// ToConfig builds a complete runtime *config.Config from a VPS Profile.
// modeOverride ("proxy" or "tun") overrides p.Mode when non-empty.
// When the profile carries a Base config (imported from a legacy
// config.json), ToConfig clones it and overrides only the
// endpoint/mode/split fields, so the user's tunables survive; without
// a Base it builds the standard defaults.
func (p Profile) ToConfig(modeOverride string) *config.Config {
	p = p.Defaults()
	mode := p.Mode
	if modeOverride == "proxy" || modeOverride == "tun" {
		mode = modeOverride
	}
	var cfg *config.Config
	if p.Base != nil {
		cfg = cloneConfig(p.Base)
	} else {
		blockIPv6 := true
		cfg = &config.Config{
			SSH: config.SSHConfig{
				ServerAliveInterval:   10,
				ServerAliveCountMax:   3,
				ProbeAddr:             config.DefaultProbeAddr,
				StrictHostKeyChecking: "accept-new",
			},
			SOCKS5: config.ListenConfig{Listen: "127.0.0.1:1080"},
			HTTP:   config.ListenConfig{Listen: "127.0.0.1:8080"},
			DNS: config.DNSConfig{
				Listen:    "127.0.0.1:53",
				Upstreams: []string{"1.1.1.1:53", "8.8.8.8:53"},
				CacheSize: 1024,
			},
			Tun: config.TunConfig{
				Interface: tunIfaceOrDefault(p.TunInterface),
				Address:   "10.8.0.1/24",
				MTU:       1500,
				BlockIPv6: &blockIPv6,
			},
			UDP: config.UDPConfig{
				UdpgwAddr: "127.0.0.1:7300",
			},
			LogLevel: "info",
		}
	}
	cfg.Profile = p.Name
	cfg.SSH.Host = p.Host
	cfg.SSH.Port = p.Port
	cfg.SSH.User = p.User
	cfg.SSH.KeyFile = p.KeyFile
	cfg.SSH.PoolSize = p.PoolSize
	if p.Engine != "" {
		cfg.SSH.Engine = p.Engine
	}
	cfg.Tun.Enabled = mode == "tun"
	cfg.Tun.KillSwitch = p.KillSwitch || mode == "tun"
	cfg.Split.Direct = append([]string(nil), p.SplitCIDRs...)
	cfg.Split.DirectFile = p.SplitFile
	cfg.UDP.Relay = p.UDPRelay
	cfg.PIDFile = config.DefaultPIDFile(p.Name)
	return cfg
}

// cloneConfig deep-copies a config so ToConfig callers can mutate the
// result without aliasing the stored profile's Base (slices and the
// BlockIPv6 pointer are copied, not shared).
func cloneConfig(c *config.Config) *config.Config {
	out := *c
	out.DNS.Upstreams = append([]string(nil), c.DNS.Upstreams...)
	out.Split.Direct = append([]string(nil), c.Split.Direct...)
	if c.Tun.BlockIPv6 != nil {
		v := *c.Tun.BlockIPv6
		out.Tun.BlockIPv6 = &v
	}
	if c.Tun.ManageDNS != nil {
		v := *c.Tun.ManageDNS
		out.Tun.ManageDNS = &v
	}
	if c.Tun.AllowInterfaces != nil {
		out.Tun.AllowInterfaces = append([]string{}, c.Tun.AllowInterfaces...)
	}
	return &out
}

func tunIfaceOrDefault(iface string) string {
	if strings.TrimSpace(iface) != "" {
		return strings.TrimSpace(iface)
	}
	return "tun0"
}

type fileData struct {
	Active   string    `json:"active"`
	Profiles []Profile `json:"profiles"`
}

// DefaultPath returns the default profiles.json location:
//   - $SSHVPN_PROFILES when set
//   - /etc/sshvpn/profiles.json when running as root
//   - ~/.config/sshvpn/profiles.json otherwise
func DefaultPath() string {
	if env := strings.TrimSpace(os.Getenv("SSHVPN_PROFILES")); env != "" {
		return env
	}
	if os.Geteuid() == 0 {
		return "/etc/sshvpn/profiles.json"
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "sshvpn", "profiles.json")
	}
	return "profiles.json"
}

// Store provides thread-safe CRUD persistence over a profiles.json file.
// Several processes share the file (the daemon, the GUI, the CLI), so
// each call first re-reads it when it changed since this store last
// read or wrote it.
type Store struct {
	mu    sync.Mutex
	path  string
	data  fileData
	stamp fileStamp
}

// fileStamp identifies one version of the profiles file.
type fileStamp struct {
	ok   bool
	mod  time.Time
	size int64
}

func statStamp(path string) fileStamp {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{ok: true, mod: fi.ModTime(), size: fi.Size()}
}

func (a fileStamp) same(b fileStamp) bool {
	return a.ok == b.ok && a.mod.Equal(b.mod) && a.size == b.size
}

// refreshLocked re-reads the file when another process changed it. A
// missing file, or one that can't be read or parsed, keeps the data in
// memory.
func (s *Store) refreshLocked() {
	st := statStamp(s.path)
	if !st.ok || st.same(s.stamp) {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var d fileData
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &d); err != nil {
			return
		}
	}
	s.data = d
	s.stamp = st
}

// Open loads the profile store at path (creating an empty store in memory
// if the file does not exist yet).
func Open(path string) (*Store, error) {
	if path == "" {
		path = DefaultPath()
	}
	s := &Store{path: path, stamp: statStamp(path)}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		return nil, fmt.Errorf("parse profiles %s: %w", path, err)
	}
	return s, nil
}

// ImportLegacyConfig imports a legacy config.json into an empty store so
// existing users immediately see their configured VPS in the UI.
func (s *Store) ImportLegacyConfig(cfgPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	if len(s.data.Profiles) > 0 {
		return nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	name := cfg.Profile
	if name == "" {
		name = "default"
	}
	mode := "proxy"
	if cfg.Tun.Enabled {
		mode = "tun"
	}
	s.data.Profiles = append(s.data.Profiles, Profile{
		Name:       name,
		Host:       cfg.SSH.Host,
		Port:       cfg.SSH.Port,
		User:       cfg.SSH.User,
		KeyFile:    cfg.SSH.KeyFile,
		PoolSize:   cfg.SSH.PoolSize,
		Mode:       mode,
		KillSwitch: cfg.Tun.KillSwitch,
		UDPRelay:   cfg.UDP.Relay,
		SplitFile:  cfg.Split.DirectFile,
		SplitCIDRs: cfg.Split.Direct,
		// Keep the whole loaded config as Base so ToConfig preserves
		// its tunables (upstreams, listeners, probe, keepalives...).
		Base: cfg,
	})
	s.data.Active = name
	return s.saveLocked()
}

// Path returns the backing file path.
func (s *Store) Path() string { return s.path }

// List returns all saved profiles sorted by name, plus the active profile name.
func (s *Store) List() ([]Profile, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	out := make([]Profile, len(s.data.Profiles))
	for i, p := range s.data.Profiles {
		out[i] = p.Defaults()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, s.data.Active
}

// Get returns a profile by name.
func (s *Store) Get(name string) (Profile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	for _, p := range s.data.Profiles {
		if p.Name == name {
			return p.Defaults(), true
		}
	}
	return Profile{}, false
}

// Active returns the currently selected profile name.
func (s *Store) Active() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	return s.data.Active
}

// SetActive updates the default/active profile name.
func (s *Store) SetActive(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	found := false
	for _, p := range s.data.Profiles {
		if p.Name == name {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("profile %q not found", name)
	}
	s.data.Active = name
	return s.saveLocked()
}

// Upsert validates and adds or updates a VPS profile.
func (s *Store) Upsert(p Profile) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Host = strings.TrimSpace(p.Host)
	p.KeyFile = strings.TrimSpace(p.KeyFile)
	if p.Name == "" {
		return fmt.Errorf("profile name is required")
	}
	if p.Host == "" {
		return fmt.Errorf("ssh host is required")
	}
	if p.KeyFile == "" {
		return fmt.Errorf("ssh key_file is required")
	}
	if !config.ValidEngine(p.Engine) {
		return fmt.Errorf("engine must be %q or %q, got %q", config.EngineOpenSSH, config.EngineNative, p.Engine)
	}
	if p.Engine == config.DefaultEngine() {
		p.Engine = ""
	}
	p = p.Defaults()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	updated := false
	for i := range s.data.Profiles {
		if s.data.Profiles[i].Name == p.Name {
			s.data.Profiles[i] = p
			updated = true
			break
		}
	}
	if !updated {
		s.data.Profiles = append(s.data.Profiles, p)
	}
	if s.data.Active == "" {
		s.data.Active = p.Name
	}
	return s.saveLocked()
}

// Remove deletes a profile by name.
func (s *Store) Remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	idx := -1
	for i, p := range s.data.Profiles {
		if p.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("profile %q not found", name)
	}
	s.data.Profiles = append(s.data.Profiles[:idx], s.data.Profiles[idx+1:]...)
	if s.data.Active == name {
		s.data.Active = ""
		if len(s.data.Profiles) > 0 {
			s.data.Active = s.data.Profiles[0].Name
		}
	}
	return s.saveLocked()
}

// SetSSHOnly turns SSH-only on or off for a saved profile, keeping every
// other field (unlike Upsert, which replaces the whole profile).
func (s *Store) SetSSHOnly(name string, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	for i := range s.data.Profiles {
		if s.data.Profiles[i].Name == name {
			s.data.Profiles[i].SSHOnly = on
			return s.saveLocked()
		}
	}
	return fmt.Errorf("profile %q not found", name)
}

// SetEngine sets the tunnel pool's SSH engine ("openssh" or "native")
// for a saved profile, keeping every other field.
func (s *Store) SetEngine(name, engine string) error {
	if engine == "" || !config.ValidEngine(engine) {
		return fmt.Errorf("engine must be %q or %q, got %q", config.EngineOpenSSH, config.EngineNative, engine)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	for i := range s.data.Profiles {
		if s.data.Profiles[i].Name == name {
			s.data.Profiles[i].Engine = engine
			// An explicit choice wins over an engine carried in the
			// imported Base config; otherwise storing the default as
			// unset would let Base's value come back in ToConfig.
			if b := s.data.Profiles[i].Base; b != nil && b.SSH.Engine != "" {
				nb := *b
				nb.SSH.Engine = ""
				s.data.Profiles[i].Base = &nb
			}
			if engine == config.DefaultEngine() {
				// The default: store it as unset, so the profile
				// reads the same as one saved before engines existed.
				s.data.Profiles[i].Engine = ""
			}
			return s.saveLocked()
		}
	}
	return fmt.Errorf("profile %q not found", name)
}

// UpdateRTT stores the most recent probe latency on a profile.
func (s *Store) UpdateRTT(name string, rttMs int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	for i := range s.data.Profiles {
		if s.data.Profiles[i].Name == name {
			s.data.Profiles[i].LastRTTMs = rttMs
			s.data.Profiles[i].LastTested = time.Now().UTC().Format(time.RFC3339)
			return s.saveLocked()
		}
	}
	return fmt.Errorf("profile %q not found", name)
}

func (s *Store) saveLocked() error {
	if dir := filepath.Dir(s.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	buf, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	buf = append(buf, '\n')
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, buf, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	s.stamp = statStamp(s.path)
	return nil
}

// GenerateKey creates a dedicated ed25519 SSH keypair for profileName under
// ~/.ssh/sshvpn_<name> (or /root/.ssh/sshvpn_<name>) and returns the private
// key path and public key contents. If the key already exists, it is reused.
func GenerateKey(profileName string) (privPath, pubKey string, err error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "/root"
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return "", "", err
	}
	safe := config.SanitizeProfile(profileName)
	privPath = filepath.Join(sshDir, "sshvpn_"+safe)
	pubPath := privPath + ".pub"

	if _, statErr := os.Stat(privPath); errors.Is(statErr, os.ErrNotExist) {
		cmd := exec.Command("ssh-keygen", "-t", "ed25519", "-f", privPath, "-N", "", "-C", "sshvpn-"+safe)
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			return "", "", fmt.Errorf("ssh-keygen: %w: %s", runErr, strings.TrimSpace(string(out)))
		}
	}
	pubBytes, err := os.ReadFile(pubPath)
	if err != nil {
		return privPath, "", fmt.Errorf("read public key: %w", err)
	}
	return privPath, strings.TrimSpace(string(pubBytes)), nil
}

// TestResult reports the outcome of testing a VPS profile.
type TestResult struct {
	Name       string `json:"name"`
	Reachable  bool   `json:"reachable"`
	SSHAuthOK  bool   `json:"ssh_auth_ok"`
	TCPRTTMs   int64  `json:"tcp_rtt_ms"`
	TotalRTTMs int64  `json:"total_rtt_ms"`
	Error      string `json:"error,omitempty"`
}

// TestConnectivity checks TCP reachability and batch SSH authentication
// against a VPS profile, returning measured latency.
func TestConnectivity(ctx context.Context, p Profile) TestResult {
	p = p.Defaults()
	res := TestResult{Name: p.Name}

	addr := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	t0 := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Error = fmt.Sprintf("tcp dial %s: %v", addr, err)
		return res
	}
	res.TCPRTTMs = time.Since(t0).Milliseconds()
	if res.TCPRTTMs < 1 {
		res.TCPRTTMs = 1
	}
	conn.Close()
	res.Reachable = true

	t1 := time.Now()
	sshCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(sshCtx, "ssh",
		"-F", os.DevNull,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=8",
		"-i", p.KeyFile,
		"-p", strconv.Itoa(p.Port),
		fmt.Sprintf("%s@%s", p.User, p.Host),
		"echo OK",
	)
	out, err := cmd.CombinedOutput()
	res.TotalRTTMs = time.Since(t1).Milliseconds()
	if err != nil {
		res.Error = fmt.Sprintf("ssh auth failed: %s", strings.TrimSpace(string(out)))
		return res
	}
	if strings.Contains(string(out), "OK") {
		res.SSHAuthOK = true
	} else {
		res.Error = fmt.Sprintf("unexpected ssh output: %s", strings.TrimSpace(string(out)))
	}
	return res
}
