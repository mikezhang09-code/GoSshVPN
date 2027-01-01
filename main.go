// Command sshvpn is a Linux SSH VPN client: it keeps a pool of OpenSSH
// -D tunnels to a remote host and serves a local SOCKS5 proxy, an HTTP
// proxy and a DNS-over-TCP service on top of them. With "tun" enabled in
// the config it also runs TUN full-VPN mode: a TUN interface becomes the
// default route (policy routing + nft mark), split-tunnel direct CIDRs
// bypass the tunnel, and an nft kill switch drops anything that would
// otherwise leak out the normal interface.
//
// Usage:
//
//	sshvpn up [-c config.json]       start all services (foreground)
//	sshvpn down [-c config.json]     stop a running instance
//	sshvpn status [-c config.json]   show whether an instance is running
//	sshvpn cleanup [-c config.json]  remove stale TUN/nft artefacts
//	sshvpn put <name> <local...> <remote-dir>  upload files over SFTP
//	sshvpn get <name> <remote...> <local-dir>  download files over SFTP
//	sshvpn version                   print the version
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/control"
	"sshvpn/internal/dns"
	"sshvpn/internal/httpproxy"
	"sshvpn/internal/killswitch"
	"sshvpn/internal/log"
	"sshvpn/internal/pool"
	"sshvpn/internal/proc"
	"sshvpn/internal/runstate"
	"sshvpn/internal/socks5"
	"sshvpn/internal/split"
	"sshvpn/internal/tun"
	"sshvpn/internal/tunmode"
)

const version = "0.23.0-jump-host"

func main() {
	if len(os.Args) < 2 {
		if launchedFromExplorer() {
			doubleClickStart()
			return
		}
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "ui", "tui":
		cmdUI(os.Args[2:])
	case "gui", "web":
		cmdGUI(os.Args[2:])
	case "start":
		cmdStart(os.Args[2:])
	case "stop":
		cmdStop(os.Args[2:])
	case "autostart":
		cmdAutostart(os.Args[2:])
	case "daemon":
		cmdDaemon(os.Args[2:])
	case "vps":
		cmdVPS(os.Args[2:])
	case "connect", "switch":
		cmdConnect(os.Args[2:])
	case "ssh", "shell":
		cmdSSH(os.Args[2:])
	case "put":
		cmdPut(os.Args[2:])
	case "get":
		cmdGet(os.Args[2:])
	case "disconnect":
		cmdDisconnect(os.Args[2:])
	case "logs":
		cmdLogs(os.Args[2:])
	case "up":
		cmdUp(os.Args[2:])
	case "down":
		cmdDown(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "cleanup":
		cmdCleanup(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println("sshvpn", version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage: sshvpn <command> [options]

Interactive & Multi-VPS Commands:
  ui                                   launch interactive terminal UI
  gui [--listen 127.0.0.1:18080]       launch local web GUI (app window)
  daemon [--socket ...] [--profiles .] run persistent multi-VPS control daemon
  vps <list|add|rm|test|pubkey>        manage saved VPS endpoints
  vps ssh-only <name> on|off           SSH and files only: never connect this VPS as a VPN
  vps engine <name> openssh|native     SSH engine for the VPS's tunnels and file transfer
  vps export <file> [name...]          save VPS profiles, keys and host keys to an encrypted file
  vps import <file> [name...]          restore them (--list shows the file, --replace overwrites)
  connect <name> [--mode proxy|tun]    connect (or hot-switch) to a VPS via daemon
  switch <name> [--mode proxy|tun]     alias for connect
  ssh <name> [-- <command...>]         open an interactive shell on a VPS (or run one command)
  shell <name> [-- <command...>]       alias for ssh
  put <name> <local...> <remote-dir>   upload files/folders over SFTP
  get <name> <remote...> <local-dir>   download files/folders over SFTP
  disconnect                           disconnect active daemon session
  logs [-n 50]                         show recent daemon logs

Windows Background Commands:
  start [--no-gui]                     run the daemon and web GUI in the background
  stop                                 stop them (disconnects first)
  autostart on|off|status              run "sshvpn start" at logon

Legacy Single-Config Commands:
  up [-c config.json]                  start all services (foreground)
  down [-c config.json]                stop a running instance
  status [-c config.json] [--json]     show the daemon's VPN state (connected profile)
                                       and any legacy "up" instance
  cleanup [-c config.json]             remove stale TUN/nft artefacts
  version                              print the version`)
}

func configFlag(args []string) (string, error) {
	fs := flag.NewFlagSet("sshvpn", flag.ContinueOnError)
	c := fs.String("c", "config.json", "path to config file")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	return *c, nil
}

func cmdUp(args []string) {
	cfgPath, err := configFlag(args)
	if err != nil {
		os.Exit(2)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	if pid, alive := readPID(cfg.PIDFile); alive {
		fmt.Fprintf(os.Stderr, "sshvpn already running (pid %d)\n", pid)
		os.Exit(1)
	}
	// The run ID identifies this `up` invocation (Sprint D, D3):
	// it is logged here, published to the run-state file below for
	// `status`, and never reused by another run.
	runID := runstate.NewRunID()
	logger := log.New(log.ParseLevel(cfg.LogLevel))
	logger.Info("sshvpn starting", "version", version, "profile", cfg.Profile, "ssh_host", cfg.SSH.Host, "tun", cfg.Tun.Enabled, "run_id", runID)
	// A proxy bound to a non-loopback address is reachable from the
	// local network, not just this machine: warn for each one so a
	// typo in a listen address does not silently expose the tunnel.
	for _, w := range cfg.NonLoopbackListens() {
		logger.Warn("listening on non-loopback address", "service", w.Service, "addr", w.Addr)
	}

	if cfg.Tun.Enabled {
		if err := tun.CheckSupported(); err != nil {
			logger.Error("TUN mode unavailable", "err", err)
			os.Exit(1)
		}
	}
	p := pool.New(cfg.SSH, logger)
	if err := p.Start(); err != nil {
		logger.Error("pool start failed", "err", err)
		os.Exit(1)
	}
	if !p.WaitHealthy(45 * time.Second) {
		logger.Error("no healthy SSH tunnel after 45s", "host", cfg.SSH.Host)
		p.Stop()
		os.Exit(1)
	}
	logger.Info("tunnel pool healthy", "healthy", p.HealthyCount(), "total", cfg.SSH.PoolSize)

	// Split-tunnel direct list (shared by the dial path and TUN mode).
	router := split.New(logger)
	if _, err := router.Load(cfg.Split.Direct, cfg.Split.DirectFile); err != nil {
		logger.Error("split list load failed", "err", err)
		p.Stop()
		os.Exit(1)
	}
	poolDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return p.DialContext(ctx, network, address)
	}
	// Proxy dial path: direct for listed destinations, pool otherwise.
	// DNS always goes through the pool (no leak).
	routeDial := &split.Dialer{Pool: poolDial, Router: router, DNSAddr: cfg.DNS.Listen, Log: logger}
	routeDialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
		return routeDial.Dial(ctx, network, address)
	}

	ds := &dns.Server{Addr: cfg.DNS.Listen, Upstreams: cfg.DNS.Upstreams, Dial: poolDial, CacheSize: cfg.DNS.CacheSize, Log: logger}
	if err := ds.Start(); err != nil {
		logger.Error("DNS start failed", "err", err)
		p.Stop()
		os.Exit(1)
	}
	s5 := &socks5.Server{Addr: cfg.SOCKS5.Listen, Dial: routeDialFn, Log: logger,
		MaxConns: cfg.SOCKS5.MaxConns, RelayIdleTimeout: time.Duration(cfg.SOCKS5.RelayIdleTimeoutSeconds) * time.Second}
	if err := s5.Start(); err != nil {
		logger.Error("SOCKS5 start failed", "err", err)
		ds.Stop()
		p.Stop()
		os.Exit(1)
	}
	hp := &httpproxy.Server{Addr: cfg.HTTP.Listen, Dial: routeDialFn, Log: logger,
		MaxConns: cfg.HTTP.MaxConns, RelayIdleTimeout: time.Duration(cfg.HTTP.RelayIdleTimeoutSeconds) * time.Second}
	if err := hp.Start(); err != nil {
		logger.Error("HTTP proxy start failed", "err", err)
		s5.Stop()
		ds.Stop()
		p.Stop()
		os.Exit(1)
	}

	var tm *tunmode.Mode
	if cfg.Tun.Enabled {
		tm, err = tunmode.Start(cfg, p, ds, router, logger)
		if err != nil {
			logger.Error("TUN mode start failed", "err", err)
			hp.Stop()
			s5.Stop()
			ds.Stop()
			p.Stop()
			os.Exit(1)
		}
	} else {
		// Proxy-only mode still watches for network changes: the
		// routes matter less here, but a gateway switch still
		// breaks every ssh dial, so nudge the pool to retry at
		// once (Phase 3, Item 3) instead of waiting out backoff.
		watchCtx, watchCancel := context.WithCancel(context.Background())
		defer watchCancel()
		hop, _ := cfg.SSH.FirstHop()
		go tun.WatchNetworkChanges(watchCtx, 2*time.Second, hop, false, func(gw net.IP, dev string, _ bool) {
			logger.Info("network change detected (proxy mode)", "gateway", gw.String(), "dev", dev)
			p.Nudge()
		})
	}
	if err := writePID(cfg.PIDFile, os.Getpid()); err != nil {
		logger.Error("write pidfile failed", "err", err)
		if tm != nil {
			tm.Stop()
		}
		hp.Stop()
		s5.Stop()
		ds.Stop()
		p.Stop()
		os.Exit(1)
	}
	// Publish the run identity for `status`: the run-state file
	// lives next to the pidfile and is refreshed by Watch below
	// whenever the pool's disconnect counter changes. A write
	// failure here is fatal like the pidfile failure above — the
	// file sits in the same directory, so if one write works the
	// other almost certainly does.
	runStatePath := runstate.Path(cfg.PIDFile)
	runState := runstate.State{RunID: runID, PID: os.Getpid()}
	if err := runstate.Write(runStatePath, runState); err != nil {
		logger.Error("write run state failed", "err", err)
		if tm != nil {
			tm.Stop()
		}
		hp.Stop()
		s5.Stop()
		ds.Stop()
		p.Stop()
		os.Exit(1)
	}
	stateCtx, stateCancel := context.WithCancel(context.Background())
	defer stateCancel()
	go runstate.Watch(stateCtx, runStatePath, runState, p.Disconnects)
	logger.Info("sshvpn up", "socks5", cfg.SOCKS5.Listen, "http", cfg.HTTP.Listen, "dns", cfg.DNS.Listen, "tun", cfg.Tun.Enabled)

	// SIGHUP reloads the split-tunnel direct list. In TUN mode the
	// kill switch is re-armed with the new list; in proxy-only mode
	// there is no kill switch or TUN device, so only the router is
	// reloaded — the dial path picks the new list up atomically
	// (Router swaps its tables under a write lock). Any other config
	// change needs a restart.
	go func() {
		hupCh := make(chan os.Signal, 2)
		signal.Notify(hupCh, syscall.SIGHUP)
		for range hupCh {
			logger.Info("SIGHUP received, reloading split list")
			var err error
			if tm != nil {
				err = tm.ReloadSplit()
			} else {
				_, err = router.Load(cfg.Split.Direct, cfg.Split.DirectFile)
				if err == nil {
					logger.Info("split list reloaded", "cidrs", router.Count())
				}
			}
			if err != nil {
				logger.Error("split reload failed", "err", err)
			}
		}
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	logger.Info("shutdown signal received", "signal", sig)
	if tm != nil {
		tm.Stop()
	}
	hp.Stop()
	s5.Stop()
	ds.Stop()
	p.Stop()
	_ = os.Remove(cfg.PIDFile)
	_ = os.Remove(runStatePath)
	logger.Info("sshvpn stopped")
}

func cmdDown(args []string) {
	cfgPath, err := configFlag(args)
	if err != nil {
		os.Exit(2)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	pid, alive := readPID(cfg.PIDFile)
	if !alive {
		if _, err := os.Stat(cfg.PIDFile); err == nil {
			_ = os.Remove(cfg.PIDFile)
			_ = os.Remove(runstate.Path(cfg.PIDFile))
			fmt.Println("removed stale pidfile; sshvpn not running")
			return
		}
		fmt.Println("sshvpn is not running")
		return
	}
	fmt.Printf("stopping sshvpn (pid %d)...\n", pid)
	stopProcess(pid)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, alive := readPID(cfg.PIDFile); !alive {
			fmt.Println("sshvpn stopped")
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, "timed out waiting for sshvpn to stop")
	os.Exit(1)
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("c", "config.json", "path to config file (legacy `up` instance)")
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	asJSON := fs.Bool("json", false, "output as JSON")
	_ = fs.Parse(args)
	cfgGiven := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "c" {
			cfgGiven = true
		}
	})

	// Daemon mode: ask the control socket.
	client := control.NewClient(*sockPath)
	daemonUp := client.Ping()
	var dst control.StatusSnapshot
	var dErr error
	if daemonUp {
		dst, dErr = client.Status()
	}

	// Legacy mode: pidfile of a foreground `sshvpn up -c config.json`.
	// The default config.json is only checked when it loads; an explicit
	// -c that fails to load is still an error.
	var cfg *config.Config
	pid, legacyUp := 0, false
	if c, err := config.Load(*cfgPath); err == nil {
		cfg = c
		pid, legacyUp = readPID(cfg.PIDFile)
	} else if cfgGiven {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}

	if *asJSON {
		out := map[string]any{
			"daemon": map[string]any{"running": daemonUp, "socket": *sockPath},
			"legacy": map[string]any{"running": legacyUp},
		}
		if daemonUp && dErr == nil {
			out["daemon"].(map[string]any)["status"] = dst
		}
		if legacyUp {
			out["legacy"].(map[string]any)["pid"] = pid
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}

	if daemonUp {
		if dErr != nil {
			fmt.Printf("sshvpn daemon is running (socket %s) but status failed: %v\n", *sockPath, dErr)
		} else {
			fmt.Print(formatDaemonStatus(*sockPath, dst))
		}
	}
	if legacyUp {
		st, ok := runstate.Read(runstate.Path(cfg.PIDFile))
		fmt.Print(formatStatus(cfg, pid, st, ok))
	}
	if !daemonUp && !legacyUp {
		fmt.Print(formatNotRunning(*sockPath, systemSocketHint(*sockPath)))
	}
}

// formatStatus renders the `status` output. The run_id and
// disconnects lines come from the run-state file the live instance
// maintains; when it is missing or unreadable (e.g. an older
// version is running) the fields print as (unknown) instead of
// being omitted, so the format stays stable and grep-able.
func formatStatus(cfg *config.Config, pid int, st runstate.State, ok bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "sshvpn is running (pid %d)\n", pid)
	if ok {
		fmt.Fprintf(&b, "  run_id: %s\n  disconnects: %d\n", st.RunID, st.Disconnects)
	} else {
		b.WriteString("  run_id: (unknown)\n  disconnects: (unknown)\n")
	}
	fmt.Fprintf(&b, "  profile: %s\n  ssh: %s@%s:%d (pool %d)\n  socks5: %s\n  http: %s\n  dns: %s\n  tun: %v (iface %s, kill_switch %v)\n",
		cfg.Profile, cfg.SSH.User, cfg.SSH.Host, cfg.SSH.Port, cfg.SSH.PoolSize,
		cfg.SOCKS5.Listen, cfg.HTTP.Listen, cfg.DNS.Listen,
		cfg.Tun.Enabled, cfg.Tun.Interface, cfg.Tun.KillSwitch)
	return b.String()
}

func cmdCleanup(args []string) {
	cfgPath, err := configFlag(args)
	if err != nil {
		os.Exit(2)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	if pid, alive := readPID(cfg.PIDFile); alive {
		fmt.Fprintf(os.Stderr, "sshvpn is running (pid %d); stop it first\n", pid)
		os.Exit(1)
	}
	// Never remove the nft table or restore routes under a live owner:
	// the pidfile may be stale/missing while the process still runs.
	// The state file records the owner pid for exactly this check.
	if tun.CheckSupported() != nil {
		_ = os.Remove(cfg.PIDFile)
		_ = os.Remove(runstate.Path(cfg.PIDFile))
		fmt.Println("nothing to clean up: this platform has no TUN mode")
		return
	}
	if alive, ownerPID := tun.StateOwnerAlive(cfg.Profile); alive {
		fmt.Fprintf(os.Stderr, "refusing cleanup: TUN run owned by live pid %d; stop sshvpn first\n", ownerPID)
		os.Exit(1)
	}
	tun.CleanupAll(cfg.Tun.Interface, cfg.Profile)
	killswitch.Disarm()
	_ = os.Remove(cfg.PIDFile)
	_ = os.Remove(runstate.Path(cfg.PIDFile))
	fmt.Println("stale TUN/nft artefacts removed")
}

// readPID returns the pid from a pidfile and whether that process is
// a live sshvpn instance. The pid is verified against
// /proc/<pid>/cmdline (proc.IsSSHVPNProcess), so a pidfile left by a
// crashed run cannot block `up` (or stop cleanup) once the pid has
// been reused by an unrelated process — and a zombie sshvpn, whose
// cmdline reads empty, does not count as alive either. The pid is
// still returned when it is not alive, so callers can report which
// pid the stale file named.
func readPID(path string) (int, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	if !proc.Alive(pid) || !proc.IsSSHVPNProcess(pid) {
		return pid, false
	}
	return pid, true
}

func writePID(path string, pid int) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(strconv.Itoa(pid)+"\n"), 0o644)
}
