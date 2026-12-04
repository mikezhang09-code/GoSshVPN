// Command sshvpn is a Linux SSH VPN client: it keeps a pool of OpenSSH
// -D tunnels to a remote host and serves a local SOCKS5 proxy, an HTTP
// proxy and a DNS-over-TCP service on top of them.
//
// Usage:
//
//	sshvpn up [-c config.json]      start all services (foreground)
//	sshvpn down [-c config.json]    stop a running instance
//	sshvpn status [-c config.json]  show whether an instance is running
//	sshvpn version                  print the version
package main

import (
	"context"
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
	"sshvpn/internal/dns"
	"sshvpn/internal/httpproxy"
	"sshvpn/internal/log"
	"sshvpn/internal/pool"
	"sshvpn/internal/socks5"
)

const version = "0.1.0-phase1"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "up":
		cmdUp(os.Args[2:])
	case "down":
		cmdDown(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println("sshvpn", version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: sshvpn <up|down|status|version> [-c config.json]")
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
	logger := log.New(log.ParseLevel(cfg.LogLevel))
	logger.Info("sshvpn starting", "version", version, "profile", cfg.Profile, "ssh_host", cfg.SSH.Host)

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

	dialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
		return p.DialContext(ctx, network, address)
	}

	s5 := &socks5.Server{Addr: cfg.SOCKS5.Listen, Dial: dialFn, Log: logger}
	if err := s5.Start(); err != nil {
		logger.Error("SOCKS5 start failed", "err", err)
		p.Stop()
		os.Exit(1)
	}
	hp := &httpproxy.Server{Addr: cfg.HTTP.Listen, Dial: dialFn, Log: logger}
	if err := hp.Start(); err != nil {
		logger.Error("HTTP proxy start failed", "err", err)
		s5.Stop()
		p.Stop()
		os.Exit(1)
	}
	ds := &dns.Server{Addr: cfg.DNS.Listen, Upstreams: cfg.DNS.Upstreams, Dial: dialFn, CacheSize: cfg.DNS.CacheSize, Log: logger}
	if err := ds.Start(); err != nil {
		logger.Error("DNS start failed", "err", err)
		hp.Stop()
		s5.Stop()
		p.Stop()
		os.Exit(1)
	}
	if err := writePID(cfg.PIDFile, os.Getpid()); err != nil {
		logger.Error("write pidfile failed", "err", err)
		ds.Stop()
		hp.Stop()
		s5.Stop()
		p.Stop()
		os.Exit(1)
	}
	logger.Info("sshvpn up", "socks5", cfg.SOCKS5.Listen, "http", cfg.HTTP.Listen, "dns", cfg.DNS.Listen)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	logger.Info("shutdown signal received", "signal", sig)
	ds.Stop()
	hp.Stop()
	s5.Stop()
	p.Stop()
	_ = os.Remove(cfg.PIDFile)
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
			fmt.Println("removed stale pidfile; sshvpn not running")
			return
		}
		fmt.Println("sshvpn is not running")
		return
	}
	fmt.Printf("stopping sshvpn (pid %d)...\n", pid)
	_ = syscall.Kill(pid, syscall.SIGTERM)
	deadline := time.Now().Add(15 * time.Second)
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
		fmt.Println("sshvpn is not running")
		return
	}
	fmt.Printf("sshvpn is running (pid %d)\n", pid)
	fmt.Printf("  profile: %s\n  ssh: %s@%s:%d (pool %d)\n  socks5: %s\n  http: %s\n  dns: %s\n",
		cfg.Profile, cfg.SSH.User, cfg.SSH.Host, cfg.SSH.Port, cfg.SSH.PoolSize,
		cfg.SOCKS5.Listen, cfg.HTTP.Listen, cfg.DNS.Listen)
}

// readPID returns the pid from a pidfile and whether that process is alive.
func readPID(path string) (int, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, syscall.Kill(pid, 0) == nil
}

func writePID(path string, pid int) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(strconv.Itoa(pid)+"\n"), 0o644)
}
