package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/control"
	"sshvpn/internal/log"
	"sshvpn/internal/profiles"
	"sshvpn/internal/tui"
)

func cmdDaemon(args []string) {
	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	importCfg := fs.String("import-config", "config.json", "auto-import legacy config.json if profiles store is empty")
	autoConnect := fs.String("connect", "", "optional VPS profile name to connect automatically on startup")
	mode := fs.String("mode", "", "optional mode override for --connect (proxy or tun)")
	logLevel := fs.String("log-level", "info", "log level (debug/info/warn/error)")
	_ = fs.Parse(args)

	logger := log.New(log.ParseLevel(*logLevel))
	store, err := profiles.Open(*profPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open profiles: %v\n", err)
		os.Exit(1)
	}
	if *importCfg != "" {
		if _, err := os.Stat(*importCfg); err == nil {
			_ = store.ImportLegacyConfig(*importCfg)
		}
	}

	mgr := control.NewManager(store, logger)
	defer mgr.Close()

	srv := control.NewServer(*sockPath, mgr)
	if err := srv.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "start control server: %v\n", err)
		os.Exit(1)
	}
	defer srv.Stop()

	if *autoConnect != "" {
		if err := mgr.Connect(*autoConnect, *mode); err != nil {
			logger.Error("auto-connect failed", "profile", *autoConnect, "err", err)
		}
	}

	logger.Info("sshvpn daemon ready", "version", version, "socket", *sockPath, "profiles", store.Path())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	logger.Info("daemon shutting down", "signal", sig)
}

func cmdUI(args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	_ = fs.Parse(args)

	store, err := profiles.Open(*profPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open profiles: %v\n", err)
		os.Exit(1)
	}
	if _, err := os.Stat("config.json"); err == nil {
		_ = store.ImportLegacyConfig("config.json")
	}
	client := control.NewClient(*sockPath)
	tui.Version = version
	if err := tui.Run(client, store); err != nil {
		fmt.Fprintf(os.Stderr, "ui: %v\n", err)
		os.Exit(1)
	}
}

func cmdVPS(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: sshvpn vps <list|add|rm|test|pubkey|ssh-only|engine> [options]")
		os.Exit(2)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list", "ls":
		cmdVPSList(rest)
	case "add":
		cmdVPSAdd(rest)
	case "rm", "remove", "delete":
		cmdVPSRemove(rest)
	case "test":
		cmdVPSTest(rest)
	case "pubkey":
		cmdVPSPubKey(rest)
	case "ssh-only":
		cmdVPSSSHOnly(rest)
	case "engine":
		cmdVPSEngine(rest)
	case "export":
		cmdVPSExport(rest)
	case "import":
		cmdVPSImport(rest)
	default:
		fmt.Fprintf(os.Stderr, "unknown vps subcommand: %s\n", sub)
		os.Exit(2)
	}
}

func cmdVPSList(args []string) {
	fs := flag.NewFlagSet("vps list", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	asJSON := fs.Bool("json", false, "output as JSON")
	_ = fs.Parse(args)

	client := control.NewClient(*sockPath)
	var list []profiles.Profile
	var active string
	if client.Ping() {
		var err error
		list, active, err = client.ListVPS()
		if err != nil {
			fmt.Fprintf(os.Stderr, "list vps: %v\n", err)
			os.Exit(1)
		}
	} else {
		store, err := profiles.Open(*profPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open profiles: %v\n", err)
			os.Exit(1)
		}
		list, active = store.List()
	}
	vpn := vpnView{Socket: *sockPath}
	if st, err := client.Status(); err == nil {
		vpn.DaemonUp, vpn.Status = true, st
	} else {
		vpn.Hint = systemSocketHint(*sockPath)
	}

	if *asJSON {
		state := "unknown"
		if vpn.DaemonUp {
			state = vpn.Status.State
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"active":      active,
			"profiles":    list,
			"vpn_state":   state,
			"vpn_profile": vpn.sessionProfile(),
		})
		return
	}
	if len(list) == 0 {
		fmt.Println("No VPS profiles configured. Add one with: sshvpn vps add <name> --host <ip> --gen-key")
		if vpn.Hint {
			fmt.Print(sudoHint)
		}
		return
	}
	writeVPSTable(os.Stdout, list, active, vpn)
}

// writeVPSTable prints the profiles as a table whose columns fit their
// widest entry, so a long user@host:port does not push a row out of line.
// systemDaemonSocket is where the root (systemd) daemon listens.
const systemDaemonSocket = "/run/sshvpn/control.sock"

// systemSocketHint reports whether a non-root caller missed the system
// daemon: its own default socket differs and the root socket exists.
func systemSocketHint(sock string) bool {
	if os.Geteuid() == 0 || sock == systemDaemonSocket {
		return false
	}
	_, err := os.Stat(systemDaemonSocket)
	return err == nil
}

const sudoHint = "  hint: the system daemon listens on " + systemDaemonSocket + "; run this with sudo\n"

// vpnView is what vps list knows about the live daemon session.
type vpnView struct {
	DaemonUp bool
	Socket   string
	Hint     bool // non-root caller, system daemon socket exists
	Status   control.StatusSnapshot
}

// sessionProfile returns the profile the daemon is connected or
// connecting to, or "".
func (v vpnView) sessionProfile() string {
	if !v.DaemonUp {
		return ""
	}
	switch v.Status.State {
	case "connected", "connecting":
		return v.Status.ActiveProfile
	}
	return ""
}

func writeVPSTable(out io.Writer, list []profiles.Profile, active string, vpn vpnView) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	// A JUMP column only when some VPS has a jump host, so the table
	// is unchanged for everyone else.
	anyJump := false
	for _, p := range list {
		anyJump = anyJump || p.JumpHost != ""
	}
	if anyJump {
		fmt.Fprintln(w, "NAME\tENDPOINT\tJUMP\tMODE\tRTT\tVPN\tDEFAULT")
	} else {
		fmt.Fprintln(w, "NAME\tENDPOINT\tMODE\tRTT\tVPN\tDEFAULT")
	}
	live := vpn.sessionProfile()
	for _, p := range list {
		rtt := "-"
		if p.LastRTTMs > 0 {
			rtt = fmt.Sprintf("%dms", p.LastRTTMs)
		}
		state := "-"
		if live != "" && p.Name == live {
			state = strings.ToUpper(vpn.Status.State)
		}
		mark := ""
		if p.Name == active {
			mark = "*"
		}
		endpoint := fmt.Sprintf("%s@%s:%d", p.User, p.Host, p.Port)
		if anyJump {
			jump := "-"
			if j, ok := p.ToConfig("").SSH.Jump(); ok {
				jump = fmt.Sprintf("%s@%s:%d", j.User, j.Host, j.Port)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				p.Name, endpoint, jump, strings.ToUpper(p.ModeLabel()), rtt, state, mark)
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			p.Name, endpoint, strings.ToUpper(p.ModeLabel()), rtt, state, mark)
	}
	_ = w.Flush()
	fmt.Fprintln(out)
	fmt.Fprintln(out, vpnSummary(vpn))
	if active != "" {
		fmt.Fprintln(out, "DEFAULT * = the VPS `sshvpn connect` uses when no name is given.")
	}
	if !vpn.DaemonUp && vpn.Hint {
		fmt.Fprint(out, sudoHint)
	}
}

// vpnSummary is the one-line connection state shown under vps list.
func vpnSummary(v vpnView) string {
	if !v.DaemonUp {
		return fmt.Sprintf("VPN: unknown, no daemon at %s", v.Socket)
	}
	st := v.Status
	switch st.State {
	case "connected":
		return fmt.Sprintf("VPN: connected via %s (%s, %d/%d tunnels healthy)",
			st.ActiveProfile, strings.ToUpper(st.Mode), st.HealthyTunnels, st.TotalTunnels)
	case "connecting":
		return fmt.Sprintf("VPN: connecting to %s", st.ActiveProfile)
	case "error":
		if st.LastError != "" {
			return "VPN: disconnected after an error: " + st.LastError
		}
		return "VPN: disconnected after an error"
	}
	return "VPN: disconnected"
}

// formatDaemonStatus renders `sshvpn status` for a reachable daemon.
func formatDaemonStatus(sock string, st control.StatusSnapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "sshvpn daemon is running (socket %s)\n", sock)
	switch st.State {
	case "connected":
		fmt.Fprintf(&b, "  vpn: CONNECTED\n  profile: %s (%s@%s:%d)\n", st.ActiveProfile, st.User, st.Host, st.Port)
		mode := strings.ToUpper(st.Mode)
		if st.Mode == "tun" {
			if st.KillSwitch {
				mode += ", kill switch on"
			} else {
				mode += ", kill switch off"
			}
		}
		fmt.Fprintf(&b, "  mode: %s\n", mode)
		if st.Engine == config.EngineNative {
			b.WriteString("  ssh engine: native (built-in client)\n")
		}
		fmt.Fprintf(&b, "  uptime: %s\n", (time.Duration(st.UptimeSeconds) * time.Second).String())
		fmt.Fprintf(&b, "  tunnels: %d/%d healthy, %d disconnects\n", st.HealthyTunnels, st.TotalTunnels, st.Disconnects)
		fmt.Fprintf(&b, "  socks5: %s\n  http: %s\n  dns: %s\n", st.SOCKS5Listen, st.HTTPListen, st.DNSListen)
		fmt.Fprintf(&b, "  traffic: sent %s, received %s\n", formatBytes(st.TXBytes), formatBytes(st.RXBytes))
	case "connecting":
		fmt.Fprintf(&b, "  vpn: CONNECTING\n  profile: %s\n", st.ActiveProfile)
	case "error":
		b.WriteString("  vpn: DISCONNECTED (last connect failed)\n")
		if st.LastError != "" {
			fmt.Fprintf(&b, "  last error: %s\n", st.LastError)
		}
		if st.ActiveProfile != "" {
			fmt.Fprintf(&b, "  default profile: %s\n", st.ActiveProfile)
		}
	default:
		b.WriteString("  vpn: DISCONNECTED\n")
		if st.ActiveProfile != "" {
			fmt.Fprintf(&b, "  default profile: %s (used by `sshvpn connect` with no name)\n", st.ActiveProfile)
		}
	}
	return b.String()
}

// formatNotRunning renders `sshvpn status` when neither a daemon nor a
// legacy `up` instance answers.
func formatNotRunning(sock string, hint bool) string {
	var b strings.Builder
	b.WriteString("sshvpn is not running\n")
	fmt.Fprintf(&b, "  daemon: no daemon at %s\n", sock)
	b.WriteString("  legacy: no `sshvpn up` instance for this config\n")
	if hint {
		b.WriteString(sudoHint)
	}
	return b.String()
}

// cmdVPSEngine sets a profile's tunnel SSH engine:
// sshvpn vps engine <name> openssh|native.
func cmdVPSEngine(args []string) {
	fs := flag.NewFlagSet("vps engine", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	var pos []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos = append(pos, args[0])
		args = args[1:]
	}
	_ = fs.Parse(args)
	pos = append(pos, fs.Args()...)
	usage := "Usage: sshvpn vps engine <name> openssh|native   (native: built-in SSH client, faster single downloads on long links)"
	if len(pos) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	name, engine := pos[0], strings.ToLower(pos[1])
	if engine != config.EngineOpenSSH && engine != config.EngineNative {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	client := control.NewClient(*sockPath)
	var err error
	if client.Ping() {
		err = client.SetEngine(name, engine)
	} else {
		var store *profiles.Store
		store, err = profiles.Open(*profPath)
		if err == nil {
			err = store.SetEngine(name, engine)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "vps engine: %v\n", err)
		os.Exit(1)
	}
	if engine == config.EngineNative {
		fmt.Printf("%s now uses the built-in SSH client for its tunnels (from the next connect) and for file transfer. It needs a key without a passphrase; `sshvpn ssh` still uses ssh.\n", name)
	} else {
		fmt.Printf("%s now uses OpenSSH (ssh -D) for its tunnels (from the next connect).\n", name)
	}
}

// cmdVPSSSHOnly turns a profile's SSH-only setting ("Use as VPN" off)
// on or off: sshvpn vps ssh-only <name> on|off.
func cmdVPSSSHOnly(args []string) {
	fs := flag.NewFlagSet("vps ssh-only", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	var pos []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos = append(pos, args[0])
		args = args[1:]
	}
	_ = fs.Parse(args)
	pos = append(pos, fs.Args()...)
	usage := "Usage: sshvpn vps ssh-only <name> on|off   (on: SSH terminal and files only, never a VPN)"
	if len(pos) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	name := pos[0]
	var on bool
	switch strings.ToLower(pos[1]) {
	case "on", "true", "yes":
		on = true
	case "off", "false", "no":
		on = false
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}

	client := control.NewClient(*sockPath)
	var err error
	if client.Ping() {
		err = client.SetSSHOnly(name, on)
	} else {
		var store *profiles.Store
		store, err = profiles.Open(*profPath)
		if err == nil {
			err = store.SetSSHOnly(name, on)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "vps ssh-only: %v\n", err)
		os.Exit(1)
	}
	if on {
		fmt.Printf("%s is now %s: it will not connect as a VPN; use sshvpn ssh / put / get or the Files views\n", name, profiles.SSHOnlyLabel)
	} else {
		fmt.Printf("%s can be used as a VPN again\n", name)
	}
}

func cmdVPSAdd(args []string) {
	fs := flag.NewFlagSet("vps add", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	host := fs.String("host", "", "VPS IP or hostname (required)")
	port := fs.Int("port", 22, "SSH port")
	user := fs.String("user", "root", "SSH user")
	keyFile := fs.String("key", "", "SSH private key path")
	genKey := fs.Bool("gen-key", false, "generate a dedicated ed25519 SSH keypair")
	poolSize := fs.Int("pool", 2, "SSH tunnel pool size (1-4)")
	mode := fs.String("mode", "proxy", "default mode: proxy or tun")
	sshOnly := fs.Bool("ssh-only", false, "SSH terminal and file transfer only: never connect this VPS as a VPN")
	splitFile := fs.String("split-file", "", "optional split-tunnel direct CIDR file")
	notes := fs.String("notes", "", "optional description")
	jumpHost := fs.String("jump-host", "", "reach the VPS through this SSH jump host (ProxyJump); the VPS only has to be reachable from it")
	jumpPort := fs.Int("jump-port", 0, "jump host SSH port (default 22)")
	jumpUser := fs.String("jump-user", "", "jump host SSH user (default: --user)")
	jumpKey := fs.String("jump-key", "", "jump host private key (default: --key)")
	jumpProfile := fs.String("jump-profile", "", "use this saved VPS as the jump host (its host, port, user and key)")

	// Support `sshvpn vps add <name> --host ...` positional name before flags.
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name = args[0]
		args = args[1:]
	}
	_ = fs.Parse(args)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if name == "" || *host == "" {
		fmt.Fprintln(os.Stderr, "Usage: sshvpn vps add <name> --host <ip> [--user root] [--port 22] [--key /path | --gen-key] [--mode proxy|tun] [--ssh-only]\n         [--jump-host <ip> [--jump-port 22] [--jump-user <user>] [--jump-key /path] | --jump-profile <name>]")
		os.Exit(2)
	}
	client := control.NewClient(*sockPath)
	if *jumpProfile != "" {
		if *jumpHost != "" {
			fmt.Fprintln(os.Stderr, "use --jump-profile or --jump-host, not both")
			os.Exit(2)
		}
		jp, err := findProfile(client, *profPath, *jumpProfile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "--jump-profile: %v\n", err)
			os.Exit(1)
		}
		if jp.JumpHost != "" {
			fmt.Fprintf(os.Stderr, "--jump-profile: %s has a jump host itself; only one hop is supported\n", jp.Name)
			os.Exit(1)
		}
		*jumpHost, *jumpPort, *jumpUser, *jumpKey = jp.Host, jp.Port, jp.User, jp.KeyFile
	}

	var pubKey string
	if *genKey || *keyFile == "" {
		priv, pub, err := profiles.GenerateKey(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "generate key: %v\n", err)
			os.Exit(1)
		}
		*keyFile = priv
		pubKey = pub
	}

	p := profiles.Profile{
		Name:       name,
		Host:       *host,
		Port:       *port,
		User:       *user,
		KeyFile:    *keyFile,
		PoolSize:   *poolSize,
		Mode:       *mode,
		KillSwitch: *mode == "tun",
		SplitFile:  *splitFile,
		Notes:      *notes,
		SSHOnly:    *sshOnly,
	}
	if *jumpHost != "" {
		p.JumpHost, p.JumpPort, p.JumpUser, p.JumpKeyFile = *jumpHost, *jumpPort, *jumpUser, *jumpKey
	}

	var err error
	if client.Ping() {
		err = client.UpsertVPS(p)
	} else {
		var store *profiles.Store
		store, err = profiles.Open(*profPath)
		if err == nil {
			err = store.Upsert(p)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "save vps: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Saved VPS %q (%s@%s:%d, key=%s, mode=%s)\n", p.Name, p.User, p.Host, p.Port, p.KeyFile, p.ModeLabel())
	if j, ok := p.ToConfig("").SSH.Jump(); ok {
		fmt.Printf("  through jump host %s@%s:%d (key=%s)\n", j.User, j.Host, j.Port, j.KeyFile)
	}
	if pubKey != "" {
		fmt.Println("\nAuthorize this public key on your VPS (~/.ssh/authorized_keys):")
		fmt.Println(pubKey)
	}
}

func cmdVPSRemove(args []string) {
	fs := flag.NewFlagSet("vps rm", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name = args[0]
		args = args[1:]
	}
	_ = fs.Parse(args)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "Usage: sshvpn vps rm <name>")
		os.Exit(2)
	}
	client := control.NewClient(*sockPath)
	var err error
	if client.Ping() {
		err = client.RemoveVPS(name)
	} else {
		var store *profiles.Store
		store, err = profiles.Open(*profPath)
		if err == nil {
			err = store.Remove(name)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "remove vps: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Removed VPS %q\n", name)
}

func cmdVPSTest(args []string) {
	fs := flag.NewFlagSet("vps test", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name = args[0]
		args = args[1:]
	}
	_ = fs.Parse(args)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "Usage: sshvpn vps test <name>")
		os.Exit(2)
	}

	client := control.NewClient(*sockPath)
	var res profiles.TestResult
	var err error
	if client.Ping() {
		res, err = client.TestVPS(name)
	} else {
		store, oerr := profiles.Open(*profPath)
		if oerr != nil {
			fmt.Fprintf(os.Stderr, "open profiles: %v\n", oerr)
			os.Exit(1)
		}
		p, ok := store.Get(name)
		if !ok {
			fmt.Fprintf(os.Stderr, "profile %q not found\n", name)
			os.Exit(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res = profiles.TestConnectivity(ctx, p)
		if res.Reachable {
			_ = store.UpdateRTT(p.Name, res.TCPRTTMs)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "test vps: %v\n", err)
		os.Exit(1)
	}
	if res.SSHAuthOK {
		fmt.Printf("OK: %s reachable (TCP %dms, SSH auth %dms)\n", res.Name, res.TCPRTTMs, res.TotalRTTMs)
		return
	}
	fmt.Fprintf(os.Stderr, "FAIL: %s (tcp_reachable=%v, err=%s)\n", res.Name, res.Reachable, res.Error)
	os.Exit(1)
}

func cmdVPSPubKey(args []string) {
	fs := flag.NewFlagSet("vps pubkey", flag.ExitOnError)
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name = args[0]
		args = args[1:]
	}
	_ = fs.Parse(args)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "Usage: sshvpn vps pubkey <name>")
		os.Exit(2)
	}
	store, err := profiles.Open(*profPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open profiles: %v\n", err)
		os.Exit(1)
	}
	p, ok := store.Get(name)
	if !ok {
		fmt.Fprintf(os.Stderr, "profile %q not found\n", name)
		os.Exit(1)
	}
	pub, err := os.ReadFile(p.KeyFile + ".pub")
	if err != nil {
		fmt.Fprintf(os.Stderr, "read public key %s.pub: %v\n", p.KeyFile, err)
		os.Exit(1)
	}
	fmt.Println(strings.TrimSpace(string(pub)))
}

func cmdConnect(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	mode := fs.String("mode", "", "mode override: proxy or tun")
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name = args[0]
		args = args[1:]
	}
	_ = fs.Parse(args)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}

	client := control.NewClient(*sockPath)
	if !client.Ping() {
		fmt.Fprintf(os.Stderr, "daemon is not running at %s; start it with: %s\n", *sockPath, daemonStartCmd)
		os.Exit(1)
	}
	st, err := client.Connect(name, *mode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Connected to %s (%s@%s:%d) [%s, %d/%d tunnels healthy]\n",
		st.ActiveProfile, st.User, st.Host, st.Port, strings.ToUpper(st.Mode), st.HealthyTunnels, st.TotalTunnels)
}

func cmdDisconnect(args []string) {
	fs := flag.NewFlagSet("disconnect", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	_ = fs.Parse(args)

	client := control.NewClient(*sockPath)
	if !client.Ping() {
		fmt.Println("daemon is not running")
		return
	}
	if _, err := client.Disconnect(); err != nil {
		fmt.Fprintf(os.Stderr, "disconnect failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Disconnected")
}

func cmdLogs(args []string) {
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	n := fs.Int("n", 50, "number of recent lines to display")
	_ = fs.Parse(args)

	client := control.NewClient(*sockPath)
	if !client.Ping() {
		fmt.Fprintf(os.Stderr, "daemon is not running at %s\n", *sockPath)
		os.Exit(1)
	}
	lines, err := client.Logs()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch logs: %v\n", err)
		os.Exit(1)
	}
	if *n > 0 && len(lines) > *n {
		lines = lines[len(lines)-*n:]
	}
	for _, line := range lines {
		fmt.Println(line)
	}
}

// findProfile reads one saved profile, through the daemon when it runs.
func findProfile(client *control.Client, profPath, name string) (profiles.Profile, error) {
	if client.Ping() {
		list, _, err := client.ListVPS()
		if err != nil {
			return profiles.Profile{}, err
		}
		for _, p := range list {
			if p.Name == name {
				return p.Defaults(), nil
			}
		}
		return profiles.Profile{}, fmt.Errorf("no VPS named %q", name)
	}
	store, err := profiles.Open(profPath)
	if err != nil {
		return profiles.Profile{}, err
	}
	p, ok := store.Get(name)
	if !ok {
		return profiles.Profile{}, fmt.Errorf("no VPS named %q", name)
	}
	return p, nil
}
