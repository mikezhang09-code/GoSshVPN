// Package tui implements a lightweight, zero-dependency interactive terminal
// interface for managing sshvpn VPS profiles, live connections, and logs.
package tui

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"sshvpn/internal/control"
	"sshvpn/internal/profiles"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiCyan    = "\x1b[36m"
	ansiReverse = "\x1b[7m"
	ansiAltOn   = "\x1b[?1049h\x1b[?25l"
	ansiAltOff  = "\x1b[?25h\x1b[?1049l"
	ansiHome    = "\x1b[H"
	ansiClrEOL  = "\x1b[K"
	ansiClrEnd  = "\x1b[J"
)

type tabID int

const (
	tabVPS tabID = iota
	tabDashboard
	tabLogs
)

// App holds the state of the interactive terminal UI.
type App struct {
	client *control.Client
	store  *profiles.Store

	mu           sync.Mutex
	tab          tabID
	cursor       int
	daemonOnline bool
	status       control.StatusSnapshot
	vpsList      []profiles.Profile
	activeName   string
	logs         []string
	notice       string
	noticeIsErr  bool
	busy         string
}

// Run launches the interactive terminal UI until the user presses q or Ctrl+C.
func Run(client *control.Client, store *profiles.Store) error {
	app := &App{
		client: client,
		store:  store,
		tab:    tabVPS,
	}
	app.refresh()

	fd := int(os.Stdin.Fd())
	restore, err := makeRaw(fd)
	if err != nil {
		return fmt.Errorf("terminal raw mode failed (run inside an interactive TTY): %w", err)
	}
	fmt.Print(ansiAltOn)
	cleanup := func() {
		fmt.Print(ansiAltOff)
		restore()
	}
	defer cleanup()

	keyCh := make(chan string, 16)
	stopCh := make(chan struct{})
	defer close(stopCh)

	go readKeys(keyCh, stopCh)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	app.render()
	for {
		select {
		case <-ticker.C:
			app.refresh()
			app.render()
		case key, ok := <-keyCh:
			if !ok {
				return nil
			}
			switch key {
			case "q", "ctrl+c":
				return nil
			case "1":
				app.setTab(tabVPS)
			case "2":
				app.setTab(tabDashboard)
			case "3":
				app.setTab(tabLogs)
			case "tab":
				app.mu.Lock()
				app.tab = (app.tab + 1) % 3
				app.mu.Unlock()
			case "up", "k":
				app.moveCursor(-1)
			case "down", "j":
				app.moveCursor(1)
			case "enter":
				app.actionConnectSelected()
			case "x":
				app.actionDisconnect()
			case "t":
				app.actionTestSelected()
			case "d":
				app.actionDeleteSelected()
			case "m":
				app.actionToggleMode()
			case "r":
				app.actionReloadSplit()
			case "a":
				// Temporarily leave raw/alt screen for clean line-input wizard.
				fmt.Print(ansiAltOff)
				restore()
				app.runAddWizard()
				// Only replace restore on success: makeRaw returns a nil
				// restore function on error, and the deferred cleanup
				// would panic calling it.
				newRestore, rerr := makeRaw(fd)
				if rerr != nil {
					return rerr
				}
				restore = newRestore
				fmt.Print(ansiAltOn)
				app.refresh()
			}
			app.render()
		}
	}
}

func readKeys(out chan<- string, stop <-chan struct{}) {
	buf := make([]byte, 8)
	for {
		n, err := os.Stdin.Read(buf)
		if err != nil || n == 0 {
			close(out)
			return
		}
		var key string
		b := buf[:n]
		switch {
		case len(b) == 1 && b[0] == 3:
			key = "ctrl+c"
		case len(b) == 1 && (b[0] == '\r' || b[0] == '\n'):
			key = "enter"
		case len(b) == 1 && b[0] == '\t':
			key = "tab"
		case len(b) >= 3 && b[0] == 0x1b && b[1] == '[' && b[2] == 'A':
			key = "up"
		case len(b) >= 3 && b[0] == 0x1b && b[1] == '[' && b[2] == 'B':
			key = "down"
		case len(b) == 1:
			key = string(b[0])
		default:
			continue
		}
		select {
		case out <- key:
		case <-stop:
			return
		}
	}
}

func (a *App) setTab(t tabID) {
	a.mu.Lock()
	a.tab = t
	a.mu.Unlock()
}

func (a *App) moveCursor(delta int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tab != tabVPS || len(a.vpsList) == 0 {
		return
	}
	a.cursor += delta
	if a.cursor < 0 {
		a.cursor = 0
	}
	if a.cursor >= len(a.vpsList) {
		a.cursor = len(a.vpsList) - 1
	}
}

func (a *App) setNotice(msg string, isErr bool) {
	a.mu.Lock()
	a.notice = msg
	a.noticeIsErr = isErr
	a.mu.Unlock()
}

func (a *App) refresh() {
	online := a.client.Ping()
	var st control.StatusSnapshot
	var list []profiles.Profile
	var active string
	var logs []string

	if online {
		if s, err := a.client.Status(); err == nil {
			st = s
		}
		if l, act, err := a.client.ListVPS(); err == nil {
			list = l
			active = act
		}
		if lg, err := a.client.Logs(); err == nil {
			logs = lg
		}
	} else {
		list, active = a.store.List()
		st.State = "offline"
		st.ActiveProfile = active
	}

	a.mu.Lock()
	a.daemonOnline = online
	a.status = st
	a.vpsList = list
	a.activeName = active
	a.logs = logs
	if a.cursor >= len(a.vpsList) && len(a.vpsList) > 0 {
		a.cursor = len(a.vpsList) - 1
	}
	a.mu.Unlock()
}

func (a *App) selectedProfile() (profiles.Profile, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.vpsList) == 0 || a.cursor < 0 || a.cursor >= len(a.vpsList) {
		return profiles.Profile{}, false
	}
	return a.vpsList[a.cursor], true
}

func (a *App) actionConnectSelected() {
	a.mu.Lock()
	tab := a.tab
	online := a.daemonOnline
	a.mu.Unlock()
	if tab != tabVPS {
		return
	}
	if !online {
		a.setNotice("Daemon offline. Start it first: sudo sshvpn daemon", true)
		return
	}
	p, ok := a.selectedProfile()
	if !ok {
		a.setNotice("No VPS selected. Press 'a' to add one.", true)
		return
	}
	a.setNotice(fmt.Sprintf("Connecting to %s (%s)...", p.Name, p.Host), false)
	a.render()
	go func() {
		if _, err := a.client.Connect(p.Name, ""); err != nil {
			a.setNotice("Connect failed: "+err.Error(), true)
		} else {
			a.setNotice(fmt.Sprintf("Connected to %s (%s)", p.Name, p.Host), false)
		}
		a.refresh()
		a.render()
	}()
}

func (a *App) actionDisconnect() {
	a.mu.Lock()
	online := a.daemonOnline
	a.mu.Unlock()
	if !online {
		a.setNotice("Daemon is offline", true)
		return
	}
	if _, err := a.client.Disconnect(); err != nil {
		a.setNotice("Disconnect failed: "+err.Error(), true)
		return
	}
	a.setNotice("Disconnected", false)
	a.refresh()
}

func (a *App) actionTestSelected() {
	p, ok := a.selectedProfile()
	if !ok {
		return
	}
	a.setNotice(fmt.Sprintf("Testing %s (%s:%d)...", p.Name, p.Host, p.Port), false)
	a.render()
	go func() {
		var res profiles.TestResult
		var err error
		if a.client.Ping() {
			res, err = a.client.TestVPS(p.Name)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			res = profiles.TestConnectivity(ctx, p)
			if res.Reachable {
				_ = a.store.UpdateRTT(p.Name, res.TCPRTTMs)
			}
		}
		if err != nil {
			a.setNotice("Test error: "+err.Error(), true)
		} else if res.SSHAuthOK {
			a.setNotice(fmt.Sprintf("%s OK — TCP %dms, SSH %dms", p.Name, res.TCPRTTMs, res.TotalRTTMs), false)
		} else {
			a.setNotice(fmt.Sprintf("%s failed: %s", p.Name, res.Error), true)
		}
		a.refresh()
		a.render()
	}()
}

func (a *App) actionDeleteSelected() {
	a.mu.Lock()
	tab := a.tab
	online := a.daemonOnline
	a.mu.Unlock()
	if tab != tabVPS {
		return
	}
	p, ok := a.selectedProfile()
	if !ok {
		return
	}
	var err error
	if online {
		err = a.client.RemoveVPS(p.Name)
	} else {
		err = a.store.Remove(p.Name)
	}
	if err != nil {
		a.setNotice("Delete failed: "+err.Error(), true)
		return
	}
	a.setNotice(fmt.Sprintf("Removed VPS %q", p.Name), false)
	a.refresh()
}

func (a *App) actionToggleMode() {
	a.mu.Lock()
	online := a.daemonOnline
	st := a.status
	a.mu.Unlock()
	if !online || st.State != "connected" || st.ActiveProfile == "" {
		a.setNotice("Connect to a VPS first before toggling Proxy/TUN mode", true)
		return
	}
	nextMode := "tun"
	if st.Mode == "tun" {
		nextMode = "proxy"
	}
	a.setNotice(fmt.Sprintf("Switching %s to %s mode...", st.ActiveProfile, strings.ToUpper(nextMode)), false)
	a.render()
	go func() {
		if _, err := a.client.Connect(st.ActiveProfile, nextMode); err != nil {
			a.setNotice("Mode switch failed: "+err.Error(), true)
		} else {
			a.setNotice(fmt.Sprintf("Switched %s to %s mode", st.ActiveProfile, strings.ToUpper(nextMode)), false)
		}
		a.refresh()
		a.render()
	}()
}

func (a *App) actionReloadSplit() {
	if !a.client.Ping() {
		a.setNotice("Daemon is offline", true)
		return
	}
	n, err := a.client.ReloadSplit()
	if err != nil {
		a.setNotice("Reload split failed: "+err.Error(), true)
		return
	}
	a.setNotice(fmt.Sprintf("Split-tunnel list reloaded (%d CIDRs)", n), false)
	a.refresh()
}

func (a *App) runAddWizard() {
	reader := bufio.NewReader(os.Stdin)
	ask := func(label, def string) string {
		if def != "" {
			fmt.Printf("  %s [%s]: ", label, def)
		} else {
			fmt.Printf("  %s: ", label)
		}
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}

	fmt.Println("\n=== Add VPS Profile (leave Name blank to cancel) ===")
	name := ask("Profile name (e.g. seoul)", "")
	if name == "" {
		a.setNotice("Add VPS cancelled", false)
		return
	}
	host := ask("VPS IP or hostname", "")
	if host == "" {
		a.setNotice("Host is required", true)
		return
	}
	portStr := ask("SSH port", "22")
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		port = 22
	}
	user := ask("SSH user", "root")
	keyFile := ask("SSH private key path (or type 'gen' to create ed25519 key)", "gen")
	var pubKey string
	if strings.EqualFold(keyFile, "gen") {
		priv, pub, gerr := profiles.GenerateKey(name)
		if gerr != nil {
			fmt.Printf("  Key generation failed: %v\n", gerr)
			a.setNotice("Key generation failed: "+gerr.Error(), true)
			fmt.Print("  Press Enter to return...")
			_, _ = reader.ReadString('\n')
			return
		}
		keyFile = priv
		pubKey = pub
	}
	mode := strings.ToLower(ask("Default mode (proxy / tun)", "proxy"))
	if mode != "tun" {
		mode = "proxy"
	}

	p := profiles.Profile{
		Name:       name,
		Host:       host,
		Port:       port,
		User:       user,
		KeyFile:    keyFile,
		PoolSize:   2,
		Mode:       mode,
		KillSwitch: mode == "tun",
	}
	if a.client.Ping() {
		err = a.client.UpsertVPS(p)
	} else {
		err = a.store.Upsert(p)
	}
	if err != nil {
		a.setNotice("Save failed: "+err.Error(), true)
		return
	}
	if pubKey != "" {
		fmt.Println("\n  Generated SSH key:", keyFile)
		fmt.Println("  Add this public key to ~/.ssh/authorized_keys on your VPS:")
		fmt.Printf("\n  %s\n\n", pubKey)
		fmt.Print("  Press Enter to return to TUI...")
		_, _ = reader.ReadString('\n')
	}
	a.setNotice(fmt.Sprintf("Saved VPS %q (%s@%s:%d)", p.Name, p.User, p.Host, p.Port), false)
}

func (a *App) render() {
	a.mu.Lock()
	tab := a.tab
	cursor := a.cursor
	online := a.daemonOnline
	st := a.status
	list := append([]profiles.Profile(nil), a.vpsList...)
	logs := append([]string(nil), a.logs...)
	notice := a.notice
	noticeErr := a.noticeIsErr
	a.mu.Unlock()

	cols, rows := termSize(int(os.Stdout.Fd()))
	if cols < 60 {
		cols = 60
	}

	var b strings.Builder
	b.WriteString(ansiHome)

	// Header bar
	badge := stateBadge(online, st.State)
	header := fmt.Sprintf(" %sGoSshVPN%s  %s", ansiBold+ansiCyan, ansiReset, badge)
	if st.State == "connected" {
		header += fmt.Sprintf("  %s%s%s (%s)  mode:%s%s%s  ↓%s/s ↑%s/s",
			ansiBold, st.ActiveProfile, ansiReset, st.Host,
			ansiCyan, strings.ToUpper(st.Mode), ansiReset,
			formatBytes(st.RXBytesPerSec), formatBytes(st.TXBytesPerSec))
	}
	b.WriteString(header + ansiClrEOL + "\n")

	// Tabs
	b.WriteString(fmt.Sprintf(" %s  %s  %s%s\n",
		renderTab("1 VPS Servers", tab == tabVPS),
		renderTab("2 Dashboard", tab == tabDashboard),
		renderTab("3 Logs", tab == tabLogs),
		ansiClrEOL,
	))
	b.WriteString(" " + strings.Repeat("─", cols-2) + ansiClrEOL + "\n")

	// Body
	switch tab {
	case tabVPS:
		renderVPSTab(&b, list, cursor, st, online)
	case tabDashboard:
		renderDashboardTab(&b, st, online)
	case tabLogs:
		renderLogsTab(&b, logs, rows-7)
	}

	// Notice / feedback line
	b.WriteString(ansiClrEOL + "\n")
	if notice != "" {
		color := ansiGreen
		if noticeErr {
			color = ansiRed
		}
		b.WriteString(fmt.Sprintf(" %s%s%s%s\n", color, notice, ansiReset, ansiClrEOL))
	} else if !online {
		b.WriteString(fmt.Sprintf(" %sDaemon offline — run 'sudo sshvpn daemon' to enable connecting%s%s\n", ansiYellow, ansiReset, ansiClrEOL))
	} else {
		b.WriteString(ansiClrEOL + "\n")
	}

	// Footer keybindings
	b.WriteString(" " + strings.Repeat("─", cols-2) + ansiClrEOL + "\n")
	b.WriteString(fmt.Sprintf(" %s[1-3]%s Views  %s[↑/↓]%s Select  %s[Enter]%s Connect  %s[a]%s Add VPS  %s[t]%s Test  %s[d]%s Del  %s[m]%s Mode  %s[x]%s Disconnect  %s[q]%s Quit%s",
		ansiBold, ansiReset, ansiBold, ansiReset, ansiBold, ansiReset,
		ansiBold, ansiReset, ansiBold, ansiReset, ansiBold, ansiReset,
		ansiBold, ansiReset, ansiBold, ansiReset, ansiBold, ansiReset,
		ansiClrEnd,
	))

	_, _ = os.Stdout.WriteString(b.String())
}

func renderTab(label string, active bool) string {
	if active {
		return ansiReverse + ansiBold + " " + label + " " + ansiReset
	}
	return ansiDim + " " + label + " " + ansiReset
}

func stateBadge(online bool, state string) string {
	if !online {
		return ansiYellow + "○ DAEMON OFFLINE" + ansiReset
	}
	switch state {
	case "connected":
		return ansiGreen + ansiBold + "● CONNECTED" + ansiReset
	case "connecting":
		return ansiYellow + "◌ CONNECTING..." + ansiReset
	case "error":
		return ansiRed + "✕ ERROR" + ansiReset
	default:
		return ansiDim + "○ DISCONNECTED" + ansiReset
	}
}

func renderVPSTab(b *strings.Builder, list []profiles.Profile, cursor int, st control.StatusSnapshot, online bool) {
	b.WriteString(fmt.Sprintf(" %s%-16s %-26s %-8s %-10s %s%s%s\n",
		ansiBold, "NAME", "ENDPOINT", "MODE", "LATENCY", "STATUS", ansiReset, ansiClrEOL))
	if len(list) == 0 {
		b.WriteString(fmt.Sprintf(" %sNo VPS profiles saved yet. Press 'a' to add your first VPS.%s%s\n", ansiDim, ansiReset, ansiClrEOL))
		return
	}
	for i, p := range list {
		endpoint := fmt.Sprintf("%s@%s:%d", p.User, p.Host, p.Port)
		rtt := "—"
		if p.LastRTTMs > 0 {
			rtt = fmt.Sprintf("%dms", p.LastRTTMs)
		}
		status := ""
		if online && st.State == "connected" && st.ActiveProfile == p.Name {
			status = ansiGreen + "● active" + ansiReset
		}
		prefix := "  "
		lineStart, lineEnd := "", ""
		if i == cursor {
			prefix = "▸ "
			lineStart = ansiReverse
			lineEnd = ansiReset
		}
		b.WriteString(fmt.Sprintf("%s%s%-16s %-26s %-8s %-10s%s %s%s\n",
			lineStart, prefix, truncate(p.Name, 16), truncate(endpoint, 26), strings.ToUpper(p.Mode), rtt, lineEnd, status, ansiClrEOL))
	}
}

func renderDashboardTab(b *strings.Builder, st control.StatusSnapshot, online bool) {
	if !online {
		b.WriteString(fmt.Sprintf(" %sControl daemon is not running. Start it with:%s%s\n", ansiYellow, ansiReset, ansiClrEOL))
		b.WriteString(fmt.Sprintf("   sudo sshvpn daemon%s\n", ansiClrEOL))
		return
	}
	if st.State != "connected" {
		b.WriteString(fmt.Sprintf(" %sNot connected.%s Switch to tab [1] and press Enter on a VPS.%s\n", ansiDim, ansiReset, ansiClrEOL))
		if st.LastError != "" {
			b.WriteString(fmt.Sprintf(" %sLast error: %s%s%s\n", ansiRed, st.LastError, ansiReset, ansiClrEOL))
		}
		return
	}
	ks := "off"
	if st.KillSwitch {
		ks = ansiGreen + "ARMED (fail-closed)" + ansiReset
	}
	b.WriteString(fmt.Sprintf(" %sActive VPS:%s %-16s  %sEndpoint:%s %s@%s:%d%s\n",
		ansiBold, ansiReset, st.ActiveProfile, ansiBold, ansiReset, st.User, st.Host, st.Port, ansiClrEOL))
	b.WriteString(fmt.Sprintf(" %sMode:%s       %-16s  %sKill-Switch:%s %s%s\n",
		ansiBold, ansiReset, strings.ToUpper(st.Mode), ansiBold, ansiReset, ks, ansiClrEOL))
	b.WriteString(fmt.Sprintf(" %sUptime:%s     %-16s  %sDisconnects:%s %d%s\n",
		ansiBold, ansiReset, formatDuration(time.Duration(st.UptimeSeconds)*time.Second), ansiBold, ansiReset, st.Disconnects, ansiClrEOL))
	b.WriteString(fmt.Sprintf(" %sListeners:%s  SOCKS5 %s  |  HTTP %s  |  DNS %s%s\n",
		ansiBold, ansiReset, st.SOCKS5Listen, st.HTTPListen, st.DNSListen, ansiClrEOL))
	b.WriteString(ansiClrEOL + "\n")

	// Throughput
	b.WriteString(fmt.Sprintf(" %sThroughput:%s  ↓ %s/s (total %s)   ↑ %s/s (total %s)%s\n",
		ansiBold, ansiReset,
		formatBytes(st.RXBytesPerSec), formatBytes(st.RXBytes),
		formatBytes(st.TXBytesPerSec), formatBytes(st.TXBytes),
		ansiClrEOL))

	// DNS stats
	hitPct := 0.0
	if st.DNSQueries > 0 {
		hitPct = float64(st.DNSCacheHits) * 100 / float64(st.DNSQueries)
	}
	b.WriteString(fmt.Sprintf(" %sDNS:%s         %d queries (%.1f%% cache hits, %d in-flight)   %sSplit CIDRs:%s %d%s\n",
		ansiBold, ansiReset, st.DNSQueries, hitPct, st.DNSOutstanding, ansiBold, ansiReset, st.SplitCIDRs, ansiClrEOL))
	b.WriteString(ansiClrEOL + "\n")

	// Per-tunnel table
	b.WriteString(fmt.Sprintf(" %sTUNNEL   STATUS       RTT       IN-FLIGHT   LOCAL SOCKS%s%s\n", ansiBold, ansiReset, ansiClrEOL))
	for _, t := range st.Tunnels {
		stLabel := ansiRed + "unhealthy" + ansiReset
		if t.Healthy {
			stLabel = ansiGreen + "healthy  " + ansiReset
		}
		rtt := "—"
		if t.RTTMs > 0 {
			rtt = fmt.Sprintf("%dms", t.RTTMs)
		}
		b.WriteString(fmt.Sprintf(" #%-6d %s    %-9s %-11d %s%s\n",
			t.ID, stLabel, rtt, t.Inflight, t.SocksAddr, ansiClrEOL))
	}
}

func renderLogsTab(b *strings.Builder, logs []string, maxLines int) {
	if maxLines < 5 {
		maxLines = 5
	}
	if len(logs) == 0 {
		b.WriteString(fmt.Sprintf(" %sNo logs yet.%s%s\n", ansiDim, ansiReset, ansiClrEOL))
		return
	}
	start := 0
	if len(logs) > maxLines {
		start = len(logs) - maxLines
	}
	for _, line := range logs[start:] {
		b.WriteString(" " + line + ansiClrEOL + "\n")
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 1 {
		return s[:max]
	}
	return s[:max-1] + "…"
}

func formatBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatDuration(d time.Duration) string {
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh%02dm%02ds", h, m, s)
	}
	if m > 0 {
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}
