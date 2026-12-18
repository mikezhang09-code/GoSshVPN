// Package tui implements a lightweight, zero-dependency interactive terminal
// interface for managing sshvpn VPS profiles, live connections, and logs.
package tui

import (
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
	tabFiles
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
	files        *filesState
	// suspended is set while ssh owns the terminal ([s]); render is a
	// no-op then, so background updates cannot draw over the session.
	suspended bool
}

// Run launches the interactive terminal UI until the user presses q or Ctrl+C.
func Run(client *control.Client, store *profiles.Store) error {
	app := &App{
		client: client,
		store:  store,
		tab:    tabVPS,
	}
	app.files = newFilesState(app)
	defer app.files.close()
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

	reader := newKeyReader(fd, keyCh, stopCh)
	go reader.run()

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
			app.mu.Lock()
			curTab := app.tab
			app.mu.Unlock()
			if curTab == tabFiles && key != "q" && key != "ctrl+c" &&
				key != "1" && key != "2" && key != "3" && key != "4" {
				if key == "esc" {
					app.setTab(tabVPS)
				} else {
					app.files.handleKey(key)
				}
				app.render()
				continue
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
			case "4", "f":
				app.setTab(tabFiles)
				app.files.open()
			case "tab":
				app.mu.Lock()
				app.tab = (app.tab + 1) % 4
				next := app.tab
				app.mu.Unlock()
				if next == tabFiles {
					app.files.open()
				}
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
			case "s":
				app.actionSSHSelected(reader, restore, fd)
			case "v":
				app.actionToggleVPNSelected()
			case "r":
				app.actionReloadSplit()
			case "a":
				// The wizard reads its line input from the same key
				// channel as everything else: keyReader is the sole
				// stdin reader, so no second reader can steal the
				// typed lines (and the terminal never leaves raw
				// mode). See runAddWizard.
				app.runAddWizard(keyCh)
				app.refresh()
			}
			app.render()
		}
	}
}

// parseKeys extracts complete keys from the front of buf, returning the
// keys and any leftover bytes (an incomplete escape sequence waiting for
// more input). Keystrokes typed quickly (or pasted) can arrive coalesced
// in a single Read, so parsing is byte-by-byte: every byte becomes a key
// except the 3-byte arrow sequences, and a lone ESC is dropped once the
// next byte proves it does not start a sequence.
func parseKeys(buf []byte) (keys []string, rest []byte) {
	pending := buf
	for len(pending) > 0 {
		b := pending[0]
		switch {
		case b == 3:
			keys = append(keys, "ctrl+c")
			pending = pending[1:]
		case b == '\r' || b == '\n':
			keys = append(keys, "enter")
			pending = pending[1:]
		case b == '\t':
			keys = append(keys, "tab")
			pending = pending[1:]
		case b == 0x1b && len(pending) >= 3 && pending[1] == '[' && pending[2] == 'A':
			keys = append(keys, "up")
			pending = pending[3:]
		case b == 0x1b && len(pending) >= 3 && pending[1] == '[' && pending[2] == 'B':
			keys = append(keys, "down")
			pending = pending[3:]
		case b == 0x1b && len(pending) >= 3 && pending[1] == '[' && pending[2] == 'C':
			keys = append(keys, "right")
			pending = pending[3:]
		case b == 0x1b && len(pending) >= 3 && pending[1] == '[' && pending[2] == 'D':
			keys = append(keys, "left")
			pending = pending[3:]
		case b == 0x1b && len(pending) >= 3:
			// Unknown escape sequence: drop it.
			pending = pending[3:]
		case b == 0x1b && len(pending) >= 2 && pending[1] != '[':
			// ESC followed by a non-'[' byte is a bare Escape key;
			// emit it and reprocess the next byte. (ESC+'[' with
			// only 2 bytes so far is an incomplete sequence, not
			// this case — it is held below.)
			keys = append(keys, "esc")
			pending = pending[1:]
		case b == 0x1b:
			// Incomplete sequence: wait for more bytes.
			return keys, pending
		default:
			keys = append(keys, string(b))
			pending = pending[1:]
		}
	}
	return keys, pending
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
	p, ok := a.selectedProfile()
	if !ok && online {
		a.setNotice("No VPS selected. Press 'a' to add one.", true)
		return
	}
	if ok && p.SSHOnly {
		a.setNotice(sshOnlyNotice(p.Name), true)
		return
	}
	if !online {
		a.setNotice("Daemon offline. Start it first: sudo sshvpn daemon", true)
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

// sshOnlyNotice is shown when Enter is pressed on an SSH-only profile.
func sshOnlyNotice(name string) string {
	return fmt.Sprintf("%s is %s — [s] SSH terminal, [f] Files. [v] turns Use as VPN back on.", name, profiles.SSHOnlyLabel)
}

// actionToggleVPNSelected flips "Use as VPN" (SSH-only) on the selected
// profile. The daemon refuses to make the connected VPS SSH-only.
func (a *App) actionToggleVPNSelected() {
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
	on := !p.SSHOnly
	var err error
	if online {
		err = a.client.SetSSHOnly(p.Name, on)
	} else {
		err = a.store.SetSSHOnly(p.Name, on)
	}
	if err != nil {
		a.setNotice("Change failed: "+err.Error(), true)
		return
	}
	if on {
		a.setNotice(fmt.Sprintf("%s is now %s (Use as VPN off)", p.Name, profiles.SSHOnlyLabel), false)
	} else {
		a.setNotice(fmt.Sprintf("%s can be used as a VPN again (Use as VPN on)", p.Name), false)
	}
	a.refresh()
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

// readLine reads one line of input from the TUI key channel and echoes
// it. Printable characters append, backspace erases, Enter finishes the
// line, Ctrl+C aborts (ok=false). The wizard must read from keyCh —
// keyReader is the sole stdin reader, so a second reader on os.Stdin
// would race it for the typed bytes: lines would randomly vanish into
// keyReader (or land as stray keypresses that fire after the wizard
// exits, e.g. a queued Enter connecting to a VPS).
func readLine(keyCh <-chan string) (string, bool) {
	var sb strings.Builder
	for {
		key, ok := <-keyCh
		if !ok {
			return "", false
		}
		switch key {
		case "enter":
			fmt.Print("\n")
			return sb.String(), true
		case "ctrl+c":
			fmt.Print("\n")
			return "", false
		case "\x7f", "\b": // backspace
			if sb.Len() > 0 {
				s := sb.String()
				sb.Reset()
				sb.WriteString(s[:len(s)-1])
				fmt.Print("\b \b")
			}
		default:
			// Single printable characters are wizard input; named
			// keys (arrows, tab, ...) are ignored while reading a
			// line. Action bindings do not apply here — the main
			// loop is blocked inside the wizard, so nothing else
			// consumes keyCh.
			if len(key) == 1 && key[0] >= 0x20 && key[0] <= 0x7e {
				sb.WriteString(key)
				fmt.Print(key)
			}
		}
	}
}

func (a *App) runAddWizard(keyCh <-chan string) {
	// Returns ("", false) when the user aborts with Ctrl+C.
	ask := func(label, def string) (string, bool) {
		if def != "" {
			fmt.Printf("  %s [%s]: ", label, def)
		} else {
			fmt.Printf("  %s: ", label)
		}
		line, ok := readLine(keyCh)
		if !ok {
			return "", false
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return def, true
		}
		return line, true
	}

	fmt.Println("\n=== Add VPS Profile (leave Name blank to cancel, Ctrl+C to abort) ===")
	name, ok := ask("Profile name (e.g. seoul)", "")
	if !ok {
		a.setNotice("Add VPS cancelled", false)
		return
	}
	if name == "" {
		a.setNotice("Add VPS cancelled", false)
		return
	}
	host, ok := ask("VPS IP or hostname", "")
	if !ok {
		a.setNotice("Add VPS cancelled", false)
		return
	}
	if host == "" {
		a.setNotice("Host is required", true)
		return
	}
	portStr, ok := ask("SSH port", "22")
	if !ok {
		a.setNotice("Add VPS cancelled", false)
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		port = 22
	}
	user, ok := ask("SSH user", "root")
	if !ok {
		a.setNotice("Add VPS cancelled", false)
		return
	}
	keyFile, ok := ask("SSH private key path (or type 'gen' to create ed25519 key)", "gen")
	if !ok {
		a.setNotice("Add VPS cancelled", false)
		return
	}
	var pubKey string
	if strings.EqualFold(keyFile, "gen") {
		priv, pub, gerr := profiles.GenerateKey(name)
		if gerr != nil {
			fmt.Printf("  Key generation failed: %v\n", gerr)
			a.setNotice("Key generation failed: "+gerr.Error(), true)
			fmt.Print("  Press Enter to return...")
			_, _ = readLine(keyCh)
			return
		}
		keyFile = priv
		pubKey = pub
	}
	useVPN, ok := ask("Use as VPN? (y = VPN, n = SSH and files only)", "y")
	if !ok {
		a.setNotice("Add VPS cancelled", false)
		return
	}
	sshOnly := strings.HasPrefix(strings.ToLower(useVPN), "n")
	mode := "proxy"
	if !sshOnly {
		mode, ok = ask("Default mode (proxy / tun)", "proxy")
		if !ok {
			a.setNotice("Add VPS cancelled", false)
			return
		}
		mode = strings.ToLower(mode)
		if mode != "tun" {
			mode = "proxy"
		}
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
		SSHOnly:    sshOnly,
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
		_, _ = readLine(keyCh)
	}
	a.setNotice(fmt.Sprintf("Saved VPS %q (%s@%s:%d)", p.Name, p.User, p.Host, p.Port), false)
}

func (a *App) render() {
	a.mu.Lock()
	if a.suspended {
		a.mu.Unlock()
		return
	}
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
	b.WriteString(fmt.Sprintf(" %s  %s  %s  %s%s\n",
		renderTab("1 VPS Servers", tab == tabVPS),
		renderTab("2 Dashboard", tab == tabDashboard),
		renderTab("3 Logs", tab == tabLogs),
		renderTab("4 Files", tab == tabFiles),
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
	case tabFiles:
		a.files.renderFilesTab(&b, cols, rows)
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
	if tab == tabFiles {
		b.WriteString(footerLine(filesFooter, cols) + ansiClrEnd)
	} else {
		b.WriteString(footerLine(mainFooter, cols) + ansiClrEnd)
	}

	_, _ = os.Stdout.WriteString(b.String())
}

// footerKey is one key hint: the key, its label and a shorter label for
// narrow terminals ("" drops the hint there).
type footerKey struct{ key, label, short string }

var mainFooter = []footerKey{
	{"1-4", "Views", "Views"}, {"↑/↓", "Select", ""}, {"Enter", "Connect", "Conn"},
	{"s", "SSH", "SSH"}, {"a", "Add VPS", "Add"}, {"f", "Files", "Files"},
	{"t", "Test", "Test"}, {"d", "Del", "Del"}, {"m", "Mode", "Mode"},
	{"v", "SSH-only", "SSH-only"}, {"x", "Disconnect", "Disc"}, {"q", "Quit", "Quit"},
}

var filesFooter = []footerKey{
	{"Tab/←→", "Pane", "Pane"}, {"↑/↓", "Select", ""}, {"Enter", "Open/Send", "Open"},
	{"Space", "Mark", "Mark"}, {"u", "Upload", "Up"}, {"g", "Download", "Down"},
	{"h", "Up dir", "Parent"}, {"r", "Refresh", ""}, {"Esc", "Back", "Back"}, {"q", "Quit", "Quit"},
}

// footerLine renders the key hints on one line of at most cols-1
// visible columns, falling back to short labels so the footer never
// wraps (a wrapped last line scrolls the whole screen).
func footerLine(keys []footerKey, cols int) string {
	build := func(short bool) (string, int) {
		var b strings.Builder
		width := 0
		for _, k := range keys {
			label := k.label
			if short {
				if k.short == "" {
					continue
				}
				label = k.short
			}
			b.WriteString(fmt.Sprintf(" %s[%s]%s %s ", ansiBold, k.key, ansiReset, label))
			width += len([]rune(k.key)) + len([]rune(label)) + 5
		}
		return b.String(), width
	}
	line, width := build(false)
	if width < cols {
		return line
	}
	line, width = build(true)
	if width < cols {
		return line
	}
	// Still too wide: drop hints from the end until it fits.
	for n := len(keys) - 1; n > 0; n-- {
		keys = keys[:n]
		if line, width = build(true); width < cols {
			return line
		}
	}
	return line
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
		mode := strings.ToUpper(p.ModeLabel())
		if p.SSHOnly && i != cursor {
			mode = ansiDim + mode + ansiReset
		}
		b.WriteString(fmt.Sprintf("%s%s%-16s %-26s %s %-10s%s %s%s\n",
			lineStart, prefix, truncate(p.Name, 16), truncate(endpoint, 26), padRight(mode, 8), rtt, lineEnd, status, ansiClrEOL))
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

// padRight pads s to width visible columns, ignoring ANSI escapes.
func padRight(s string, width int) string {
	visible := 0
	inEsc := false
	for _, r := range s {
		switch {
		case r == '\x1b':
			inEsc = true
		case inEsc:
			if r == 'm' {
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
