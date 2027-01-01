//go:build !windows

package tui

// Add ([a]) and edit ([e]) VPS profiles from the TUI. Both run the same
// line-by-line wizard; editing pre-fills every answer with the profile's
// current value (Enter keeps it) and starts from the stored profile, so
// fields the wizard does not ask about (notes, split list, imported Base
// tunables, ...) survive. The name is fixed when editing.

import (
	"fmt"
	"strconv"
	"strings"

	"sshvpn/internal/profiles"
)

// wizardAnswers are the values the wizard asks for.
type wizardAnswers struct {
	Name     string
	Host     string
	Port     int
	User     string
	KeyFile  string
	SSHOnly  bool
	Mode     string // "proxy" or "tun"; ignored when SSHOnly
	PoolSize int
	// Jump host; "" = none. JumpPort 0, JumpUser "" and JumpKeyFile ""
	// mean the defaults (22, User, KeyFile).
	JumpHost    string
	JumpPort    int
	JumpUser    string
	JumpKeyFile string
}

// answersFor returns the wizard defaults: the profile's current values,
// or the add-VPS defaults when orig is nil.
func answersFor(orig *profiles.Profile) wizardAnswers {
	if orig == nil {
		return wizardAnswers{Port: 22, User: "root", KeyFile: "gen", Mode: "proxy", PoolSize: 2}
	}
	p := orig.Defaults()
	return wizardAnswers{Name: p.Name, Host: p.Host, Port: p.Port, User: p.User,
		KeyFile: p.KeyFile, SSHOnly: p.SSHOnly, Mode: p.Mode, PoolSize: p.PoolSize,
		JumpHost: p.JumpHost, JumpPort: p.JumpPort, JumpUser: p.JumpUser, JumpKeyFile: p.JumpKeyFile}
}

// buildProfile applies the answers to orig (nil when adding). Every field
// the wizard does not ask about is kept; the last latency measurement is
// dropped when the endpoint changed, since it described the old one.
func buildProfile(orig *profiles.Profile, ans wizardAnswers) profiles.Profile {
	var p profiles.Profile
	if orig != nil {
		p = *orig
	}
	endpointChanged := orig != nil && (orig.Host != ans.Host || orig.Defaults().Port != ans.Port ||
		orig.Defaults().User != ans.User || orig.KeyFile != ans.KeyFile ||
		orig.JumpHost != ans.JumpHost || orig.JumpPort != ans.JumpPort ||
		orig.JumpUser != ans.JumpUser || orig.JumpKeyFile != ans.JumpKeyFile)
	p.Name = ans.Name
	p.Host = ans.Host
	p.Port = ans.Port
	p.User = ans.User
	p.KeyFile = ans.KeyFile
	p.JumpHost, p.JumpPort, p.JumpUser, p.JumpKeyFile = ans.JumpHost, ans.JumpPort, ans.JumpUser, ans.JumpKeyFile
	if p.JumpHost == "" {
		p.JumpPort, p.JumpUser, p.JumpKeyFile = 0, "", ""
	}
	p.SSHOnly = ans.SSHOnly
	if !ans.SSHOnly {
		p.Mode = ans.Mode
		p.PoolSize = ans.PoolSize
		p.KillSwitch = ans.Mode == "tun" || (orig != nil && orig.KillSwitch)
	} else if orig == nil {
		p.Mode, p.PoolSize = "proxy", 2
	}
	if endpointChanged {
		p.LastRTTMs, p.LastTested = 0, ""
	}
	return p
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("enter a port from 1 to 65535")
	}
	return n, nil
}

func parsePool(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 4 {
		return 0, fmt.Errorf("enter a pool size from 1 to 4")
	}
	return n, nil
}

func parseMode(s string) (string, error) {
	switch m := strings.ToLower(strings.TrimSpace(s)); m {
	case "proxy", "tun":
		return m, nil
	}
	return "", fmt.Errorf("enter proxy or tun")
}

func parseYesNo(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "y", "yes":
		return true, nil
	case "n", "no":
		return false, nil
	}
	return false, fmt.Errorf("enter y or n")
}

func yn(b bool) string {
	if b {
		return "y"
	}
	return "n"
}

// inUse reports whether name is the VPN the daemon is running or starting.
func (a *App) inUse(name string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.status
	return a.daemonOnline && st.ActiveProfile == name && (st.State == "connected" || st.State == "connecting")
}

// actionEditSelected opens the wizard on the selected profile.
func (a *App) actionEditSelected(keyCh <-chan string) {
	a.mu.Lock()
	tab := a.tab
	a.mu.Unlock()
	if tab != tabVPS {
		return
	}
	p, ok := a.selectedProfile()
	if !ok {
		a.setNotice("No VPS selected. Press 'a' to add one.", true)
		return
	}
	if a.inUse(p.Name) {
		a.setNotice(fmt.Sprintf("%s is the VPN in use; disconnect ([x]) before editing it", p.Name), true)
		return
	}
	a.runProfileWizard(keyCh, &p)
}

// runProfileWizard adds a profile (orig == nil) or edits orig. It reads
// its input from keyCh (keyReader is the only stdin reader) and keeps
// background renders off the screen while it runs.
func (a *App) runProfileWizard(keyCh <-chan string, orig *profiles.Profile) {
	verb := "Add"
	if orig != nil {
		verb = "Edit"
	}
	a.setSuspended(true)
	defer a.setSuspended(false)
	defer fmt.Print("\x1b[2J")

	cancelled := func() { a.setNotice(verb+" VPS cancelled", false) }
	// ask prints "label [def]: " and returns the typed line, or def on a
	// blank line. ok is false on Ctrl+C.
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
		if line = strings.TrimSpace(line); line == "" {
			return def, true
		}
		return line, true
	}
	// askValid repeats the question until parse accepts the answer.
	askValid := func(label, def string, parse func(string) error) (string, bool) {
		for {
			v, ok := ask(label, def)
			if !ok {
				return "", false
			}
			if err := parse(v); err != nil {
				fmt.Printf("    %s\n", err)
				continue
			}
			return v, true
		}
	}

	ans := answersFor(orig)
	fmt.Print("\x1b[2J\x1b[H")
	if orig == nil {
		fmt.Println("=== Add VPS Profile (leave Name blank to cancel, Ctrl+C to abort) ===")
		name, ok := ask("Profile name (e.g. seoul)", "")
		if !ok || name == "" {
			cancelled()
			return
		}
		if _, exists := a.findProfile(name); exists {
			a.setNotice(fmt.Sprintf("VPS %q already exists; select it and press [e] to edit it", name), true)
			return
		}
		ans.Name = name
	} else {
		fmt.Printf("=== Edit VPS %q (Enter keeps the value in [brackets], Ctrl+C to abort) ===\n", orig.Name)
	}

	var ok bool
	if ans.Host, ok = askValid("VPS IP or hostname", ans.Host, func(s string) error {
		if s == "" {
			return fmt.Errorf("a host is required")
		}
		return nil
	}); !ok {
		cancelled()
		return
	}
	portStr, ok := askValid("SSH port", strconv.Itoa(ans.Port), func(s string) error { _, err := parsePort(s); return err })
	if !ok {
		cancelled()
		return
	}
	ans.Port, _ = parsePort(portStr)
	if ans.User, ok = ask("SSH user", ans.User); !ok {
		cancelled()
		return
	}
	keyLabel := "SSH private key path (or 'gen' to create an ed25519 key)"
	if ans.KeyFile, ok = ask(keyLabel, ans.KeyFile); !ok {
		cancelled()
		return
	}
	var pubKey string
	if strings.EqualFold(ans.KeyFile, "gen") {
		priv, pub, err := profiles.GenerateKey(ans.Name)
		if err != nil {
			fmt.Printf("  Key generation failed: %v\n  Press Enter to return...", err)
			_, _ = readLine(keyCh)
			a.setNotice("Key generation failed: "+err.Error(), true)
			return
		}
		ans.KeyFile, pubKey = priv, pub
	}
	if !a.askJump(ask, askValid, &ans) {
		cancelled()
		return
	}
	useStr, ok := askValid("Use as VPN? (y = VPN, n = SSH and files only)", yn(!ans.SSHOnly), func(s string) error { _, err := parseYesNo(s); return err })
	if !ok {
		cancelled()
		return
	}
	useVPN, _ := parseYesNo(useStr)
	ans.SSHOnly = !useVPN
	if useVPN {
		modeStr, ok := askValid("Default mode (proxy / tun)", ans.Mode, func(s string) error { _, err := parseMode(s); return err })
		if !ok {
			cancelled()
			return
		}
		ans.Mode, _ = parseMode(modeStr)
		poolStr, ok := askValid("Tunnel pool size (1-4)", strconv.Itoa(ans.PoolSize), func(s string) error { _, err := parsePool(s); return err })
		if !ok {
			cancelled()
			return
		}
		ans.PoolSize, _ = parsePool(poolStr)
	}

	p := buildProfile(orig, ans)
	use := strings.ToUpper(p.ModeLabel())
	if !p.SSHOnly {
		use = fmt.Sprintf("%s, pool %d", use, p.PoolSize)
	}
	fmt.Printf("\n  %s@%s:%d  key %s  %s\n", p.User, p.Host, p.Port, p.KeyFile, use)
	if j, ok := p.ToConfig("").SSH.Jump(); ok {
		fmt.Printf("  through jump host %s@%s:%d  key %s\n", j.User, j.Host, j.Port, j.KeyFile)
	}
	saveStr, ok := askValid("Save? (y/n)", "y", func(s string) error { _, err := parseYesNo(s); return err })
	if save, _ := parseYesNo(saveStr); !ok || !save {
		cancelled()
		return
	}

	var err error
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
		fmt.Println("\n  Generated SSH key:", ans.KeyFile)
		fmt.Println("  Add this public key to ~/.ssh/authorized_keys on your VPS:")
		fmt.Printf("\n  %s\n\n", pubKey)
		fmt.Print("  Press Enter to return to TUI...")
		_, _ = readLine(keyCh)
	}
	past := "Saved"
	if orig != nil {
		past = "Updated"
	}
	a.setNotice(fmt.Sprintf("%s VPS %q (%s@%s:%d)", past, p.Name, p.User, p.Host, p.Port), false)
}

// findProfile looks a profile up in the last refreshed list.
func (a *App) findProfile(name string) (profiles.Profile, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range a.vpsList {
		if p.Name == name {
			return p, true
		}
	}
	return profiles.Profile{}, false
}

// askJump asks for the jump host. Blank keeps the current answer,
// "none" removes it, and the name of a saved VPS copies that VPS's
// host, port, user and key. Values equal to the defaults (port 22, the
// SSH user, the SSH key) are stored as unset so they follow later
// changes. It returns false on Ctrl+C.
func (a *App) askJump(ask func(label, def string) (string, bool),
	askValid func(label, def string, parse func(string) error) (string, bool), ans *wizardAnswers) bool {
	def := ans.JumpHost
	if def == "" {
		def = "none"
	}
	host, ok := askValid("Jump host (IP, host or saved VPS name; 'none' for a direct connection)", def, func(s string) error {
		if strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t@") {
			return fmt.Errorf("enter an IP or host name, a saved VPS name, or none")
		}
		return nil
	})
	if !ok {
		return false
	}
	if strings.EqualFold(host, "none") {
		ans.JumpHost, ans.JumpPort, ans.JumpUser, ans.JumpKeyFile = "", 0, "", ""
		return true
	}
	if jp, found := a.findProfile(host); found && host != ans.Name {
		if jp.JumpHost != "" {
			fmt.Printf("    %s has a jump host itself; only one hop is supported, so its address is used directly\n", jp.Name)
		}
		jp = jp.Defaults()
		ans.JumpHost, ans.JumpPort, ans.JumpUser, ans.JumpKeyFile = jp.Host, jp.Port, jp.User, jp.KeyFile
		fmt.Printf("    using %s: %s@%s:%d, key %s\n", jp.Name, jp.User, jp.Host, jp.Port, jp.KeyFile)
	} else {
		if host != ans.JumpHost {
			ans.JumpPort, ans.JumpUser, ans.JumpKeyFile = 0, "", ""
		}
		ans.JumpHost = host
		portDef := ans.JumpPort
		if portDef == 0 {
			portDef = 22
		}
		portStr, ok := askValid("Jump host SSH port", strconv.Itoa(portDef), func(s string) error { _, err := parsePort(s); return err })
		if !ok {
			return false
		}
		ans.JumpPort, _ = parsePort(portStr)
		userDef := ans.JumpUser
		if userDef == "" {
			userDef = ans.User
		}
		if ans.JumpUser, ok = ask("Jump host SSH user", userDef); !ok {
			return false
		}
		keyDef := ans.JumpKeyFile
		if keyDef == "" {
			keyDef = ans.KeyFile
		}
		if ans.JumpKeyFile, ok = ask("Jump host private key path", keyDef); !ok {
			return false
		}
	}
	if ans.JumpPort == 22 {
		ans.JumpPort = 0
	}
	if ans.JumpUser == ans.User {
		ans.JumpUser = ""
	}
	if ans.JumpKeyFile == ans.KeyFile {
		ans.JumpKeyFile = ""
	}
	return true
}
