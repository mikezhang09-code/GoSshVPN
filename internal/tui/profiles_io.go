//go:build !windows

package tui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sshvpn/internal/bundle"
	"sshvpn/internal/profiles"
)

// runProfilesIO is [p]: export the VPS profiles to an encrypted file,
// or import them from one. Like the add wizard it reads every key
// from keyCh (the single stdin reader) with the render loop
// suspended.
func (a *App) runProfilesIO(keyCh <-chan string) {
	a.setSuspended(true)
	defer a.setSuspended(false)
	defer fmt.Print("\x1b[2J")
	fmt.Print("\x1b[2J\x1b[H")
	fmt.Println("=== Export / Import VPS Profiles (Ctrl+C to abort) ===")
	fmt.Println("  [e] export profiles, keys and host keys to an encrypted file")
	fmt.Println("  [i] import them from such a file")
	fmt.Print("  Choice: ")
	for {
		key, ok := <-keyCh
		if !ok {
			return
		}
		switch key {
		case "e", "E":
			fmt.Println("export")
			a.exportProfiles(keyCh)
			return
		case "i", "I":
			fmt.Println("import")
			a.importProfiles(keyCh)
			return
		case "ctrl+c", "q", "\x1b", "enter":
			fmt.Println()
			a.setNotice("Export/import cancelled", false)
			return
		}
	}
}

// ioAsk prints "label [def]: " and returns the typed line or def.
func ioAsk(keyCh <-chan string, label, def string) (string, bool) {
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

func ioAskSecret(keyCh <-chan string, label string) (string, bool) {
	fmt.Printf("  %s: ", label)
	return readLineMasked(keyCh, true)
}

// expandHome turns a leading ~ into the home directory.
func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

func (a *App) currentProfiles() ([]profiles.Profile, error) {
	if a.client.Ping() {
		list, _, err := a.client.ListVPS()
		return list, err
	}
	list, _ := a.store.List()
	return list, nil
}

func (a *App) upsertProfile(p profiles.Profile) error {
	if a.client.Ping() {
		return a.client.UpsertVPS(p)
	}
	return a.store.Upsert(p)
}

func ioWaitEnter(keyCh <-chan string) {
	fmt.Print("\n  Press Enter to return to the TUI...")
	_, _ = readLine(keyCh)
}

func (a *App) exportProfiles(keyCh <-chan string) {
	cancelled := func() { a.setNotice("Export cancelled", false) }
	all, err := a.currentProfiles()
	if err != nil || len(all) == 0 {
		if err == nil {
			err = errors.New("no VPS profiles to export")
		}
		a.setNotice("Export failed: "+err.Error(), true)
		return
	}
	names := make([]string, len(all))
	for i, p := range all {
		names[i] = p.Name
	}
	fmt.Printf("  VPS profiles: %s\n", strings.Join(names, " "))
	sel, ok := ioAsk(keyCh, "Which to export (names separated by spaces)", "all")
	if !ok {
		cancelled()
		return
	}
	list := all
	if sel != "all" {
		want := map[string]bool{}
		for _, n := range strings.Fields(sel) {
			want[n] = true
		}
		list = nil
		for _, p := range all {
			if want[p.Name] {
				list = append(list, p)
				delete(want, p.Name)
			}
		}
		if len(want) > 0 || len(list) == 0 {
			var unknown []string
			for n := range want {
				unknown = append(unknown, n)
			}
			a.setNotice("Export: unknown VPS "+strings.Join(unknown, " "), true)
			return
		}
	}
	keysAns, ok := ioAsk(keyCh, "Include private SSH keys? (y/n)", "y")
	if !ok {
		cancelled()
		return
	}
	includeKeys, err := parseYesNo(keysAns)
	if err != nil {
		a.setNotice("Export: "+err.Error(), true)
		return
	}
	def := "~/sshvpn-profiles-" + time.Now().Format("20060102") + ".sshvpn"
	file, ok := ioAsk(keyCh, "File to write", def)
	if !ok {
		cancelled()
		return
	}
	file = expandHome(file)
	if _, err := os.Stat(file); err == nil {
		over, ok := ioAsk(keyCh, file+" exists. Replace it? (y/n)", "n")
		if yes, _ := parseYesNo(over); !ok || !yes {
			cancelled()
			return
		}
	}
	var pass string
	for {
		p1, ok := ioAskSecret(keyCh, fmt.Sprintf("Passphrase (at least %d characters)", bundle.MinPassphrase))
		if !ok {
			cancelled()
			return
		}
		if len(p1) < bundle.MinPassphrase {
			fmt.Printf("    too short\n")
			continue
		}
		p2, ok := ioAskSecret(keyCh, "Repeat passphrase")
		if !ok {
			cancelled()
			return
		}
		if p1 != p2 {
			fmt.Println("    the passphrases do not match")
			continue
		}
		pass = p1
		break
	}
	fmt.Println("  Encrypting...")
	data, pl, err := bundle.ExportPayload(list, bundle.ExportOptions{Passphrase: pass, IncludeKeys: includeKeys, SSHVPNVersion: Version})
	if err == nil {
		err = writeFileAtomic(file, data)
	}
	if err != nil {
		fmt.Printf("  Export failed: %v\n", err)
		ioWaitEnter(keyCh)
		a.setNotice("Export failed: "+err.Error(), true)
		return
	}
	fmt.Printf("\n  Exported %d VPS profile(s) to %s\n", len(pl.Profiles), file)
	fmt.Printf("  private keys: %d, pinned host keys: %d profile(s)\n", len(pl.Keys), len(pl.HostKeys))
	fmt.Println("  Keep the passphrase: without it the file cannot be opened.")
	ioWaitEnter(keyCh)
	a.setNotice(fmt.Sprintf("Exported %d VPS profile(s) to %s", len(pl.Profiles), file), false)
}

// writeFileAtomic writes data readable by the owner only, replacing
// path.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sshvpn-export-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (a *App) importProfiles(keyCh <-chan string) {
	cancelled := func() { a.setNotice("Import cancelled", false) }
	file, ok := ioAsk(keyCh, "Export file to import", "")
	if !ok || file == "" {
		cancelled()
		return
	}
	data, err := os.ReadFile(expandHome(file))
	if err != nil {
		a.setNotice("Import failed: "+err.Error(), true)
		return
	}
	var pl *bundle.Payload
	for tries := 0; ; tries++ {
		pass, ok := ioAskSecret(keyCh, "Passphrase")
		if !ok {
			cancelled()
			return
		}
		fmt.Println("  Decrypting...")
		pl, err = bundle.Decrypt(data, pass)
		if err == nil {
			break
		}
		fmt.Printf("    %v\n", err)
		if !errors.Is(err, bundle.ErrDecrypt) || tries == 2 {
			ioWaitEnter(keyCh)
			a.setNotice("Import failed: "+err.Error(), true)
			return
		}
	}
	existing, err := a.currentProfiles()
	if err != nil {
		a.setNotice("Import failed: "+err.Error(), true)
		return
	}
	have := map[string]bool{}
	for _, p := range existing {
		have[p.Name] = true
	}
	fmt.Printf("\n  %d VPS profile(s), exported %s by sshvpn %s:\n", len(pl.Profiles), pl.Created, pl.SSHVPNVersion)
	anyExists := false
	for _, p := range pl.Profiles {
		d := p.Defaults()
		var tags []string
		if len(pl.Keys[p.Name].Private) > 0 {
			tags = append(tags, "key")
		} else {
			tags = append(tags, "no key")
		}
		if len(pl.HostKeys[p.Name]) > 0 {
			tags = append(tags, "host key")
		}
		if have[p.Name] {
			tags = append(tags, "EXISTS HERE")
			anyExists = true
		}
		fmt.Printf("    %-16s %s@%s:%d  (%s)\n", p.Name, d.User, d.Host, d.Port, strings.Join(tags, ", "))
	}
	sel, ok := ioAsk(keyCh, "Which to import (names separated by spaces)", "all")
	if !ok {
		cancelled()
		return
	}
	var only []string
	if sel != "all" {
		only = strings.Fields(sel)
	}
	replace := false
	if anyExists {
		ans, ok := ioAsk(keyCh, "Replace the VPS profiles that exist here? (y/n)", "n")
		if !ok {
			cancelled()
			return
		}
		replace, _ = parseYesNo(ans)
	}
	res, err := bundle.Import(pl, bundle.ImportOptions{
		Replace: replace,
		Only:    only,
		Exists:  func(n string) bool { return have[n] },
		Upsert:  a.upsertProfile,
	})
	if err != nil {
		fmt.Printf("  Import failed: %v\n", err)
		ioWaitEnter(keyCh)
		a.setNotice("Import failed: "+err.Error(), true)
		return
	}
	fmt.Println()
	for _, it := range res.Items {
		line := fmt.Sprintf("  %-9s %s", it.Action, it.Name)
		if it.KeyFile != "" {
			line += "  (key " + it.KeyFile + ")"
		}
		if it.Detail != "" {
			line += ": " + it.Detail
		}
		fmt.Println(line)
	}
	for _, w := range res.Warnings {
		fmt.Println("  warning: " + w)
	}
	done, skipped, failed := res.Counts()
	summary := fmt.Sprintf("Imported %d, skipped %d, failed %d VPS profile(s); %d host key(s) added", done, skipped, failed, res.KnownHostsAdded)
	fmt.Println("  " + summary)
	ioWaitEnter(keyCh)
	a.setNotice(summary, failed > 0)
}
