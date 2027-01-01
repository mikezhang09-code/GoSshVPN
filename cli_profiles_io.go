package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"sshvpn/internal/bundle"
	"sshvpn/internal/control"
	"sshvpn/internal/profiles"
)

// profileAccess reaches the profile store through the daemon when it
// runs (so it sees the change at once), otherwise directly.
type profileAccess struct {
	client *control.Client
	store  *profiles.Store
}

func openProfileAccess(sockPath, profPath string) (*profileAccess, error) {
	client := control.NewClient(sockPath)
	if client.Ping() {
		return &profileAccess{client: client}, nil
	}
	store, err := profiles.Open(profPath)
	if err != nil {
		return nil, err
	}
	return &profileAccess{store: store}, nil
}

func (a *profileAccess) list() ([]profiles.Profile, error) {
	if a.client != nil {
		list, _, err := a.client.ListVPS()
		return list, err
	}
	list, _ := a.store.List()
	return list, nil
}

func (a *profileAccess) upsert(p profiles.Profile) error {
	if a.client != nil {
		return a.client.UpsertVPS(p)
	}
	return a.store.Upsert(p)
}

// selectProfiles returns the profiles named in names (all when empty),
// in store order; an unknown name is an error.
func selectProfiles(list []profiles.Profile, names []string) ([]profiles.Profile, error) {
	if len(names) == 0 {
		return list, nil
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var out []profiles.Profile
	for _, p := range list {
		if want[p.Name] {
			out = append(out, p)
			delete(want, p.Name)
		}
	}
	for _, n := range names {
		if want[n] {
			return nil, fmt.Errorf("no VPS named %q", n)
		}
	}
	return out, nil
}

// splitArgs separates positional arguments from flags so both orders
// work ("export f.sshvpn --no-keys" and "export --no-keys f.sshvpn").
func splitArgs(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for len(args) > 0 {
		if !strings.HasPrefix(args[0], "-") || args[0] == "-" {
			pos = append(pos, args[0])
			args = args[1:]
			continue
		}
		_ = fs.Parse(args)
		args = fs.Args()
	}
	return pos
}

// getPassphrase reads the passphrase from a file, $SSHVPN_PASSPHRASE
// or the terminal (asked twice when confirm is set).
func getPassphrase(file string, confirm bool) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	if env := os.Getenv("SSHVPN_PASSPHRASE"); env != "" {
		return env, nil
	}
	if !stdinIsTerminal() {
		return "", errors.New("no terminal to ask for the passphrase: use --passphrase-file or set SSHVPN_PASSPHRASE")
	}
	pass, err := readSecret("Passphrase: ")
	if err != nil {
		return "", err
	}
	if confirm {
		if len(pass) < bundle.MinPassphrase {
			return "", fmt.Errorf("passphrase must be at least %d characters", bundle.MinPassphrase)
		}
		again, err := readSecret("Repeat passphrase: ")
		if err != nil {
			return "", err
		}
		if again != pass {
			return "", errors.New("the passphrases do not match")
		}
	}
	return pass, nil
}

// readLineFrom reads one line byte by byte, so nothing after it is
// consumed from r.
func readLineFrom(r io.Reader) (string, error) {
	var sb strings.Builder
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				return strings.TrimRight(sb.String(), "\r"), nil
			}
			sb.WriteByte(b[0])
		}
		if err != nil {
			if err == io.EOF && sb.Len() > 0 {
				return strings.TrimRight(sb.String(), "\r"), nil
			}
			return "", err
		}
	}
}

// writeExportFile writes data readable by the owner only. An existing
// file is replaced only with force.
func writeExportFile(path string, data []byte, force bool) error {
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%s exists (use --force to replace it)", path)
			}
			return err
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			os.Remove(path)
			return err
		}
		return f.Close()
	}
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

func cmdVPSExport(args []string) {
	fs := flag.NewFlagSet("vps export", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	noKeys := fs.Bool("no-keys", false, "leave the private keys out")
	force := fs.Bool("force", false, "replace an existing file")
	passFile := fs.String("passphrase-file", "", "read the passphrase from this file")
	pos := splitArgs(fs, args)
	if len(pos) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: sshvpn vps export <file> [name...] [--no-keys] [--force] [--passphrase-file f]")
		os.Exit(2)
	}
	file, names := pos[0], pos[1:]
	acc, err := openProfileAccess(*sockPath, *profPath)
	if err != nil {
		fatalf("vps export: %v", err)
	}
	all, err := acc.list()
	if err != nil {
		fatalf("vps export: %v", err)
	}
	list, err := selectProfiles(all, names)
	if err != nil {
		fatalf("vps export: %v", err)
	}
	if len(list) == 0 {
		fatalf("vps export: no VPS profiles to export")
	}
	pass, err := getPassphrase(*passFile, true)
	if err != nil {
		fatalf("vps export: %v", err)
	}
	data, pl, err := bundle.ExportPayload(list, bundle.ExportOptions{Passphrase: pass, IncludeKeys: !*noKeys, SSHVPNVersion: version})
	if err != nil {
		fatalf("vps export: %v", err)
	}
	if err := writeExportFile(file, data, *force); err != nil {
		fatalf("vps export: %v", err)
	}
	fmt.Printf("Exported %d VPS profile(s) to %s: %s\n", len(pl.Profiles), file, strings.Join(pl.Names(), ", "))
	if len(pl.JumpKeys) > 0 {
		fmt.Printf("  private keys: %d (+%d jump host key(s)), pinned host keys: %d profile(s)\n", len(pl.Keys), len(pl.JumpKeys), len(pl.HostKeys))
	} else {
		fmt.Printf("  private keys: %d, pinned host keys: %d profile(s)\n", len(pl.Keys), len(pl.HostKeys))
	}
	for _, p := range pl.Profiles {
		if _, ok := pl.HostKeys[p.Name]; !ok {
			fmt.Printf("  note: no pinned host key for %s (it will be learned on first connect)\n", p.Name)
		}
	}
	if len(pl.Keys) > 0 {
		fmt.Println("The file holds private keys, encrypted with your passphrase. Without the passphrase it cannot be opened.")
	}
}

func cmdVPSImport(args []string) {
	fs := flag.NewFlagSet("vps import", flag.ExitOnError)
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	replace := fs.Bool("replace", false, "overwrite VPS profiles with the same name (default: skip them)")
	listOnly := fs.Bool("list", false, "show what the file holds and change nothing")
	passFile := fs.String("passphrase-file", "", "read the passphrase from this file")
	pos := splitArgs(fs, args)
	if len(pos) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: sshvpn vps import <file> [name...] [--replace] [--list] [--passphrase-file f]")
		os.Exit(2)
	}
	file, names := pos[0], pos[1:]
	data, err := os.ReadFile(file)
	if err != nil {
		fatalf("vps import: %v", err)
	}
	pass, err := getPassphrase(*passFile, false)
	if err != nil {
		fatalf("vps import: %v", err)
	}
	pl, err := bundle.Decrypt(data, pass)
	if err != nil {
		fatalf("vps import: %v", err)
	}
	acc, err := openProfileAccess(*sockPath, *profPath)
	if err != nil {
		fatalf("vps import: %v", err)
	}
	existing, err := acc.list()
	if err != nil {
		fatalf("vps import: %v", err)
	}
	have := map[string]bool{}
	for _, p := range existing {
		have[p.Name] = true
	}

	if *listOnly {
		fmt.Printf("%s: %d VPS profile(s), made %s by sshvpn %s\n", file, len(pl.Profiles), pl.Created, pl.SSHVPNVersion)
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		anyJump := false
		for _, p := range pl.Profiles {
			anyJump = anyJump || p.JumpHost != ""
		}
		if anyJump {
			fmt.Fprintln(tw, "NAME\tENDPOINT\tJUMP\tKEY\tHOST KEY\tHERE")
		} else {
			fmt.Fprintln(tw, "NAME\tENDPOINT\tKEY\tHOST KEY\tHERE")
		}
		for _, p := range pl.Profiles {
			d := p.Defaults()
			here := "new"
			if have[p.Name] {
				here = "exists"
			}
			endpoint := fmt.Sprintf("%s@%s:%d", d.User, d.Host, d.Port)
			keys := yesNo(len(pl.Keys[p.Name].Private) > 0)
			if anyJump {
				jump := "-"
				if j, ok := d.ToConfig("").SSH.Jump(); ok {
					jump = fmt.Sprintf("%s@%s:%d", j.User, j.Host, j.Port)
					if len(pl.JumpKeys[p.Name].Private) > 0 {
						keys += " (+jump)"
					}
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, endpoint, jump, keys, yesNo(len(pl.HostKeys[p.Name]) > 0), here)
				continue
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, endpoint, keys, yesNo(len(pl.HostKeys[p.Name]) > 0), here)
		}
		tw.Flush()
		return
	}

	res, err := bundle.Import(pl, bundle.ImportOptions{
		Replace: *replace,
		Only:    names,
		Exists:  func(n string) bool { return have[n] },
		Upsert:  acc.upsert,
	})
	if err != nil {
		fatalf("vps import: %v", err)
	}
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
	fmt.Printf("Imported %d, skipped %d, failed %d; %d host key(s) added to known_hosts.\n", done, skipped, failed, res.KnownHostsAdded)
	if failed > 0 {
		os.Exit(1)
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}
