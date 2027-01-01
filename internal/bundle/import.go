package bundle

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"sshvpn/internal/config"
	"sshvpn/internal/profiles"
	"sshvpn/internal/sshnative"
)

// Import actions reported per profile.
const (
	ActionImported = "imported"
	ActionReplaced = "replaced"
	ActionSkipped  = "skipped"
	ActionFailed   = "failed"
)

// ImportOptions controls Import.
type ImportOptions struct {
	// Replace overwrites a profile of the same name; otherwise it is
	// skipped (and its key and host keys are not written).
	Replace bool
	// Only limits the import to these profile names (empty: all).
	Only []string
	// SSHDir receives the keys as sshvpn_<name> (and .pub); empty
	// means the running user's ~/.ssh.
	SSHDir string
	// KnownHostsFile receives the host-key pins; empty means
	// <SSHDir>/known_hosts.
	KnownHostsFile string
	// Exists and Upsert reach the profile store (directly, or through
	// the daemon when it runs).
	Exists func(name string) bool
	Upsert func(profiles.Profile) error
}

// ItemResult is the outcome for one profile.
type ItemResult struct {
	Name    string `json:"name"`
	Action  string `json:"action"`
	KeyFile string `json:"key_file,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Result is the outcome of an import.
type Result struct {
	Items           []ItemResult `json:"items"`
	KnownHostsAdded int          `json:"known_hosts_added"`
	Warnings        []string     `json:"warnings,omitempty"`
}

// Counts returns how many profiles were imported or replaced, skipped
// and failed.
func (r Result) Counts() (done, skipped, failed int) {
	for _, it := range r.Items {
		switch it.Action {
		case ActionImported, ActionReplaced:
			done++
		case ActionSkipped:
			skipped++
		case ActionFailed:
			failed++
		}
	}
	return
}

// Import writes the payload's profiles, keys and host keys on this
// machine. A key goes to <SSHDir>/sshvpn_<name> unless a different key
// already sits there, in which case a free sshvpn_<name>-N is used;
// the profile's key_file is rewritten to the local path, so a bundle
// made on Linux works on Windows and back. Errors for one profile do
// not stop the others.
func Import(pl *Payload, opts ImportOptions) (Result, error) {
	var res Result
	if opts.Exists == nil || opts.Upsert == nil {
		return res, errors.New("bundle: Import needs Exists and Upsert")
	}
	sshDir := opts.SSHDir
	if sshDir == "" {
		sshDir = sshnative.UserSSHDir()
	}
	if sshDir == "" {
		return res, errors.New("cannot find the home directory for keys and known_hosts")
	}
	khFile := opts.KnownHostsFile
	if khFile == "" {
		khFile = filepath.Join(sshDir, "known_hosts")
	}
	only := map[string]bool{}
	for _, n := range opts.Only {
		only[n] = true
	}
	found := map[string]bool{}
	for _, p := range pl.Profiles {
		if len(only) > 0 && !only[p.Name] {
			continue
		}
		found[p.Name] = true
		item := ItemResult{Name: p.Name}
		exists := opts.Exists(p.Name)
		if exists && !opts.Replace {
			item.Action = ActionSkipped
			item.Detail = "a VPS with this name exists (use replace to overwrite)"
			res.Items = append(res.Items, item)
			continue
		}
		if k, ok := pl.Keys[p.Name]; ok {
			path, err := writeKey(sshDir, p.Name, k)
			if err != nil {
				item.Action, item.Detail = ActionFailed, "write key: "+err.Error()
				res.Items = append(res.Items, item)
				continue
			}
			p.KeyFile = path
		} else if p.KeyFile != "" {
			if _, err := os.Stat(p.KeyFile); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s: the export has no key and %s does not exist here; set the key with `vps add %s --key <path> ...`", p.Name, p.KeyFile, p.Name))
			}
		}
		if k, ok := pl.JumpKeys[p.Name]; ok && p.JumpHost != "" {
			path, err := writeKey(sshDir, p.Name+"-jump", k)
			if err != nil {
				item.Action, item.Detail = ActionFailed, "write jump host key: "+err.Error()
				res.Items = append(res.Items, item)
				continue
			}
			p.JumpKeyFile = path
		} else if p.JumpHost != "" && p.JumpKeyFile != "" {
			if _, err := os.Stat(p.JumpKeyFile); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s: the export has no jump host key and %s does not exist here; set it with `vps add %s --jump-key <path> ...`", p.Name, p.JumpKeyFile, p.Name))
			}
		}
		if p.SplitFile != "" {
			if _, err := os.Stat(p.SplitFile); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s: split file %s does not exist here (not part of the export)", p.Name, p.SplitFile))
			}
		}
		if err := opts.Upsert(p); err != nil {
			item.Action, item.Detail = ActionFailed, err.Error()
			res.Items = append(res.Items, item)
			continue
		}
		item.KeyFile = p.KeyFile
		item.Action = ActionImported
		if exists {
			item.Action = ActionReplaced
		}
		res.Items = append(res.Items, item)
		n, err := appendKnownHosts(khFile, pl.HostKeys[p.Name])
		res.KnownHostsAdded += n
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: known_hosts: %v", p.Name, err))
		}
	}
	for _, n := range opts.Only {
		if !found[n] {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: not in this export", n))
		}
	}
	return res, nil
}

// writeKey stores k under sshDir and returns the private key's path.
// An identical key already at the path is reused; a different one is
// never overwritten.
func writeKey(sshDir, name string, k Key) (string, error) {
	if len(k.Private) == 0 {
		return "", errors.New("empty private key in export")
	}
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return "", err
	}
	base := "sshvpn_" + config.SanitizeProfile(name)
	for n := 1; n < 100; n++ {
		path := filepath.Join(sshDir, base)
		if n > 1 {
			path += "-" + strconv.Itoa(n)
		}
		cur, err := os.ReadFile(path)
		switch {
		case err == nil && bytes.Equal(cur, k.Private):
			return path, writePub(path, k.Public)
		case err == nil:
			continue // a different key: keep it, try the next name
		case !errors.Is(err, os.ErrNotExist):
			return "", err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", err
		}
		if _, err := f.Write(k.Private); err != nil {
			f.Close()
			os.Remove(path)
			return "", err
		}
		if err := f.Close(); err != nil {
			os.Remove(path)
			return "", err
		}
		return path, writePub(path, k.Public)
	}
	return "", fmt.Errorf("no free key file name for %s in %s", base, sshDir)
}

func writePub(privPath, pub string) error {
	if pub == "" {
		return nil
	}
	pubPath := privPath + ".pub"
	if cur, err := os.ReadFile(pubPath); err == nil && string(cur) == pub {
		return nil
	}
	return os.WriteFile(pubPath, []byte(pub), 0o644)
}

// appendKnownHosts adds the lines file does not hold yet and returns
// how many it added.
func appendKnownHosts(file string, lines []string) (int, error) {
	if len(lines) == 0 {
		return 0, nil
	}
	have := map[string]bool{}
	cur, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	for _, l := range strings.Split(string(cur), "\n") {
		have[strings.TrimSpace(l)] = true
	}
	var add []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" && !have[l] {
			have[l] = true
			add = append(add, l)
		}
	}
	if len(add) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	prefix := ""
	if len(cur) > 0 && cur[len(cur)-1] != '\n' {
		prefix = "\n"
	}
	if _, err := f.WriteString(prefix + strings.Join(add, "\n") + "\n"); err != nil {
		return 0, err
	}
	return len(add), nil
}
