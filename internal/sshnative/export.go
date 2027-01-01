package sshnative

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

// UserSSHDir is the running user's ~/.ssh, found the way the native
// client finds known_hosts ($HOME, else the passwd entry; %USERPROFILE%
// on Windows). Empty when no home directory is known.
func UserSSHDir() string {
	if home := homeDir(); home != "" {
		return filepath.Join(home, ".ssh")
	}
	return ""
}

// KnownHostsFiles lists the known_hosts files the client reads: the
// user's, then the system-wide one.
func KnownHostsFiles() []string {
	var files []string
	if dir := UserSSHDir(); dir != "" {
		files = append(files, filepath.Join(dir, "known_hosts"))
	}
	return append(files, systemKnownHosts())
}

// KnownHostsEntries returns the known_hosts lines, verbatim, that pin a
// host key for host:port (plain, wildcard or hashed host fields).
// Marker lines (@revoked, @cert-authority) are left out.
func KnownHostsEntries(files []string, host string, port int) []string {
	name := knownHostName(host, port)
	var out []string
	seen := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || line[0] == '#' || line[0] == '@' {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 3 || !hostPatternsMatch(fields[0], name) {
				continue
			}
			if !seen[line] {
				seen[line] = true
				out = append(out, line)
			}
		}
	}
	return out
}
