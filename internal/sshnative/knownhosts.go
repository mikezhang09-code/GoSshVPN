package sshnative

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Host key policies, matching OpenSSH's StrictHostKeyChecking values.
const (
	PolicyYes       = "yes"        // the key must already be in known_hosts
	PolicyAcceptNew = "accept-new" // unknown hosts are added; changed keys fail
	PolicyNo        = "no"         // anything is accepted (new keys are added)
)

// ErrHostKeyChanged means known_hosts holds a different key of the same
// type for this host: possible man-in-the-middle.
var ErrHostKeyChanged = errors.New("sshnative: REMOTE HOST KEY CHANGED (possible man-in-the-middle); fix known_hosts before connecting")

// ErrHostKeyUnknown means the host is not in known_hosts under the
// strict policy.
var ErrHostKeyUnknown = errors.New("sshnative: host key not in known_hosts and StrictHostKeyChecking=yes")

// ErrHostKeyRevoked means the key is marked @revoked.
var ErrHostKeyRevoked = errors.New("sshnative: host key is marked @revoked in known_hosts")

// knownHostName is the known_hosts spelling of host:port.
func knownHostName(host string, port int) string {
	if port == 22 || port == 0 {
		return host
	}
	return "[" + host + "]:" + strconv.Itoa(port)
}

// hostKeyLookup is what known_hosts says about one host.
type hostKeyLookup struct {
	match   bool     // an entry with exactly this key
	changed bool     // an entry of this key type with a different key
	revoked bool     // this key is @revoked
	types   []string // key types known for the host (preference order)
}

// lookupKnownHosts scans known_hosts files for name and key.
func lookupKnownHosts(files []string, name, keyType string, key []byte) hostKeyLookup {
	var res hostKeyLookup
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || line[0] == '#' {
				continue
			}
			fields := strings.Fields(line)
			marker := ""
			if strings.HasPrefix(fields[0], "@") {
				marker = fields[0]
				fields = fields[1:]
			}
			if len(fields) < 3 {
				continue
			}
			lineKey, err := base64.StdEncoding.DecodeString(fields[2])
			if err != nil {
				continue
			}
			switch marker {
			case "@revoked":
				if bytes.Equal(lineKey, key) {
					res.revoked = true
				}
				continue
			case "":
			default:
				continue // @cert-authority: certificates are not supported
			}
			if !hostPatternsMatch(fields[0], name) {
				continue
			}
			if !contains(res.types, fields[1]) {
				res.types = append(res.types, fields[1])
			}
			if fields[1] != keyType {
				continue
			}
			if bytes.Equal(lineKey, key) {
				res.match = true
			} else {
				res.changed = true
			}
		}
	}
	return res
}

// knownTypesFor lists the key types known_hosts has for name, so key
// exchange can prefer them (as OpenSSH does).
func knownTypesFor(files []string, name string) []string {
	return lookupKnownHosts(files, name, "", nil).types
}

// hostPatternsMatch matches a known_hosts host field: comma-separated
// patterns (with * and ?), negations (!pattern) and hashed |1| entries.
func hostPatternsMatch(field, name string) bool {
	if strings.HasPrefix(field, "|1|") {
		parts := strings.Split(field[3:], "|")
		if len(parts) != 2 {
			return false
		}
		salt, err1 := base64.StdEncoding.DecodeString(parts[0])
		want, err2 := base64.StdEncoding.DecodeString(parts[1])
		if err1 != nil || err2 != nil {
			return false
		}
		m := hmac.New(sha1.New, salt)
		m.Write([]byte(name))
		return hmac.Equal(m.Sum(nil), want)
	}
	matched := false
	for _, p := range strings.Split(field, ",") {
		neg := strings.HasPrefix(p, "!")
		if neg {
			p = p[1:]
		}
		if wildcardMatch(strings.ToLower(p), strings.ToLower(name)) {
			if neg {
				return false
			}
			matched = true
		}
	}
	return matched
}

// wildcardMatch matches s against a pattern with * and ?.
func wildcardMatch(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	switch pattern[0] {
	case '*':
		for i := 0; i <= len(s); i++ {
			if wildcardMatch(pattern[1:], s[i:]) {
				return true
			}
		}
		return false
	case '?':
		return s != "" && wildcardMatch(pattern[1:], s[1:])
	default:
		return s != "" && s[0] == pattern[0] && wildcardMatch(pattern[1:], s[1:])
	}
}

var knownHostsWriteMu sync.Mutex

// checkHostKey applies policy to the server's host key, appending it to
// file (the user's known_hosts) when a new host is accepted.
func checkHostKey(file string, readFiles []string, policy, host string, port int, keyType string, key []byte) error {
	if file == "" {
		return errors.New("sshnative: no known_hosts file (home directory unknown)")
	}
	name := knownHostName(host, port)
	res := lookupKnownHosts(readFiles, name, keyType, key)
	if res.revoked {
		return ErrHostKeyRevoked
	}
	if res.match {
		return nil
	}
	if res.changed {
		if policy == PolicyNo {
			return nil
		}
		return ErrHostKeyChanged
	}
	if policy == PolicyYes {
		return ErrHostKeyUnknown
	}
	return appendKnownHost(file, name, keyType, key)
}

func appendKnownHost(file, name, keyType string, key []byte) error {
	knownHostsWriteMu.Lock()
	defer knownHostsWriteMu.Unlock()
	// Another tunnel of the same pool may have added it meanwhile.
	if lookupKnownHosts([]string{file}, name, keyType, key).match {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return fmt.Errorf("sshnative: known_hosts dir: %w", err)
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("sshnative: open known_hosts: %w", err)
	}
	line := fmt.Sprintf("%s %s %s\n", name, keyType, base64.StdEncoding.EncodeToString(key))
	if st, err := f.Stat(); err == nil && st.Size() > 0 {
		// Keep the last line terminated even if it was not.
		buf := make([]byte, 1)
		if r, err := os.Open(file); err == nil {
			if _, err := r.ReadAt(buf, st.Size()-1); err == nil && buf[0] != '\n' {
				line = "\n" + line
			}
			r.Close()
		}
	}
	_, err = f.WriteString(line)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
