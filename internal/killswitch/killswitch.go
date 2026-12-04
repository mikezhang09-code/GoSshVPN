// Package killswitch installs nftables rules that make the tunnel
// fail-closed.
//
// One chain lives in table inet sshvpn:
//   - filtering (filter hook, priority 0; only when the kill switch is
//     on): accepts loopback, the SSH endpoint, the management SSH session,
//     the tunnel interface and split-tunnel direct destinations, and drops
//     everything else. So if the tunnel dies, traffic is blocked, not
//     leaked out the normal interface.
//
// Routing itself is done by the main table (default via the TUN device),
// not by fwmark: an earlier fwmark design was verified not to work, since
// a mark applied in the nft route chain is set after the initial routing
// lookup and no re-route follows. The kill switch here is a backstop, not
// the routing mechanism.
//
// The table is removed on clean shutdown. Rules are written with `nft -f -`
// from a generated ruleset, so no state is kept in the process.
package killswitch

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"sshvpn/internal/log"
)

const tableName = "sshvpn"

// Params describes the exceptions to filtering.
type Params struct {
	Interface string   // tunnel interface name (e.g. tun0)
	SSHHost   string   // SSH endpoint IP (the tunnel itself)
	Direct    []string // split-tunnel direct CIDRs
	Kill      bool     // install the filter (drop) chain
}

// ManagementPeers returns the remote IPs of established TCP connections to
// local port 22 (the management SSH sessions into this machine), parsed
// from /proc/net/tcp and /proc/net/tcp6. These peers must never be cut off
// by the kill switch or the tunnel marking.
func ManagementPeers() []net.IP {
	var peers []net.IP
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		peers = append(peers, mgmtPeersFrom(path)...)
	}
	return peers
}

func mgmtPeersFrom(path string) []net.IP {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var peers []net.IP
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		// fields[1] local addr, fields[2] remote addr, fields[3] state.
		localIP, localPort, ok := splitAddr(fields[1])
		if !ok || localPort != 22 {
			continue
		}
		_ = localIP
		if fields[3] != "01" { // ESTABLISHED
			continue
		}
		remoteIP, _, ok := splitAddr(fields[2])
		if !ok || remoteIP == nil {
			continue
		}
		if remoteIP.IsLoopback() || remoteIP.IsUnspecified() {
			continue
		}
		peers = append(peers, remoteIP)
	}
	return peers
}

// splitAddr parses a /proc/net/tcp{,6} address of the form HEXIP:HEXPORT.
// Each 4-byte group of the IP is little-endian.
func splitAddr(s string) (net.IP, int, bool) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return nil, 0, false
	}
	port, err := strconv.ParseInt(s[i+1:], 16, 32)
	if err != nil {
		return nil, 0, false
	}
	hexIP := s[:i]
	if len(hexIP) == 8 { // IPv4
		b := make([]byte, 4)
		for j := 0; j < 4; j++ {
			v, err := strconv.ParseUint(hexIP[j*2:j*2+2], 16, 8)
			if err != nil {
				return nil, 0, false
			}
			b[3-j] = byte(v)
		}
		return net.IP(b), int(port), true
	}
	if len(hexIP) == 32 { // IPv6
		b := make([]byte, 16)
		for g := 0; g < 4; g++ {
			for j := 0; j < 4; j++ {
				v, err := strconv.ParseUint(hexIP[g*8+j*2:g*8+j*2+2], 16, 8)
				if err != nil {
					return nil, 0, false
				}
				b[g*4+3-j] = byte(v)
			}
		}
		return net.IP(b), int(port), true
	}
	return nil, 0, false
}

// Arm installs the nft table with the filter chain when p.Kill is set.
// It first removes any stale table of the same name.
func Arm(p Params, logger *log.Logger) error {
	Disarm()
	return applyRuleset(buildRuleset(p), logger, p)
}

// Rearm atomically replaces the table (delete + create in one nft
// transaction) so a config reload never leaves a window with no rules.
func Rearm(p Params, logger *log.Logger) error {
	rs := "delete table inet " + tableName + "\n" + buildRuleset(p)
	return applyRuleset(rs, logger, p)
}

func buildRuleset(p Params) string {
	mgmt := ManagementPeers()
	var sb strings.Builder
	sb.WriteString("table inet " + tableName + " {\n")
	if p.Kill {
		sb.WriteString("\tchain filtering {\n")
		sb.WriteString("\t\ttype filter hook output priority 0; policy accept;\n")
		sb.WriteString("\t\toifname \"lo\" accept\n")
		if p.SSHHost != "" {
			fmt.Fprintf(&sb, "\t\tip daddr %s accept\n", p.SSHHost)
		}
		sb.WriteString("\t\ttcp sport 22 accept\n")
		for _, ip := range mgmt {
			fmt.Fprintf(&sb, "\t\tip daddr %s accept\n", ip.String())
		}
		if p.Interface != "" {
			fmt.Fprintf(&sb, "\t\toifname \"%s\" accept\n", p.Interface)
		}
		if len(p.Direct) > 0 {
			fmt.Fprintf(&sb, "\t\tip daddr { %s } accept\n", strings.Join(p.Direct, ", "))
		}
		sb.WriteString("\t\tcounter drop\n")
		sb.WriteString("\t}\n")
	}
	sb.WriteString("}\n")
	return sb.String()
}

func applyRuleset(rs string, logger *log.Logger, p Params) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rs)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft -f: %w: %s", err, strings.TrimSpace(string(out)))
	}
	logger.Info("killswitch armed", "kill", p.Kill, "direct", len(p.Direct))
	return nil
}

// Disarm removes the nft table (best effort).
func Disarm() {
	_ = exec.Command("nft", "delete", "table", "inet", tableName).Run()
}

// Ruleset returns the current ruleset (for verification/debugging).
func Ruleset() (string, error) {
	out, err := exec.Command("nft", "list", "table", "inet", tableName).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}
