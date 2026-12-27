// Package killswitch installs nftables rules that make the tunnel
// fail-closed.
//
// One chain lives in table inet sshvpn:
//   - filtering (filter hook, priority 0; only when the kill switch is
//     on): accepts loopback, DHCPv4 renewals, the SSH endpoint (TCP
//     only, on the configured SSH port), established replies of the
//     management SSH session, the tunnel interface and split-tunnel
//     direct destinations, allowed overlay interfaces (Tailscale), and
//     drops everything else. So if the tunnel dies, traffic is blocked,
//     not leaked out the normal interface.
//     Exceptions are split by address family: IPv4 uses `ip daddr`,
//     IPv6 uses `ip6 daddr` — a single IPv6 address in an `ip daddr`
//     rule fails the whole nft transaction.
//   - block_ipv6 (filter hook, priority 0; only when the kill switch
//     is off and tun.block_ipv6 is set, the default): drops all IPv6
//     output except to allowed overlay interfaces, so an IPv4-only
//     tunnel cannot leak IPv6 traffic past it.
//
// Routing itself is done by the main table (default via the TUN device),
// not by fwmark: an earlier fwmark design was verified not to work, since
// a mark applied in the nft route chain is set after the initial routing
// lookup and no re-route follows. The kill switch here is a backstop, not
// the routing mechanism.
//
// The table is removed on clean shutdown. Rules are written with `nft -f -`
// from a generated ruleset, so no state is kept in the process.
//
// Every value interpolated into the ruleset is validated up front
// (Params.Validate): an invalid SSH host, direct CIDR or interface name
// fails startup here instead of failing the nft transaction (or being
// resolved by nft at load time).
package killswitch

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"sshvpn/internal/log"
)

const tableName = "sshvpn"

// blockIPv6Chain is the chain that blackholes IPv6 when the kill switch
// is off (see Params.BlockIPv6).
const blockIPv6Chain = "block_ipv6"

// Params describes the exceptions to filtering.
type Params struct {
	Interface string   // tunnel interface name (e.g. tun0)
	SSHHost   string   // SSH endpoint IP (the tunnel itself)
	SSHPort   int      // SSH port (0 = 22)
	Direct    []string // split-tunnel direct CIDRs (or bare IPs)
	Kill      bool     // install the filter (drop) chain
	// BlockIPv6 installs the IPv6 blackhole chain when Kill is false,
	// so IPv6 traffic cannot bypass an IPv4-only tunnel. Ignored when
	// Kill is true: the filtering chain already drops non-excepted
	// IPv6 traffic.
	BlockIPv6 bool
	// AllowIfaces are overlay interfaces (e.g. tailscale0) accepted by
	// both chains. An overlay encrypts and re-sends its packets over
	// the default route, i.e. the tunnel, so its traffic is not a
	// leak; dropping it breaks the overlay and its DNS.
	AllowIfaces []string
}

// Validate checks that every value interpolated into the nft ruleset is
// well-formed, so a bad value fails startup with a clear error instead
// of failing the whole `nft -f` transaction (one bad exception rejects
// the entire ruleset) or being resolved by nft at load time. Callers
// must reject startup on error, not arm a partial ruleset.
func (p Params) Validate() error {
	if p.Interface != "" && !validIfaceName(p.Interface) {
		return fmt.Errorf("killswitch: interface %q is not a valid interface name", p.Interface)
	}
	for _, name := range p.AllowIfaces {
		if !validIfaceName(name) {
			return fmt.Errorf("killswitch: allowed interface %q is not a valid interface name", name)
		}
	}
	if p.SSHHost != "" && net.ParseIP(p.SSHHost) == nil {
		return fmt.Errorf("killswitch: ssh host %q is not an IP address", p.SSHHost)
	}
	if p.SSHPort < 0 || p.SSHPort > 65535 {
		return fmt.Errorf("killswitch: ssh port %d out of range", p.SSHPort)
	}
	for _, d := range p.Direct {
		if _, _, err := parseDirect(d); err != nil {
			return fmt.Errorf("killswitch: direct %q: %w", d, err)
		}
	}
	return nil
}

// validIfaceName reports whether s is a safe Linux interface name:
// 1-15 characters (IFNAMSIZ), no slash, whitespace, quote or other
// character that could break out of the quoted oifname in the ruleset.
var ifaceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func validIfaceName(s string) bool {
	return s != "." && s != ".." && ifaceNameRe.MatchString(s)
}

// parseDirect parses one Direct entry: a CIDR, or a bare IP (treated as
// a /32 or /128 host route). It returns the nft address family ("ip"
// or "ip6") and the canonical CIDR string for the rule. A non-canonical
// CIDR such as 10.0.0.5/24 is masked to 10.0.0.0/24; an IPv4-mapped
// IPv6 form is normalised to dotted-quad IPv4.
func parseDirect(s string) (family, cidr string, err error) {
	if _, n, err := net.ParseCIDR(s); err == nil {
		if n.IP.To4() != nil {
			return "ip", n.String(), nil
		}
		return "ip6", n.String(), nil
	}
	if ip := net.ParseIP(s); ip != nil {
		if ip.To4() != nil {
			return "ip", ip.String() + "/32", nil
		}
		return "ip6", ip.String() + "/128", nil
	}
	return "", "", fmt.Errorf("not an IP address or CIDR")
}

// familyOf returns the nft address family for an IP: "ip" for IPv4
// (including IPv4-mapped IPv6), "ip6" otherwise.
func familyOf(ip net.IP) string {
	if ip.To4() != nil {
		return "ip"
	}
	return "ip6"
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
//
// Arm is atomic: the old table (if any) is deleted and the new one
// created in a single `nft -f` transaction, so there is never a window
// with no rules. It never does Disarm-then-Arm: an earlier version did,
// and every restart passed through a window with the direct route
// restored and no filter table. After applying, Arm verifies the table
// actually exists (and the filtering chain when Kill is set) instead of
// trusting the nft exit code alone, retrying transient failures 3x with
// 2s backoff while the old table/route state is untouched. Only call
// Disarm on a clean shutdown; on a failed start the table stays armed
// (fail-closed).
func Arm(p Params, logger *log.Logger) error {
	// Validate before touching nft: a bad value must fail startup
	// here, not abort the transaction (and the previous table) after
	// the delete has been issued.
	rs, err := buildRuleset(p, ManagementPeers())
	if err != nil {
		return err
	}
	// Only include the delete when a table actually exists: deleting a
	// nonexistent table makes the whole `nft -f` transaction fail, which
	// would break a first start (no stale table yet). When a table does
	// exist, delete+create stay in one transaction (atomic replace).
	if TableExists() {
		rs = "delete table inet " + tableName + "\n" + rs
	}
	if err := applyRulesetWithRetry(rs, logger, p); err != nil {
		return err
	}
	return Verify(p)
}

// Rearm atomically replaces the table (delete + create in one nft
// transaction) so a config reload never leaves a window with no rules.
// It is the same atomic path Arm uses.
func Rearm(p Params, logger *log.Logger) error {
	if err := Arm(p, logger); err != nil {
		return err
	}
	return nil
}

// directSets splits the Direct list into canonical, deduplicated,
// sorted CIDR lists per family, for the named sets. parseDirect has
// already validated every entry (Params.Validate), so an error here
// is defensive only.
func directSets(direct []string) (v4, v6 []string, err error) {
	seen4 := map[string]bool{}
	seen6 := map[string]bool{}
	for _, d := range direct {
		family, cidr, err := parseDirect(d)
		if err != nil {
			return nil, nil, fmt.Errorf("killswitch: direct %q: %w", d, err)
		}
		if family == "ip" {
			if !seen4[cidr] {
				seen4[cidr] = true
				v4 = append(v4, cidr)
			}
		} else {
			if !seen6[cidr] {
				seen6[cidr] = true
				v6 = append(v6, cidr)
			}
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6, nil
}

// renderSet renders a named interval set. `flags interval` lets the
// set hold prefixes; `auto-merge` makes overlapping or adjacent
// elements merge on load instead of failing the transaction, so a
// full country list (~8000 CIDRs, overlaps included) loads in one
// transaction. An anonymous set rejects overlaps and fails the whole
// transaction; one rule per CIDR does not scale to that size.
func renderSet(sb *strings.Builder, name, typ string, elements []string) {
	fmt.Fprintf(sb, "\tset %s {\n", name)
	fmt.Fprintf(sb, "\t\ttype %s\n", typ)
	sb.WriteString("\t\tflags interval\n")
	sb.WriteString("\t\tauto-merge\n")
	fmt.Fprintf(sb, "\t\telements = { %s }\n", strings.Join(elements, ", "))
	sb.WriteString("\t}\n")
}

// buildRuleset renders the nft ruleset for p. mgmt is the management
// peers list (passed in so tests can control it; production callers
// pass ManagementPeers()). Every exception is split by address family:
// IPv4 rules use `ip daddr`, IPv6 rules use `ip6 daddr` — writing an
// IPv6 address into an `ip daddr` rule is a syntax error that fails
// the whole transaction.
func buildRuleset(p Params, mgmt []net.IP) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	sshPort := p.SSHPort
	if sshPort == 0 {
		sshPort = 22
	}
	var directV4, directV6 []string
	if p.Kill {
		var err error
		directV4, directV6, err = directSets(p.Direct)
		if err != nil {
			return "", err
		}
	}
	var sb strings.Builder
	sb.WriteString("table inet " + tableName + " {\n")
	// Named sets are defined at table level, before the chain that
	// references them. A set is emitted only when it has elements.
	if len(directV4) > 0 {
		renderSet(&sb, "direct_v4", "ipv4_addr", directV4)
	}
	if len(directV6) > 0 {
		renderSet(&sb, "direct_v6", "ipv6_addr", directV6)
	}
	if p.Kill {
		sb.WriteString("\tchain filtering {\n")
		sb.WriteString("\t\ttype filter hook output priority 0; policy accept;\n")
		sb.WriteString("\t\toifname \"lo\" accept\n")
		// DHCPv4 renewals: without this the client cannot renew its
		// lease once the filter is up.
		sb.WriteString("\t\tudp sport 68 udp dport 67 accept\n")
		if p.SSHHost != "" {
			// The SSH endpoint only, and only its SSH port: the
			// whole host used to be excepted, which let any service
			// on the VPS bypass the tunnel.
			ip := net.ParseIP(p.SSHHost)
			fmt.Fprintf(&sb, "\t\t%s daddr %s tcp dport %d accept\n", familyOf(ip), ip.String(), sshPort)
		}
		// Management SSH replies only: `ct state established` so a
		// local process that binds source port 22 cannot start new
		// flows past the filter.
		sb.WriteString("\t\ttcp sport 22 ct state established accept\n")
		for _, ip := range mgmt {
			// Pin the known peers explicitly, narrowed to the
			// same established-SSH-reply shape as the generic
			// rule above; the generic rule additionally covers a
			// management session that starts after arming.
			fmt.Fprintf(&sb, "\t\t%s daddr %s tcp sport 22 ct state established accept\n", familyOf(ip), ip.String())
		}
		if p.Interface != "" {
			fmt.Fprintf(&sb, "\t\toifname \"%s\" accept\n", p.Interface)
		}
		writeAllowIfaces(&sb, p)
		// Direct destinations via the named interval sets (see
		// renderSet): one rule per family, not one rule per CIDR.
		if len(directV4) > 0 {
			sb.WriteString("\t\tip daddr @direct_v4 accept\n")
		}
		if len(directV6) > 0 {
			sb.WriteString("\t\tip6 daddr @direct_v6 accept\n")
		}
		sb.WriteString("\t\tcounter drop\n")
		sb.WriteString("\t}\n")
	} else if p.BlockIPv6 {
		// Kill switch off: the IPv4 default still goes via the
		// tunnel, but nothing stops IPv6 traffic from leaving on
		// the normal interface, so blackhole it explicitly.
		sb.WriteString("\tchain " + blockIPv6Chain + " {\n")
		sb.WriteString("\t\ttype filter hook output priority 0; policy accept;\n")
		writeAllowIfaces(&sb, p)
		sb.WriteString("\t\tmeta nfproto ipv6 counter drop\n")
		sb.WriteString("\t}\n")
	}
	sb.WriteString("}\n")
	return sb.String(), nil
}

// writeAllowIfaces emits one accept rule per allowed overlay interface,
// skipping the tunnel interface itself (already accepted) and duplicates.
func writeAllowIfaces(sb *strings.Builder, p Params) {
	seen := map[string]bool{p.Interface: p.Interface != ""}
	for _, name := range p.AllowIfaces {
		if seen[name] {
			continue
		}
		seen[name] = true
		fmt.Fprintf(sb, "\t\toifname \"%s\" accept\n", name)
	}
}

func applyRuleset(rs string, logger *log.Logger, p Params) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rs)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft -f: %w: %s", err, strings.TrimSpace(string(out)))
	}
	logger.Info("killswitch armed", "kill", p.Kill, "direct", len(p.Direct), "allow_ifaces", p.AllowIfaces)
	return nil
}

// applyRulesetWithRetry applies a ruleset, retrying transient nft
// failures 3x with 2s backoff. The old table/route state is untouched
// while retrying, so a transient failure never leaves the machine
// unprotected. Callers must not have restored the direct route (or
// disarmed) before calling this.
func applyRulesetWithRetry(rs string, logger *log.Logger, p Params) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(2 * time.Second)
		}
		err = applyRuleset(rs, logger, p)
		if err == nil {
			return nil
		}
		logger.Warn("killswitch apply failed, retrying", "attempt", attempt+1, "err", err)
	}
	return fmt.Errorf("killswitch apply failed after 3 attempts: %w", err)
}

// TableExists reports whether the nft table currently exists.
func TableExists() bool {
	return exec.Command("nft", "list", "table", "inet", tableName).Run() == nil
}

// Verify confirms the ruleset is actually loaded: the table must exist,
// and the active chain must contain a drop rule. Checking only for the
// chain name is not enough: an empty filter chain with `policy accept`
// verifies as armed and fails open. The drop rule is the load-bearing
// part, so Verify looks for it inside the chain that is supposed to
// carry it (filtering when Kill is set, block_ipv6 otherwise).
func Verify(p Params) error {
	out, err := Ruleset()
	if err != nil {
		return fmt.Errorf("killswitch verify: table inet %s not listed: %w", tableName, err)
	}
	if p.Kill {
		if !chainHasDrop(out, "filtering") {
			return fmt.Errorf("killswitch verify: table inet %s filtering chain has no drop rule (fail-open)", tableName)
		}
		return nil
	}
	if p.BlockIPv6 && !chainHasDrop(out, blockIPv6Chain) {
		return fmt.Errorf("killswitch verify: table inet %s %s chain has no drop rule (fail-open)", tableName, blockIPv6Chain)
	}
	return nil
}

// chainHasDrop reports whether the named chain in a `nft list table`
// dump contains a drop rule. The scan is scoped to the chain: a drop
// in some other chain does not count.
func chainHasDrop(ruleset, chain string) bool {
	inChain := false
	for _, line := range strings.Split(ruleset, "\n") {
		t := strings.TrimSpace(line)
		if !inChain {
			if strings.HasPrefix(t, "chain "+chain+" ") || strings.HasPrefix(t, "chain "+chain+"{") {
				inChain = true
			}
			continue
		}
		if t == "}" {
			return false
		}
		if strings.Contains(t, "drop") {
			return true
		}
	}
	return false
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
