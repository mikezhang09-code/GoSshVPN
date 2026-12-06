package killswitch

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- Validate / parseDirect / familyOf ----

func TestValidateEdgeCases(t *testing.T) {
	valid := []struct {
		name string
		p    Params
	}{
		{"empty params", Params{}},
		{"port zero means 22", Params{SSHPort: 0}},
		{"port max", Params{SSHPort: 65535}},
		{"empty interface", Params{Interface: ""}},
		{"interface with dash and dot", Params{Interface: "eth-0.1"}},
		{"interface 15 chars", Params{Interface: "123456789012345"}},
		{"interface underscore", Params{Interface: "tun_0"}},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.p.Validate(); err != nil {
				t.Errorf("Validate(%+v) = %v, want nil", tc.p, err)
			}
		})
	}

	invalid := []struct {
		name string
		p    Params
	}{
		{"port 65536", Params{SSHPort: 65536}},
		{"interface dot", Params{Interface: "."}},
		{"interface dotdot", Params{Interface: ".."}},
		{"interface 16 chars", Params{Interface: "1234567890123456"}},
		{"interface space", Params{Interface: "tun 0"}},
		{"interface newline", Params{Interface: "tun0\n; evil"}},
		{"interface unicode", Params{Interface: "tuné0"}},
		{"ssh host empty string is fine but hostname is not", Params{SSHHost: "localhost"}},
		{"ssh host with port", Params{SSHHost: "1.2.3.4:22"}},
		{"ssh host cidr", Params{SSHHost: "1.2.3.4/32"}},
		{"direct empty string", Params{Direct: []string{""}, Kill: true}},
		{"direct bare port", Params{Direct: []string{"10.0.0.1:80"}, Kill: true}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.p.Validate(); err == nil {
				t.Errorf("Validate(%+v) = nil, want error", tc.p)
			}
		})
	}
}

func TestParseDirect(t *testing.T) {
	cases := []struct {
		in     string
		family string
		cidr   string
	}{
		{"10.0.0.0/8", "ip", "10.0.0.0/8"},
		{"10.0.0.5/24", "ip", "10.0.0.0/24"},
		{"203.0.113.7", "ip", "203.0.113.7/32"},
		{"0.0.0.0/0", "ip", "0.0.0.0/0"},
		{"2001:db8::/32", "ip6", "2001:db8::/32"},
		{"2001:db8::1", "ip6", "2001:db8::1/128"},
		{"::ffff:10.1.0.0/120", "ip", "10.1.0.0/24"},
		{"::ffff:10.1.0.1", "ip", "10.1.0.1/32"},
		{"::/0", "ip6", "::/0"},
	}
	for _, tc := range cases {
		family, cidr, err := parseDirect(tc.in)
		if err != nil {
			t.Errorf("parseDirect(%q) error: %v", tc.in, err)
			continue
		}
		if family != tc.family || cidr != tc.cidr {
			t.Errorf("parseDirect(%q) = (%q, %q), want (%q, %q)", tc.in, family, cidr, tc.family, tc.cidr)
		}
	}
	for _, bad := range []string{"", "not-an-ip", "10.0.0.0/33", "2001:db8::/129", "example.com", "10.0.0.1/24/25"} {
		if _, _, err := parseDirect(bad); err == nil {
			t.Errorf("parseDirect(%q) = nil error, want error", bad)
		}
	}
}

func TestFamilyOf(t *testing.T) {
	cases := []struct {
		ip   string
		want string
	}{
		{"10.0.0.1", "ip"},
		{"2001:db8::1", "ip6"},
		{"::ffff:10.0.0.1", "ip"}, // IPv4-mapped IPv6 is IPv4
		{"::1", "ip6"},
	}
	for _, tc := range cases {
		if got := familyOf(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("familyOf(%s) = %q, want %q", tc.ip, got, tc.want)
		}
	}
}

func TestDirectSets(t *testing.T) {
	v4, v6, err := directSets([]string{
		"10.0.0.0/8",
		"10.0.0.5/8", // same network, different form: deduped
		"192.0.2.0/24",
		"2001:db8::/32",
		"2001:db8::/32", // duplicate
		"2001:db8:1::/48",
	})
	if err != nil {
		t.Fatalf("directSets: %v", err)
	}
	if len(v4) != 2 || v4[0] != "10.0.0.0/8" || v4[1] != "192.0.2.0/24" {
		t.Errorf("directSets v4 = %v, want [10.0.0.0/8 192.0.2.0/24] (sorted, deduped)", v4)
	}
	if len(v6) != 2 || v6[0] != "2001:db8:1::/48" || v6[1] != "2001:db8::/32" {
		t.Errorf("directSets v6 = %v, want [2001:db8:1::/48 2001:db8::/32] (sorted)", v6)
	}
	// An invalid entry is an error, not a skipped entry.
	if _, _, err := directSets([]string{"10.0.0.0/8", "junk"}); err == nil {
		t.Errorf("directSets(bad entry) = nil error, want error")
	}
	// Empty input gives empty (non-nil-safe) lists and no error.
	v4, v6, err = directSets(nil)
	if err != nil || len(v4) != 0 || len(v6) != 0 {
		t.Errorf("directSets(nil) = (%v, %v, %v), want empty lists", v4, v6, err)
	}
}

// ---- splitAddr and mgmtPeersFrom ----

func TestSplitAddr(t *testing.T) {
	cases := []struct {
		in       string
		wantIP   string
		wantPort int
	}{
		{"0100007F:0016", "127.0.0.1", 22},                             // IPv4 loopback :22
		{"00000000:0016", "0.0.0.0", 22},                               // IPv4 unspecified :22
		{"057100CB:1F90", "203.0.113.5", 8080},                         // IPv4, little-endian groups
		{"00000000000000000000000001000000:0016", "::1", 22},           // IPv6 loopback
		{"B80D0120000000000000000005000000:1F90", "2001:db8::5", 8080}, // IPv6
		{"00000000000000000000000000000000:0016", "::", 22},            // IPv6 unspecified
	}
	for _, tc := range cases {
		ip, port, ok := splitAddr(tc.in)
		if !ok {
			t.Errorf("splitAddr(%q) = not ok, want (%s, %d)", tc.in, tc.wantIP, tc.wantPort)
			continue
		}
		if ip.String() != tc.wantIP || port != tc.wantPort {
			t.Errorf("splitAddr(%q) = (%s, %d), want (%s, %d)", tc.in, ip, port, tc.wantIP, tc.wantPort)
		}
	}
	for _, bad := range []string{
		"",
		"no-colon",
		"0100007F",            // no port
		"0100007F:ZZZZ",       // bad port hex
		"0100:0016",           // IP too short (4 hex digits)
		"0100007F00:0016",     // IP too long (10 hex digits)
		"ZZ00007F:0016",       // bad IP hex
		"0100007F:0016:extra", // extra colon: port part is "extra"
	} {
		if _, _, ok := splitAddr(bad); ok {
			t.Errorf("splitAddr(%q) = ok, want not-ok", bad)
		}
	}
	// A port above 65535 still parses (the caller only checks
	// equality with 22), so document that splitAddr does not range
	// check ports.
	if _, port, ok := splitAddr("0100007F:10000"); !ok || port != 65536 {
		t.Errorf("splitAddr(0100007F:10000) = (%d, %v), want (65536, true)", port, ok)
	}
}

func TestMgmtPeersFrom(t *testing.T) {
	// A synthetic /proc/net/tcp: header, one good peer, and one row
	// of each kind that must be skipped.
	content := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:0016 057100CB:1F90 01 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n" + // ESTABLISHED to :22, remote 203.0.113.5 -> kept
		"   1: 0100007F:0016 0200007F:C000 01 00000000:00000000 00:00000000 00000000     0        0 12346 1 0000000000000000 100 0 0 10 0\n" + // loopback remote -> skipped
		"   2: 00000000:0016 057100CB:1F91 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1 0000000000000000 100 0 0 10 0\n" + // LISTEN, not ESTABLISHED -> skipped
		"   3: 00000000:0050 057100CB:1F90 01 00000000:00000000 00:00000000 00000000     0        0 12348 1 0000000000000000 100 0 0 10 0\n" + // local port 80, not 22 -> skipped
		"   4: 00000000:0016 00000000:1F90 01 00000000:00000000 00:00000000 00000000     0        0 12349 1 0000000000000000 100 0 0 10 0\n" + // unspecified remote -> skipped
		"   5: garbage line\n" + // too few fields -> skipped
		"   6: 00000000:0016 ZZZZ:1F90 01 00000000:00000000 00:00000000 00000000     0        0 12350 1 0000000000000000 100 0 0 10 0\n" // bad hex -> skipped
	path := filepath.Join(t.TempDir(), "tcp")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	peers := mgmtPeersFrom(path)
	if len(peers) != 1 || peers[0].String() != "203.0.113.5" {
		t.Fatalf("mgmtPeersFrom(tcp) = %v, want [203.0.113.5]", peers)
	}

	// A synthetic /proc/net/tcp6: one established IPv6 peer.
	content6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000000000000000000000000000:0016 B80D0120000000000000000005000000:1F90 01 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n" + // remote 2001:db8::5 -> kept
		"   1: 00000000000000000000000000000000:0016 00000000000000000000000001000000:1F90 01 00000000:00000000 00:00000000 00000000     0        0 12346 1 0000000000000000 100 0 0 10 0\n" // loopback remote ::1 -> skipped
	path6 := filepath.Join(t.TempDir(), "tcp6")
	if err := os.WriteFile(path6, []byte(content6), 0o644); err != nil {
		t.Fatal(err)
	}
	peers = mgmtPeersFrom(path6)
	if len(peers) != 1 || peers[0].String() != "2001:db8::5" {
		t.Fatalf("mgmtPeersFrom(tcp6) = %v, want [2001:db8::5]", peers)
	}

	// A missing file yields no peers, not an error (the /proc files
	// may not exist on a non-Linux host).
	if got := mgmtPeersFrom(filepath.Join(t.TempDir(), "missing")); len(got) != 0 {
		t.Errorf("mgmtPeersFrom(missing) = %v, want []", got)
	}
}

// ---- buildRuleset variants not covered by the existing tests ----

func TestBuildRulesetKillOffIgnoresDirect(t *testing.T) {
	// Kill off: the Direct list is not rendered at all — no named
	// sets, no @ rules — whether or not the IPv6 blackhole is on.
	for _, block := range []bool{false, true} {
		rs := mustRuleset(t, Params{Direct: []string{"10.0.0.0/8", "2001:db8::/32"}, BlockIPv6: block}, nil)
		if strings.Contains(rs, "direct") {
			t.Errorf("kill off (block=%v) must not render Direct:\n%s", block, rs)
		}
		if strings.Contains(rs, "chain filtering") {
			t.Errorf("kill off (block=%v) must not install filtering:\n%s", block, rs)
		}
	}
}

func TestBuildRulesetNoSSHHostNoInterface(t *testing.T) {
	// No SSH endpoint and no tunnel interface: the chain still has
	// loopback, DHCP, the established-only sport-22 rule and the
	// final drop, but no endpoint or oifname exceptions.
	rs := mustRuleset(t, Params{Kill: true}, nil)
	for _, want := range []string{
		"oifname \"lo\" accept",
		"udp sport 68 udp dport 67 accept",
		"tcp sport 22 ct state established accept",
		"counter drop",
		"chain filtering",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing fragment %q:\n%s", want, rs)
		}
	}
	if strings.Contains(rs, "tcp dport") {
		t.Errorf("no SSH host must not emit a dport rule:\n%s", rs)
	}
	if strings.Count(rs, "oifname") != 1 {
		t.Errorf("only the loopback oifname rule is expected:\n%s", rs)
	}
}

func TestBuildRulesetMgmtPeerRenderedAsIs(t *testing.T) {
	// buildRuleset renders whatever peers it is given, including a
	// loopback peer: the loopback/unspecified filtering lives in
	// mgmtPeersFrom, not here. This pins that split of duties.
	rs := mustRuleset(t, Params{Kill: true}, []net.IP{net.ParseIP("127.0.0.1")})
	if !strings.Contains(rs, "ip daddr 127.0.0.1 tcp sport 22 ct state established accept") {
		t.Errorf("management peer rule missing:\n%s", rs)
	}
	// Nil vs empty mgmt list: no peer rules either way.
	rs = mustRuleset(t, Params{Kill: true, Interface: "tun0"}, nil)
	if strings.Count(rs, "tcp sport 22") != 1 {
		t.Errorf("nil mgmt must leave exactly the generic sport-22 rule:\n%s", rs)
	}
	rs = mustRuleset(t, Params{Kill: true, Interface: "tun0"}, []net.IP{})
	if strings.Count(rs, "tcp sport 22") != 1 {
		t.Errorf("empty mgmt must leave exactly the generic sport-22 rule:\n%s", rs)
	}
}

func TestBuildRulesetSSHPortZeroDefaultsTo22(t *testing.T) {
	rs := mustRuleset(t, Params{SSHHost: "198.51.100.1", SSHPort: 0, Kill: true}, nil)
	if !strings.Contains(rs, "ip daddr 198.51.100.1 tcp dport 22 accept") {
		t.Errorf("SSHPort 0 must default to dport 22:\n%s", rs)
	}
}

// ---- chainHasDrop variants ----

func TestChainHasDropVariants(t *testing.T) {
	// Chain header without a space before '{' is also recognised.
	noSpace := "table inet sshvpn {\n\tchain filtering{\n\t\ttype filter hook output priority 0; policy accept;\n\t\tcounter drop\n\t}\n}\n"
	if !chainHasDrop(noSpace, "filtering") {
		t.Errorf("chainHasDrop missed a drop in a `chain filtering{` header")
	}
	// A chain named filtering2 must not satisfy a filtering check.
	other := "table inet sshvpn {\n\tchain filtering2 {\n\t\tcounter drop\n\t}\n}\n"
	if chainHasDrop(other, "filtering") {
		t.Errorf("chainHasDrop matched filtering2 for filtering")
	}
	if !chainHasDrop(other, "filtering2") {
		t.Errorf("chainHasDrop missed the drop in filtering2")
	}
	// A drop after the chain's closing brace belongs to no chain.
	afterClose := "table inet sshvpn {\n\tchain filtering {\n\t\ttype filter hook output priority 0; policy accept;\n\t}\n\tcounter drop\n}\n"
	if chainHasDrop(afterClose, "filtering") {
		t.Errorf("chainHasDrop counted a drop outside the chain")
	}
	// A drop on the chain header line itself does NOT count: the
	// scan sets inChain on that line and moves on, so only rule
	// lines inside the chain are checked. Real nft dumps never put
	// a rule on the header line, so this only pins the scan shape.
	headerDrop := "table inet sshvpn {\n\tchain filtering { counter drop }\n}\n"
	if chainHasDrop(headerDrop, "filtering") {
		t.Errorf("chainHasDrop counted a drop on the chain header line")
	}
}

// ---- Verify without a live table ----
//
// These tests need the absence of an armed table; they skip when one
// is present (e.g. a machine running sshvpn in TUN mode), so they
// never assert against live firewall state.

func TestVerifyFailsWithoutTable(t *testing.T) {
	if TableExists() {
		t.Skip("nft table inet sshvpn exists; cannot test the no-table path")
	}
	for _, p := range []Params{{Kill: true}, {BlockIPv6: true}, {}} {
		if err := Verify(p); err == nil {
			t.Errorf("Verify(%+v) = nil with no table, want error", p)
		} else if !strings.Contains(err.Error(), "not listed") {
			t.Errorf("Verify(%+v) error = %q, want it to mention the table is not listed", p, err)
		}
	}
}

// TestManagementPeersLive exercises the real ManagementPeers on this
// machine's /proc/net/tcp{,6}. Whatever it returns must satisfy the
// documented filter (no loopback, no unspecified); the point is the
// filter holds on live data, not the exact peer set, which depends
// on whether anyone is SSH'd in right now.
func TestManagementPeersLive(t *testing.T) {
	for _, ip := range ManagementPeers() {
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			t.Errorf("ManagementPeers returned %v, must exclude loopback/unspecified", ip)
		}
	}
}
