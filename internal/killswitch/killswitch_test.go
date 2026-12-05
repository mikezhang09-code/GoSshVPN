package killswitch

import (
	"net"
	"strings"
	"testing"
)

func mustRuleset(t *testing.T, p Params, mgmt []net.IP) string {
	t.Helper()
	rs, err := buildRuleset(p, mgmt)
	if err != nil {
		t.Fatalf("buildRuleset(%+v) error: %v", p, err)
	}
	return rs
}

func TestBuildRulesetMixedFamilies(t *testing.T) {
	mgmt := []net.IP{
		net.ParseIP("203.0.113.5"),
		net.ParseIP("2001:db8::5"),
		net.ParseIP("::ffff:198.51.100.9"), // IPv4-mapped: must stay IPv4
	}
	p := Params{
		Interface: "tun0",
		SSHHost:   "2001:db8::1",
		SSHPort:   2222,
		Direct: []string{
			"10.0.0.0/8",
			"2001:db8:1::/48",
			"192.0.2.0/24",
			"2001:db8:2::/48",
		},
		Kill: true,
	}
	rs := mustRuleset(t, p, mgmt)

	// SSH host: IPv6, narrowed to its SSH port.
	if !strings.Contains(rs, "ip6 daddr 2001:db8::1 tcp dport 2222 accept") {
		t.Errorf("missing narrowed IPv6 SSH-host rule:\n%s", rs)
	}
	if strings.Contains(rs, "ip6 daddr 2001:db8::1 accept") {
		t.Errorf("SSH host must not be excepted as a whole host:\n%s", rs)
	}
	// No IPv6 address may ever appear in an `ip daddr` rule: that is
	// the syntax error that failed the whole nft transaction (Grok 2).
	for _, line := range strings.Split(rs, "\n") {
		if strings.Contains(line, "ip daddr") && (strings.Contains(line, "2001:") || strings.Contains(line, "ip daddr ::")) {
			t.Errorf("IPv6 address in IPv4 rule: %q", line)
		}
		if strings.Contains(line, "ip6 daddr") && strings.Contains(line, "203.0.113") {
			t.Errorf("IPv4 address in IPv6 rule: %q", line)
		}
	}
	// Management peers split by family, narrowed to established SSH replies.
	for _, want := range []string{
		"ip daddr 203.0.113.5 tcp sport 22 ct state established accept",
		"ip6 daddr 2001:db8::5 tcp sport 22 ct state established accept",
		"ip daddr 198.51.100.9 tcp sport 22 ct state established accept",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing management-peer rule %q:\n%s", want, rs)
		}
	}
	// Direct CIDRs split by family, one rule each.
	for _, want := range []string{
		"ip daddr 10.0.0.0/8 accept",
		"ip daddr 192.0.2.0/24 accept",
		"ip6 daddr 2001:db8:1::/48 accept",
		"ip6 daddr 2001:db8:2::/48 accept",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing direct rule %q:\n%s", want, rs)
		}
	}
	// Port-22 rule is established-only now (Grok 11).
	if !strings.Contains(rs, "tcp sport 22 ct state established accept") {
		t.Errorf("missing established-only sport-22 rule:\n%s", rs)
	}
	if strings.Contains(rs, "\t\ttcp sport 22 accept\n") {
		t.Errorf("bare `tcp sport 22 accept` must be gone:\n%s", rs)
	}
	// DHCPv4 renewals are allowed.
	if !strings.Contains(rs, "udp sport 68 udp dport 67 accept") {
		t.Errorf("missing DHCPv4 rule:\n%s", rs)
	}
	if !strings.Contains(rs, "counter drop") {
		t.Errorf("missing final drop:\n%s", rs)
	}
}

func TestBuildRulesetIPv4SSHHost(t *testing.T) {
	rs := mustRuleset(t, Params{SSHHost: "158.247.219.151", Kill: true}, nil)
	if !strings.Contains(rs, "ip daddr 158.247.219.151 tcp dport 22 accept") {
		t.Errorf("missing narrowed IPv4 SSH-host rule (default port 22):\n%s", rs)
	}
	if strings.Contains(rs, "ip daddr 158.247.219.151 accept") {
		t.Errorf("SSH host must not be excepted as a whole host:\n%s", rs)
	}
}

func TestBuildRulesetRejectsInvalidInput(t *testing.T) {
	cases := []struct {
		name string
		p    Params
	}{
		{"hostname ssh host", Params{SSHHost: "example.com", Kill: true}},
		{"invalid ssh host", Params{SSHHost: "999.1.1.1", Kill: true}},
		{"cidr ssh host", Params{SSHHost: "1.2.3.4/24", Kill: true}},
		{"bad direct", Params{Direct: []string{"not-a-cidr"}, Kill: true}},
		{"direct hostname", Params{Direct: []string{"example.com"}, Kill: true}},
		{"direct v4 mask too long", Params{Direct: []string{"10.0.0.0/33"}, Kill: true}},
		{"direct v6 mask too long", Params{Direct: []string{"2001:db8::/129"}, Kill: true}},
		{"one bad direct among good", Params{Direct: []string{"10.0.0.0/8", "junk"}, Kill: true}},
		{"iface quote injection", Params{Interface: "tun0\"; evil", Kill: true}},
		{"iface slash", Params{Interface: "a/b", Kill: true}},
		{"iface too long", Params{Interface: "1234567890123456", Kill: true}},
		{"port too large", Params{SSHHost: "1.2.3.4", SSHPort: 70000, Kill: true}},
		{"port negative", Params{SSHHost: "1.2.3.4", SSHPort: -1, Kill: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildRuleset(tc.p, nil); err == nil {
				t.Errorf("buildRuleset(%+v) accepted invalid input, want error", tc.p)
			}
			if err := tc.p.Validate(); err == nil {
				t.Errorf("Validate(%+v) accepted invalid input, want error", tc.p)
			}
		})
	}
}

func TestBuildRulesetDirectBareIPAndMasking(t *testing.T) {
	rs := mustRuleset(t, Params{
		Direct: []string{
			"203.0.113.7",         // bare IPv4 -> /32
			"2001:db8::1",         // bare IPv6 -> /128
			"10.0.0.5/24",         // non-canonical -> masked to network
			"::ffff:10.1.0.0/120", // IPv4-mapped -> dotted IPv4 /24
		},
		Kill: true,
	}, nil)
	for _, want := range []string{
		"ip daddr 203.0.113.7/32 accept",
		"ip6 daddr 2001:db8::1/128 accept",
		"ip daddr 10.0.0.0/24 accept",
		"ip daddr 10.1.0.0/24 accept",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing direct rule %q:\n%s", want, rs)
		}
	}
}

func TestBuildRulesetOverlappingDirect(t *testing.T) {
	// Overlapping prefixes must both be emitted as separate rules:
	// an anonymous set would reject the overlap and fail the whole
	// transaction, so Direct is never rendered as a set.
	rs := mustRuleset(t, Params{
		Direct: []string{"10.0.0.0/8", "10.1.0.0/16"},
		Kill:   true,
	}, nil)
	for _, want := range []string{
		"ip daddr 10.0.0.0/8 accept",
		"ip daddr 10.1.0.0/16 accept",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing direct rule %q:\n%s", want, rs)
		}
	}
	if strings.Contains(rs, "ip daddr {") {
		t.Errorf("Direct must not be rendered as an anonymous set:\n%s", rs)
	}
}

func TestBuildRulesetBlockIPv6(t *testing.T) {
	// Kill off, block on (the default): IPv6 blackhole chain, and no
	// filtering chain.
	rs := mustRuleset(t, Params{BlockIPv6: true}, nil)
	if !strings.Contains(rs, "chain block_ipv6") {
		t.Errorf("missing block_ipv6 chain:\n%s", rs)
	}
	if !strings.Contains(rs, "meta nfproto ipv6 counter drop") {
		t.Errorf("missing IPv6 drop rule:\n%s", rs)
	}
	if strings.Contains(rs, "chain filtering") {
		t.Errorf("kill switch off must not install the filtering chain:\n%s", rs)
	}

	// Kill off, block off: an empty table, nothing dropped.
	rs = mustRuleset(t, Params{}, nil)
	if strings.Contains(rs, "chain ") {
		t.Errorf("kill off + block off must install no chain:\n%s", rs)
	}

	// Kill on: the filtering chain already drops non-excepted IPv6,
	// so no separate blackhole chain.
	rs = mustRuleset(t, Params{Kill: true, BlockIPv6: true}, nil)
	if strings.Contains(rs, "chain block_ipv6") {
		t.Errorf("kill on must not add a redundant block_ipv6 chain:\n%s", rs)
	}
	if !strings.Contains(rs, "chain filtering") {
		t.Errorf("kill on must install the filtering chain:\n%s", rs)
	}
}

func TestChainHasDrop(t *testing.T) {
	armed := "table inet sshvpn {\n" +
		"\tchain filtering {\n" +
		"\t\ttype filter hook output priority 0; policy accept;\n" +
		"\t\toifname \"lo\" accept\n" +
		"\t\tcounter packets 0 bytes 0 drop\n" +
		"\t}\n" +
		"}\n"
	if !chainHasDrop(armed, "filtering") {
		t.Errorf("armed filtering chain not recognised as having a drop")
	}

	// Grok 15: an empty filter chain with policy accept verifies as
	// armed under a substring check, but fails open.
	failOpen := "table inet sshvpn {\n" +
		"\tchain filtering {\n" +
		"\t\ttype filter hook output priority 0; policy accept;\n" +
		"\t\toifname \"lo\" accept\n" +
		"\t}\n" +
		"}\n"
	if chainHasDrop(failOpen, "filtering") {
		t.Errorf("fail-open filtering chain (no drop rule) must not count as armed")
	}

	// A drop in a different chain does not satisfy the check.
	otherChain := "table inet sshvpn {\n" +
		"\tchain filtering {\n" +
		"\t\ttype filter hook output priority 0; policy accept;\n" +
		"\t\toifname \"lo\" accept\n" +
		"\t}\n" +
		"\tchain block_ipv6 {\n" +
		"\t\ttype filter hook output priority 0; policy accept;\n" +
		"\t\tmeta nfproto ipv6 counter packets 0 bytes 0 drop\n" +
		"\t}\n" +
		"}\n"
	if chainHasDrop(otherChain, "filtering") {
		t.Errorf("drop in block_ipv6 must not satisfy the filtering check")
	}
	if !chainHasDrop(otherChain, "block_ipv6") {
		t.Errorf("drop in block_ipv6 chain not recognised")
	}
	if chainHasDrop(otherChain, "nonexistent") {
		t.Errorf("nonexistent chain must not count as having a drop")
	}
	if chainHasDrop("", "filtering") {
		t.Errorf("empty ruleset must not count as having a drop")
	}
}
