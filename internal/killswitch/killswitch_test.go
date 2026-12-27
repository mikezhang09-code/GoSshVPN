package killswitch

import (
	"fmt"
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
	// Direct CIDRs live in named interval sets, split by family, and
	// the chain references the sets (one rule per family).
	for _, want := range []string{
		"set direct_v4 {",
		"type ipv4_addr",
		"elements = { 10.0.0.0/8, 192.0.2.0/24 }",
		"ip daddr @direct_v4 accept",
		"set direct_v6 {",
		"type ipv6_addr",
		"elements = { 2001:db8:1::/48, 2001:db8:2::/48 }",
		"ip6 daddr @direct_v6 accept",
		"flags interval",
		"auto-merge",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing direct-set fragment %q:\n%s", want, rs)
		}
	}
	// No per-CIDR direct rules any more.
	if strings.Contains(rs, "ip daddr 10.0.0.0/8 accept") || strings.Contains(rs, "ip6 daddr 2001:db8:1::/48 accept") {
		t.Errorf("Direct must be rendered as named sets, not one rule per CIDR:\n%s", rs)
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
		"elements = { 10.0.0.0/24, 10.1.0.0/24, 203.0.113.7/32 }",
		"elements = { 2001:db8::1/128 }",
		"ip daddr @direct_v4 accept",
		"ip6 daddr @direct_v6 accept",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing direct-set fragment %q:\n%s", want, rs)
		}
	}
}

func TestBuildRulesetOverlappingDirect(t *testing.T) {
	// Overlapping prefixes must both land in the named interval set:
	// an anonymous set would reject the overlap and fail the whole
	// transaction, and one rule per CIDR does not scale — the named
	// set with `flags interval` + `auto-merge` is the fix.
	rs := mustRuleset(t, Params{
		Direct: []string{"10.0.0.0/8", "10.1.0.0/16"},
		Kill:   true,
	}, nil)
	for _, want := range []string{
		"set direct_v4 {",
		"flags interval",
		"auto-merge",
		"elements = { 10.0.0.0/8, 10.1.0.0/16 }",
		"ip daddr @direct_v4 accept",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing direct-set fragment %q:\n%s", want, rs)
		}
	}
	if strings.Contains(rs, "ip daddr {") {
		t.Errorf("Direct must not be rendered as an anonymous set:\n%s", rs)
	}
}

func TestBuildRulesetDirectDedupAndEmpty(t *testing.T) {
	// The same CIDR twice (in different forms) appears once in the set.
	rs := mustRuleset(t, Params{
		Direct: []string{"10.0.0.0/8", "10.0.0.0/8", "10.0.0.5/8"},
		Kill:   true,
	}, nil)
	if !strings.Contains(rs, "elements = { 10.0.0.0/8 }") {
		t.Errorf("duplicate direct CIDRs must collapse to one element:\n%s", rs)
	}
	// No Direct list: no set and no @ rule.
	rs = mustRuleset(t, Params{Kill: true}, nil)
	if strings.Contains(rs, "set direct_") || strings.Contains(rs, "@direct_") {
		t.Errorf("empty Direct list must not emit a set:\n%s", rs)
	}
	// v4-only Direct: no v6 set.
	rs = mustRuleset(t, Params{Direct: []string{"10.0.0.0/8"}, Kill: true}, nil)
	if strings.Contains(rs, "direct_v6") {
		t.Errorf("v4-only Direct must not emit a v6 set:\n%s", rs)
	}
}

// setElements extracts the element list of the (single) named set in
// a ruleset, for the scale test below.
func setElements(t *testing.T, rs string) []string {
	t.Helper()
	for _, line := range strings.Split(rs, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "elements = {") {
			continue
		}
		inner := strings.TrimPrefix(line, "elements = { ")
		inner = strings.TrimSuffix(inner, " }")
		if inner == "" {
			return nil
		}
		return strings.Split(inner, ", ")
	}
	t.Fatalf("no elements line in ruleset:\n%s", rs)
	return nil
}

func TestBuildRulesetDirectLarge(t *testing.T) {
	// A full-country-scale list: 8000 IPv4 CIDRs (with overlaps and
	// duplicates) plus 500 IPv6 CIDRs must render as two named sets
	// in one ruleset, with every element present exactly once.
	var direct []string
	for i := 0; i < 8000; i++ {
		// 10.<i/256>.<i%256>.0/24 — 8000 distinct /24s, plus a
		// covering /8 and duplicates to exercise overlap + dedup.
		direct = append(direct, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	direct = append(direct, "10.0.0.0/8", "10.0.0.0/8", "10.1.0.0/16")
	for i := 0; i < 500; i++ {
		direct = append(direct, fmt.Sprintf("2001:db8:%x::/48", i))
	}
	rs := mustRuleset(t, Params{Direct: direct, Kill: true}, nil)
	if !strings.Contains(rs, "set direct_v4 {") || !strings.Contains(rs, "set direct_v6 {") {
		t.Fatalf("large Direct list must render both named sets:\n%.500s", rs)
	}
	if !strings.Contains(rs, "ip daddr @direct_v4 accept") || !strings.Contains(rs, "ip6 daddr @direct_v6 accept") {
		t.Fatalf("large Direct list must render both @ rules:\n%.500s", rs)
	}
	if !strings.Contains(rs, "counter drop") {
		t.Fatalf("large ruleset must keep the final drop")
	}
	// Every element present exactly once: parse the v4 set (build a
	// v4-only ruleset for an unambiguous elements line) and count.
	v4only := append([]string{}, direct[:8003]...)
	rs4 := mustRuleset(t, Params{Direct: v4only, Kill: true}, nil)
	got := setElements(t, rs4)
	// 8000 /24s + the covering /8 + the /16, duplicates collapsed.
	if len(got) != 8002 {
		t.Fatalf("direct_v4 elements = %d, want 8002 (8000 /24 + /8 + /16)", len(got))
	}
	seen := map[string]bool{}
	for _, e := range got {
		if seen[e] {
			t.Fatalf("duplicate element %q in direct_v4 set", e)
		}
		seen[e] = true
	}
	if !seen["10.0.0.0/8"] || !seen["10.1.0.0/16"] || !seen["10.0.0.0/24"] || !seen["10.31.63.0/24"] {
		t.Fatalf("direct_v4 set is missing expected elements (have %d)", len(got))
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

// Overlay interfaces (Tailscale) are accepted in both chains, before the
// drop, and never duplicate the tunnel's own rule.
func TestRulesetAllowIfaces(t *testing.T) {
	rs := mustRuleset(t, Params{Interface: "tun0", SSHHost: "203.0.113.10", Kill: true,
		AllowIfaces: []string{"tailscale0", "tun0", "tailscale0"}}, nil)
	if n := strings.Count(rs, `oifname "tailscale0" accept`); n != 1 {
		t.Fatalf("tailscale0 accept rules = %d, want 1:\n%s", n, rs)
	}
	if n := strings.Count(rs, `oifname "tun0" accept`); n != 1 {
		t.Fatalf("tun0 accept rules = %d, want 1:\n%s", n, rs)
	}
	if strings.Index(rs, `oifname "tailscale0" accept`) > strings.Index(rs, "counter drop") {
		t.Fatalf("allow rule after the drop:\n%s", rs)
	}

	rs = mustRuleset(t, Params{Interface: "tun0", BlockIPv6: true, AllowIfaces: []string{"tailscale0"}}, nil)
	if !strings.Contains(rs, "chain block_ipv6") || strings.Index(rs, `oifname "tailscale0" accept`) > strings.Index(rs, "meta nfproto ipv6 counter drop") {
		t.Fatalf("block_ipv6 chain must accept tailscale0 before its drop:\n%s", rs)
	}

	rs = mustRuleset(t, Params{Interface: "tun0", Kill: true}, nil)
	if strings.Contains(rs, "tailscale0") {
		t.Fatalf("empty allow list must add no rule:\n%s", rs)
	}

	if _, err := buildRuleset(Params{Interface: "tun0", Kill: true, AllowIfaces: []string{`x" accept; drop`}}, nil); err == nil {
		t.Fatal("an interface name that breaks out of the quotes must be rejected")
	}
}
