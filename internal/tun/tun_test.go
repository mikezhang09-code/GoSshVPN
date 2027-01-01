package tun

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"sshvpn/internal/log"
)

func TestRouteBatchScript(t *testing.T) {
	// Add: each route is deleted first (same spec), then added.
	got := routeBatchScript("add", []string{"10.0.0.0/8", "192.168.0.0/16"}, []string{"via", "192.168.1.1", "dev", "eth0"})
	want := "route del 10.0.0.0/8 via 192.168.1.1 dev eth0\n" +
		"route add 10.0.0.0/8 via 192.168.1.1 dev eth0\n" +
		"route del 192.168.0.0/16 via 192.168.1.1 dev eth0\n" +
		"route add 192.168.0.0/16 via 192.168.1.1 dev eth0\n"
	if got != want {
		t.Fatalf("routeBatchScript(add) =\n%s\nwant\n%s", got, want)
	}
	// Del: one line per route, no pre-delete.
	got = routeBatchScript("del", []string{"10.0.0.0/8", "192.168.0.0/16"}, []string{"via", "192.168.1.1", "dev", "eth0"})
	want = "route del 10.0.0.0/8 via 192.168.1.1 dev eth0\n" +
		"route del 192.168.0.0/16 via 192.168.1.1 dev eth0\n"
	if got != want {
		t.Fatalf("routeBatchScript(del) =\n%s\nwant\n%s", got, want)
	}
	// Device-only spec (no gateway) and bare spec (cleanup fallback).
	got = routeBatchScript("add", []string{"2001:db8::/32"}, []string{"dev", "eth0"})
	want = "route del 2001:db8::/32 dev eth0\nroute add 2001:db8::/32 dev eth0\n"
	if got != want {
		t.Fatalf("routeBatchScript(dev spec) =\n%s\nwant\n%s", got, want)
	}
	got = routeBatchScript("del", []string{"2001:db8::/32"}, nil)
	want = "route del 2001:db8::/32\n"
	if got != want {
		t.Fatalf("routeBatchScript(bare del) =\n%s\nwant\n%s", got, want)
	}
	// Empty list: empty script (caller skips the invocation).
	if got := routeBatchScript("add", nil, []string{"via", "1.2.3.4", "dev", "eth0"}); got != "" {
		t.Fatalf("routeBatchScript(empty) = %q, want empty", got)
	}
	// A full-country-scale script: one line per route (two per add),
	// no per-route fork.
	var big []string
	for i := 0; i < 8000; i++ {
		big = append(big, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	script := routeBatchScript("add", big, []string{"via", "192.168.1.1", "dev", "eth0"})
	if lines := strings.Count(script, "\n"); lines != 16000 {
		t.Fatalf("8000-route add script has %d lines, want 16000", lines)
	}
}

func TestFilterBatchErrors(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			"empty",
			"", "",
		},
		{
			// A duplicate add and a missing delete: both expected,
			// both dropped with their "Command failed" lines.
			"tolerable only",
			"RTNETLINK answers: File exists\nCommand failed -:2\nRTNETLINK answers: No such process\nCommand failed -:3\n",
			"",
		},
		{
			// A real failure is kept, tolerable lines around it dropped.
			"real failure kept",
			"RTNETLINK answers: File exists\nCommand failed -:1\nRTNETLINK answers: Network is unreachable\nCommand failed -:2\nRTNETLINK answers: No such process\nCommand failed -:3\n",
			"RTNETLINK answers: Network is unreachable\nCommand failed -:2",
		},
		{
			"missing device kept",
			"Cannot find device \"nonexistent0\"\nCommand failed -:1\n",
			"Cannot find device \"nonexistent0\"\nCommand failed -:1",
		},
		{
			// A tolerable line without a following "Command failed"
			// line (truncated stderr) is still dropped.
			"tolerable without trailer",
			"RTNETLINK answers: File exists\n",
			"",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := filterBatchErrors(tc.in); got != tc.want {
				t.Fatalf("filterBatchErrors(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSplitCIDRs(t *testing.T) {
	v4, v6 := splitCIDRs([]string{
		"10.0.0.0/8",
		"2001:db8::/32",
		"192.0.2.1",       // bare IPv4 -> /32
		"2001:db8::1",     // bare IPv6 -> /128
		"::ffff:10.1.0.0", // IPv4-mapped -> v4 /32
		"junk",            // unparseable -> v4 (fails visibly in `ip`)
	})
	wantV4 := []string{"10.0.0.0/8", "192.0.2.1/32", "10.1.0.0/32", "junk"}
	wantV6 := []string{"2001:db8::/32", "2001:db8::1/128"}
	if len(v4) != len(wantV4) || len(v6) != len(wantV6) {
		t.Fatalf("splitCIDRs = (%v, %v), want (%v, %v)", v4, v6, wantV4, wantV6)
	}
	for i := range wantV4 {
		if v4[i] != wantV4[i] {
			t.Fatalf("splitCIDRs v4 = %v, want %v", v4, wantV4)
		}
	}
	for i := range wantV6 {
		if v6[i] != wantV6[i] {
			t.Fatalf("splitCIDRs v6 = %v, want %v", v6, wantV6)
		}
	}
	if v4, v6 := splitCIDRs(nil); len(v4) != 0 || len(v6) != 0 {
		t.Fatalf("splitCIDRs(nil) = (%v, %v), want empty", v4, v6)
	}
}

func TestIsIPv6CIDR(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"10.0.0.0/8", false},
		{"1.2.3.4", false},
		{"2001:db8::/32", true},
		{"2001:db8::1", true},
		{"::ffff:10.0.0.1", false},
		{"junk", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isIPv6CIDR(tc.in); got != tc.want {
			t.Errorf("isIPv6CIDR(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestExceptionDests(t *testing.T) {
	got := exceptionDests("203.0.113.7", []string{"10.0.0.0/8"}, []net.IP{net.ParseIP("192.0.2.1"), nil, net.ParseIP("2001:db8::5")})
	want := []string{"203.0.113.7", "192.0.2.1", "2001:db8::5", "10.0.0.0/8"}
	if len(got) != len(want) {
		t.Fatalf("exceptionDests = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("exceptionDests = %v, want %v", got, want)
		}
	}
	if got := exceptionDests("", nil, nil); len(got) != 0 {
		t.Fatalf("exceptionDests(empty) = %v, want empty", got)
	}
}

func TestParseLinkState(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want string
	}{
		{"up", "4: veth-test@if5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP group default qlen 1000\n", "UP,BROADCAST,MULTICAST,UP,LOWER_UP"},
		{"down", "4: veth-test@if5: <BROADCAST,MULTICAST> mtu 1500 qdisc noqueue state DOWN group default qlen 1000\n", "DOWN,BROADCAST,MULTICAST"},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseLinkState(tc.out); got != tc.want {
				t.Fatalf("parseLinkState = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseRouteGet(t *testing.T) {
	cases := []struct {
		name    string
		out     string
		wantGW  string
		wantDev string
		wantErr bool
	}{
		{
			"via gateway",
			"158.247.219.151 via 10.200.0.1 dev veth-test src 10.200.0.2 uid 0\n    cache\n",
			"10.200.0.1", "veth-test", false,
		},
		{
			"directly connected",
			"10.0.0.5 dev eth0 src 10.0.0.5 uid 0\n    cache\n",
			"", "eth0", false,
		},
		{"unreachable", "RTNETLINK answers: Network is unreachable\n", "", "", true},
		{"empty", "", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw, dev, err := parseRouteGet(tc.out)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got gw=%v dev=%q", gw, dev)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var wantGW net.IP
			if tc.wantGW != "" {
				wantGW = net.ParseIP(tc.wantGW)
			}
			if (gw == nil) != (wantGW == nil) || (gw != nil && !gw.Equal(wantGW)) {
				t.Fatalf("gateway = %v, want %v", gw, wantGW)
			}
			if dev != tc.wantDev {
				t.Fatalf("device = %q, want %q", dev, tc.wantDev)
			}
		})
	}
}

func TestParseDefaultRoute(t *testing.T) {
	cases := []struct {
		name    string
		out     string
		wantGW  string
		wantDev string
		wantErr bool
	}{
		{
			"via gateway",
			"default via 192.168.1.1 dev eth0 proto dhcp metric 100\n",
			"192.168.1.1", "eth0", false,
		},
		{
			"device only (tun default)",
			"default dev tun0 scope link\n",
			"", "tun0", false,
		},
		{
			"device only (point-to-point)",
			"default dev eth0 scope link\n",
			"", "eth0", false,
		},
		{
			"device only (ppp)",
			"default dev ppp0 proto kernel scope link src 10.64.64.1\n",
			"", "ppp0", false,
		},
		{
			// First default line wins, even when it has no gateway
			// and a later line does (Setup runs after CleanupAll
			// removed the stale tun0 default, so this is the
			// pre-TUN table; the fingerprint scan picks the first
			// gatewayed default separately).
			"first default wins (tun0 dev-only)",
			"default dev tun0 scope link\ndefault via 10.0.0.1 dev eth0 proto dhcp metric 100\n",
			"", "tun0", false,
		},
		{
			"multiple lines",
			"default via 10.0.0.1 dev ens3 proto static\n10.0.0.0/24 dev ens3 proto kernel scope link src 10.0.0.5\n",
			"10.0.0.1", "ens3", false,
		},
		{
			// IPv6 default routes parse identically: DefaultRoute6
			// feeds on the same parser.
			"v6 via gateway",
			"default via fd8b:4f84:7d32:99::1 dev host0 metric 1024 pref medium\n",
			"fd8b:4f84:7d32:99::1", "host0", false,
		},
		{
			"v6 device only",
			"default dev eth0 proto ra metric 1024\n",
			"", "eth0", false,
		},
		{"no default", "10.0.0.0/24 dev ens3 proto kernel scope link src 10.0.0.5\n", "", "", true},
		{"empty", "", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw, dev, err := parseDefaultRoute(tc.out)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got gw=%v dev=%q", gw, dev)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var wantGW net.IP
			if tc.wantGW != "" {
				wantGW = net.ParseIP(tc.wantGW)
			}
			if (gw == nil) != (wantGW == nil) || (gw != nil && !gw.Equal(wantGW)) {
				t.Fatalf("gateway = %v, want %v", gw, wantGW)
			}
			if dev != tc.wantDev {
				t.Fatalf("device = %q, want %q", dev, tc.wantDev)
			}
		})
	}
}

func TestExceptionRouteArgs(t *testing.T) {
	cases := []struct {
		name  string
		gw    string
		iface string
		want  []string
	}{
		{"via gateway pins device", "192.168.1.1", "eth0", []string{"via", "192.168.1.1", "dev", "eth0"}},
		{"via gateway, no iface", "192.168.1.1", "", []string{"via", "192.168.1.1"}},
		{"no gateway uses device", "", "eth0", []string{"dev", "eth0"}},
		{"no gateway ppp", "", "ppp0", []string{"dev", "ppp0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gw net.IP
			if tc.gw != "" {
				gw = net.ParseIP(tc.gw)
			}
			got := exceptionRouteArgs(gw, tc.iface)
			if len(got) != len(tc.want) {
				t.Fatalf("exceptionRouteArgs = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("exceptionRouteArgs = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// TestRebuildExceptionsRefusesTunDevice verifies the flap-regression
// guard: when the watcher reports the TUN device itself as the
// physical device (gateway momentarily nil mid-flap) and no real
// interface is recorded, RebuildExceptions must refuse to install a
// route the kernel would resolve via tun0, instead of wedging the
// tunnel with `via <gw> dev tun0`.
func TestRebuildExceptionsRefusesTunDevice(t *testing.T) {
	d := &Device{Name: "tun0", gateway: net.ParseIP("10.200.0.1"), iface: "", log: log.New(log.ErrorLevel)}
	if err := d.RebuildExceptions(nil, "tun0", "203.0.113.7", nil, nil); err == nil {
		t.Fatalf("RebuildExceptions(nil, tun0) = nil, want an error refusing a tun0 route")
	}
}

func TestReadStateFile(t *testing.T) {
	cases := []struct {
		name       string
		content    string
		wantOK     bool
		wantGW     string
		wantIface  string
		wantGW6    string
		wantIface6 string
		wantExc    []string
		wantOwner  int
		wantKill   bool
	}{
		{
			"gateway with comments and exceptions",
			"192.168.1.1\n# owner_pid=1234\n# profile=test\n# kill_switch=true\n# started=2026-12-05T00:00:00Z\n1.2.3.4/32\n10.0.0.0/8\n",
			true, "192.168.1.1", "", "", "", []string{"1.2.3.4/32", "10.0.0.0/8"}, 1234, true,
		},
		{
			"gateway with IPv6 gateway comments",
			"192.168.1.1\n# iface=eth0\n# gateway6=fd8b:4f84:7d32:99::1\n# iface6=host0\n# owner_pid=1234\n1.2.3.4/32\n2001:db8::/32\n",
			true, "192.168.1.1", "eth0", "fd8b:4f84:7d32:99::1", "host0", []string{"1.2.3.4/32", "2001:db8::/32"}, 1234, false,
		},
		{
			"none gateway with iface",
			"none\n# iface=ppp0\n# owner_pid=99\n1.2.3.4/32\n",
			true, "", "ppp0", "", "", []string{"1.2.3.4/32"}, 99, false,
		},
		{
			"old style gateway only, no comments",
			"10.0.0.1\n",
			true, "10.0.0.1", "", "", "", nil, 0, false,
		},
		{
			"comments only, no gateway line",
			"# owner_pid=1\n",
			false, "", "", "", "", nil, 0, false,
		},
		{
			"corrupt first line",
			"garbage\n1.2.3.4/32\n",
			false, "", "", "", "", nil, 0, false,
		},
		{
			"empty file",
			"",
			false, "", "", "", "", nil, 0, false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state")
			if err := os.WriteFile(path, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			st, ok := readStateFile(path)
			if ok != tc.wantOK {
				t.Fatalf("readStateFile ok = %v, want %v", ok, tc.wantOK)
			}
			if !tc.wantOK {
				return
			}
			var wantGW net.IP
			if tc.wantGW != "" {
				wantGW = net.ParseIP(tc.wantGW)
			}
			if (st.Gateway == nil) != (wantGW == nil) || (st.Gateway != nil && !st.Gateway.Equal(wantGW)) {
				t.Fatalf("gateway = %v, want %v", st.Gateway, wantGW)
			}
			if st.Iface != tc.wantIface {
				t.Fatalf("iface = %q, want %q", st.Iface, tc.wantIface)
			}
			var wantGW6 net.IP
			if tc.wantGW6 != "" {
				wantGW6 = net.ParseIP(tc.wantGW6)
			}
			if (st.Gateway6 == nil) != (wantGW6 == nil) || (st.Gateway6 != nil && !st.Gateway6.Equal(wantGW6)) {
				t.Fatalf("gateway6 = %v, want %v", st.Gateway6, wantGW6)
			}
			if st.Iface6 != tc.wantIface6 {
				t.Fatalf("iface6 = %q, want %q", st.Iface6, tc.wantIface6)
			}
			if len(st.Exceptions) != len(tc.wantExc) {
				t.Fatalf("exceptions = %v, want %v", st.Exceptions, tc.wantExc)
			}
			for i := range st.Exceptions {
				if st.Exceptions[i] != tc.wantExc[i] {
					t.Fatalf("exceptions = %v, want %v", st.Exceptions, tc.wantExc)
				}
			}
			if st.OwnerPID != tc.wantOwner {
				t.Fatalf("owner pid = %d, want %d", st.OwnerPID, tc.wantOwner)
			}
			if st.KillSwitch != tc.wantKill {
				t.Fatalf("kill switch = %v, want %v", st.KillSwitch, tc.wantKill)
			}
		})
	}
}

func TestWriteReadStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")

	// Gateway case.
	d := &Device{gateway: net.ParseIP("192.168.1.1"), iface: "eth0", gateway6: net.ParseIP("fd8b:4f84:7d32:99::1"), iface6: "host0", exceptions: []string{"1.2.3.4/32", "10.0.0.0/8"}}
	d.SetOwner(1234, "test", true)
	d.writeStateTo(path)
	st, ok := readStateFile(path)
	if !ok {
		t.Fatal("readStateFile returned not-ok for gateway state")
	}
	if st.Gateway == nil || !st.Gateway.Equal(net.ParseIP("192.168.1.1")) {
		t.Fatalf("gateway = %v, want 192.168.1.1", st.Gateway)
	}
	if st.Iface != "eth0" {
		t.Fatalf("iface = %q, want eth0", st.Iface)
	}
	if st.Gateway6 == nil || !st.Gateway6.Equal(net.ParseIP("fd8b:4f84:7d32:99::1")) {
		t.Fatalf("gateway6 = %v, want fd8b:4f84:7d32:99::1", st.Gateway6)
	}
	if st.Iface6 != "host0" {
		t.Fatalf("iface6 = %q, want host0", st.Iface6)
	}
	if len(st.Exceptions) != 2 || st.Exceptions[0] != "1.2.3.4/32" || st.Exceptions[1] != "10.0.0.0/8" {
		t.Fatalf("exceptions = %v", st.Exceptions)
	}
	if st.OwnerPID != 1234 || st.Profile != "test" || !st.KillSwitch {
		t.Fatalf("owner = %d/%q kill=%v", st.OwnerPID, st.Profile, st.KillSwitch)
	}

	// No-gateway case: line 1 must be "none" (never "<nil>"), the
	// interface in the comment, and the CIDRs still parsed as
	// exceptions rather than swallowed as a gateway line.
	d2 := &Device{iface: "ppp0", exceptions: []string{"1.2.3.4/32"}}
	d2.writeStateTo(path)
	st, ok = readStateFile(path)
	if !ok {
		t.Fatal("readStateFile returned not-ok for no-gateway state")
	}
	if st.Gateway != nil {
		t.Fatalf("gateway = %v, want nil", st.Gateway)
	}
	if st.Iface != "ppp0" {
		t.Fatalf("iface = %q, want ppp0", st.Iface)
	}
	if len(st.Exceptions) != 1 || st.Exceptions[0] != "1.2.3.4/32" {
		t.Fatalf("exceptions = %v, want [1.2.3.4/32]", st.Exceptions)
	}
}

func TestShouldFire(t *testing.T) {
	// Fingerprint with the exception route present (healthy TUN).
	up := networkFingerprint{sshGW: "10.200.0.1", sshDev: "veth-test", addr: "10.200.0.2", link: "UP,BROADCAST,MULTICAST,UP,LOWER_UP", excRoute: "158.247.219.151 via 10.200.0.1 dev veth-test"}
	// Same signals, but the kernel flushed the exception route when
	// the link went down (and the lookup falls through to tun0).
	down := networkFingerprint{sshDev: "tun0", addr: "10.8.0.1", link: "UP,BROADCAST,MULTICAST,UP,LOWER_UP", defRoutes: "default dev tun0 scope link", excRoute: ""}
	cases := []struct {
		name              string
		prev              networkFingerprint
		next              networkFingerprint
		watchMissingRoute bool
		want              bool
	}{
		{"unchanged with route", up, up, true, false},
		{"route vanished", up, down, true, true},
		{"route still missing (flap trap)", down, down, true, true},
		{"route restored", down, up, true, true},
		{"route missing, not watching (proxy mode)", down, down, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldFire(tc.prev, tc.next, tc.watchMissingRoute); got != tc.want {
				t.Fatalf("shouldFire = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGatewayStateFileForProfile(t *testing.T) {
	cases := []struct {
		profile string
		want    string
	}{
		{"", "/run/sshvpn-tun-gateway"},
		{"seoul", "/run/sshvpn-seoul-tun-gateway"},
		{"seoul-tun", "/run/sshvpn-seoul-tun-tun-gateway"},
		{"a/b", "/run/sshvpn-a-b-tun-gateway"},
		{"../etc", "/run/sshvpn-etc-tun-gateway"},
	}
	for _, tc := range cases {
		if got := GatewayStateFile(tc.profile); got != tc.want {
			t.Errorf("GatewayStateFile(%q) = %q, want %q", tc.profile, got, tc.want)
		}
	}
}

func TestSetOwnerStateFile(t *testing.T) {
	d := &Device{}
	d.SetOwner(1234, "seoul", true)
	if d.stateFile != "/run/sshvpn-seoul-tun-gateway" {
		t.Fatalf("stateFile = %q, want /run/sshvpn-seoul-tun-gateway", d.stateFile)
	}
	if d.stateFileOrDefault() != "/run/sshvpn-seoul-tun-gateway" {
		t.Fatalf("stateFileOrDefault = %q", d.stateFileOrDefault())
	}
	// Empty profile keeps the historical path.
	d2 := &Device{}
	d2.SetOwner(1234, "", true)
	if d2.stateFile != "/run/sshvpn-tun-gateway" {
		t.Fatalf("stateFile = %q, want /run/sshvpn-tun-gateway", d2.stateFile)
	}
	// No SetOwner at all: the fallback is the historical path.
	d3 := &Device{}
	if d3.stateFileOrDefault() != "/run/sshvpn-tun-gateway" {
		t.Fatalf("stateFileOrDefault = %q", d3.stateFileOrDefault())
	}
}

// writeOwnerState writes a minimal state file naming ownerPID.
func writeOwnerState(t *testing.T, pid int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state")
	content := fmt.Sprintf("192.168.1.1\n# owner_pid=%d\n# profile=test\n", pid)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStateOwnerAliveAt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TUN state files are Linux-only")
	}
	// Missing file: no owner.
	if alive, pid := stateOwnerAliveAt(filepath.Join(t.TempDir(), "missing")); alive || pid != 0 {
		t.Fatalf("stateOwnerAliveAt(missing) = (%v, %d), want (false, 0)", alive, pid)
	}

	// State file with no owner pid: no owner.
	path := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(path, []byte("192.168.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if alive, pid := stateOwnerAliveAt(path); alive || pid != 0 {
		t.Fatalf("stateOwnerAliveAt(no owner) = (%v, %d), want (false, 0)", alive, pid)
	}

	// Owner pid is a live but unrelated process (sleep): the pid
	// alone must not count — this is the PID-reuse guard. Without
	// the cmdline check this case returns true.
	sleep := exec.Command("sleep", "60")
	if err := sleep.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() { _ = sleep.Process.Kill() }()
	path = writeOwnerState(t, sleep.Process.Pid)
	if alive, pid := stateOwnerAliveAt(path); alive {
		t.Fatalf("stateOwnerAliveAt(sleep owner %d) = true, want false", pid)
	}

	// Owner pid is dead: not alive.
	done := exec.Command("true")
	if err := done.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	path = writeOwnerState(t, done.Process.Pid)
	if alive, pid := stateOwnerAliveAt(path); alive {
		t.Fatalf("stateOwnerAliveAt(dead owner %d) = true, want false", pid)
	}

	// Owner pid really is an sshvpn process: alive. bash exec -a
	// runs sleep with argv[0] "sshvpn".
	svpn := exec.Command("bash", "-c", "exec -a sshvpn sleep 300")
	if err := svpn.Start(); err != nil {
		t.Fatalf("start sshvpn sleeper: %v", err)
	}
	defer func() { _ = svpn.Process.Kill() }()
	// Wait until the exec has happened: bash starts with its own
	// cmdline ("bash -c ...") and only becomes "sshvpn" once it
	// execs into sleep, so a merely non-empty cmdline is not
	// enough.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", svpn.Process.Pid)); err == nil && len(b) > 7 && string(b[:7]) == "sshvpn\x00" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sshvpn sleeper pid %d never got a cmdline", svpn.Process.Pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
	path = writeOwnerState(t, svpn.Process.Pid)
	if alive, pid := stateOwnerAliveAt(path); !alive || pid != svpn.Process.Pid {
		t.Fatalf("stateOwnerAliveAt(sshvpn owner) = (%v, %d), want (true, %d)", alive, pid, svpn.Process.Pid)
	}
}

// TestNetworkFingerprintLocalFault (Sprint D, D4-c): the watcher
// reports a local-path fault when the managed exception route is
// missing (the kernel flushed it when the link went down — the
// flap-trap condition), or when the physical interface itself
// reports DOWN. A missing route means nothing in proxy-only mode,
// where no exception route is ever installed; a down interface
// means the local path is down in either mode.
func TestNetworkFingerprintLocalFault(t *testing.T) {
	up := networkFingerprint{sshGW: "10.200.0.1", sshDev: "veth-test", addr: "10.200.0.2", link: "UP,BROADCAST,MULTICAST,UP,LOWER_UP", excRoute: "158.247.219.151 via 10.200.0.1 dev veth-test"}
	routeGone := networkFingerprint{sshDev: "tun0", addr: "10.8.0.1", link: "UP,BROADCAST,MULTICAST,UP,LOWER_UP", defRoutes: "default dev tun0 scope link", excRoute: ""}
	linkDown := networkFingerprint{sshGW: "10.200.0.1", sshDev: "veth-test", addr: "10.200.0.2", link: "DOWN,BROADCAST,MULTICAST", excRoute: "158.247.219.151 via 10.200.0.1 dev veth-test"}
	noLinkInfo := networkFingerprint{sshDev: "tun0", excRoute: "x"}
	cases := []struct {
		name  string
		fp    networkFingerprint
		watch bool
		want  bool
	}{
		{"healthy", up, true, false},
		{"route missing (flap trap)", routeGone, true, true},
		{"route missing, proxy mode", routeGone, false, false},
		{"link down, route present", linkDown, true, true},
		{"link down, proxy mode", linkDown, false, true},
		{"no link info", noLinkInfo, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.fp.localFault(tc.watch); got != tc.want {
				t.Fatalf("localFault(watch=%v) = %v, want %v", tc.watch, got, tc.want)
			}
		})
	}
}

// TestWatchNetworkChangesReportsLocalFault (Sprint D, D4-c): drives
// the real watcher against this machine's routing table. With no
// SSH host and route-watching on, the exception route is always
// missing, so the flap trap fires on every tick and each fire
// reports a local fault; with route-watching off and a stable
// fingerprint, it never fires at all. The `ip` lookups are
// read-only; the test asserts only on the fire/fault signal, not
// on any particular route or gateway.
func TestWatchNetworkChangesReportsLocalFault(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	faults := make(chan bool, 16)
	go WatchNetworkChanges(ctx, 50*time.Millisecond, "", true, func(_ net.IP, _ string, localFault bool) {
		faults <- localFault
	})
	select {
	case fault := <-faults:
		if !fault {
			t.Fatal("watcher fire with a missing exception route reported localFault=false, want true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not fire with a missing exception route")
	}
	cancel()

	// Route-watching off: a stable fingerprint never fires.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	fired := make(chan struct{}, 1)
	go WatchNetworkChanges(ctx2, 50*time.Millisecond, "", false, func(_ net.IP, _ string, _ bool) {
		fired <- struct{}{}
	})
	select {
	case <-fired:
		t.Fatal("watcher fired with route-watching off and a stable fingerprint")
	case <-ctx2.Done():
	}
}

func TestParseDefaultRouteSpec(t *testing.T) {
	cases := []struct {
		name, out string
		want      []string
	}{
		{"dhcp attributes kept",
			"default via 192.0.2.1 dev enp1s0 proto dhcp src 192.0.2.223 metric 1002 \n",
			[]string{"via", "192.0.2.1", "dev", "enp1s0", "proto", "dhcp", "src", "192.0.2.223", "metric", "1002"}},
		{"display-only flags dropped",
			"default via 10.0.0.1 dev eth0 proto static metric 100 linkdown onlink\n",
			[]string{"via", "10.0.0.1", "dev", "eth0", "proto", "static", "metric", "100", "onlink"}},
		{"gateway line wins over earlier device-only line",
			"default dev tun0 scope link\ndefault via 10.0.0.1 dev eth0 metric 600\n",
			[]string{"via", "10.0.0.1", "dev", "eth0", "metric", "600"}},
		{"device-only default", "default dev ppp0 scope link\n", []string{"dev", "ppp0", "scope", "link"}},
		{"no default", "10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.2\n", nil},
	}
	for _, tc := range cases {
		got := parseDefaultRouteSpec(tc.out)
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSpecMatches(t *testing.T) {
	spec := []string{"via", "192.0.2.1", "dev", "enp1s0", "metric", "1002"}
	gw := net.ParseIP("192.0.2.1")
	if !specMatches(spec, gw, "enp1s0") {
		t.Error("same gateway and device: want match")
	}
	if specMatches(spec, net.ParseIP("192.0.2.254"), "enp1s0") {
		t.Error("gateway changed: want no match")
	}
	if specMatches(spec, gw, "wlan0") {
		t.Error("device changed: want no match")
	}
	if specMatches(spec, nil, "enp1s0") {
		t.Error("recorded via, no gateway now: want no match")
	}
	if !specMatches([]string{"dev", "ppp0", "scope", "link"}, nil, "ppp0") {
		t.Error("device-only route, same device: want match")
	}
}

func TestStateRoundTripDefaultRoute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	d := &Device{gateway: net.ParseIP("192.0.2.1"), iface: "enp1s0", exceptions: []string{"198.51.100.7/32"},
		origDefault: []string{"via", "192.0.2.1", "dev", "enp1s0", "proto", "dhcp", "metric", "1002"}}
	d.writeStateTo(path)
	st, ok := readStateFile(path)
	if !ok {
		t.Fatal("readStateFile not ok")
	}
	if strings.Join(st.DefaultRoute, " ") != strings.Join(d.origDefault, " ") {
		t.Fatalf("DefaultRoute = %q, want %q", st.DefaultRoute, d.origDefault)
	}
	if len(st.Exceptions) != 1 || st.Exceptions[0] != "198.51.100.7/32" {
		t.Fatalf("exceptions = %v (default_route must not leak into them)", st.Exceptions)
	}
	// A state file from before the field: no default route, still ok.
	if err := os.WriteFile(path, []byte("192.0.2.1\n# iface=enp1s0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, ok := readStateFile(path); !ok || st.DefaultRoute != nil {
		t.Fatalf("old state file: ok=%v DefaultRoute=%q", ok, st.DefaultRoute)
	}
}
