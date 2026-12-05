package tun

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"sshvpn/internal/log"
)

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
		name      string
		content   string
		wantOK    bool
		wantGW    string
		wantIface string
		wantExc   []string
		wantOwner int
		wantKill  bool
	}{
		{
			"gateway with comments and exceptions",
			"192.168.1.1\n# owner_pid=1234\n# profile=test\n# kill_switch=true\n# started=2026-12-05T00:00:00Z\n1.2.3.4/32\n10.0.0.0/8\n",
			true, "192.168.1.1", "", []string{"1.2.3.4/32", "10.0.0.0/8"}, 1234, true,
		},
		{
			"none gateway with iface",
			"none\n# iface=ppp0\n# owner_pid=99\n1.2.3.4/32\n",
			true, "", "ppp0", []string{"1.2.3.4/32"}, 99, false,
		},
		{
			"old style gateway only, no comments",
			"10.0.0.1\n",
			true, "10.0.0.1", "", nil, 0, false,
		},
		{
			"comments only, no gateway line",
			"# owner_pid=1\n",
			false, "", "", nil, 0, false,
		},
		{
			"corrupt first line",
			"garbage\n1.2.3.4/32\n",
			false, "", "", nil, 0, false,
		},
		{
			"empty file",
			"",
			false, "", "", nil, 0, false,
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
	d := &Device{gateway: net.ParseIP("192.168.1.1"), iface: "eth0", exceptions: []string{"1.2.3.4/32", "10.0.0.0/8"}}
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
