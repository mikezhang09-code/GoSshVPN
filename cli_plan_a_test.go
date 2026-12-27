package main

import (
	"bytes"
	"strings"
	"testing"

	"sshvpn/internal/control"
	"sshvpn/internal/profiles"
)

func tableFixture() []profiles.Profile {
	return []profiles.Profile{
		{Name: "alpha", Host: "203.0.113.10", Port: 22, User: "root", Mode: "proxy"},
		{Name: "long-endpoint-vps", Host: "198.51.100.200", Port: 22, User: "a_rather_long_username", Mode: "proxy", LastRTTMs: 41},
		{Name: "files", Host: "192.0.2.2", Port: 2222, User: "root", SSHOnly: true},
	}
}

// tableRows returns the header and profile rows (everything before the
// blank line that separates the summary).
func tableRows(t *testing.T, out string) []string {
	t.Helper()
	table, _, ok := strings.Cut(out, "\n\n")
	if !ok {
		t.Fatalf("no summary after table:\n%s", out)
	}
	return strings.Split(table, "\n")
}

// Every column starts at the same offset on every row, however long an
// endpoint is.
func TestWriteVPSTableAligned(t *testing.T) {
	var buf bytes.Buffer
	vpn := vpnView{DaemonUp: true, Status: control.StatusSnapshot{
		State: "connected", ActiveProfile: "long-endpoint-vps", Mode: "proxy", HealthyTunnels: 2, TotalTunnels: 2,
	}}
	writeVPSTable(&buf, tableFixture(), "long-endpoint-vps", vpn)
	lines := tableRows(t, buf.String())
	if len(lines) != 4 {
		t.Fatalf("got %d lines:\n%s", len(lines), buf.String())
	}
	header := lines[0]
	for _, col := range []string{"ENDPOINT", "MODE", "RTT", "VPN", "DEFAULT"} {
		at := strings.Index(header, col)
		for _, row := range lines[1:] {
			if at >= len(row) {
				if col == "DEFAULT" { // empty trailing cell
					continue
				}
				t.Fatalf("column %s (offset %d) missing in %q\n%s", col, at, row, buf.String())
			}
			if row[at-1] != ' ' || row[at] == ' ' {
				t.Fatalf("column %s (offset %d) misaligned in %q\n%s", col, at, row, buf.String())
			}
		}
	}
	if !strings.Contains(lines[2], "41ms") || !strings.Contains(lines[2], "CONNECTED") ||
		!strings.HasSuffix(lines[2], "*") || !strings.Contains(lines[3], "SSH-ONLY") {
		t.Fatalf("unexpected rows:\n%s", buf.String())
	}
	if strings.Contains(lines[1], "CONNECTED") {
		t.Fatalf("only the session profile is marked connected:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "VPN: connected via long-endpoint-vps (PROXY, 2/2 tunnels healthy)") {
		t.Fatalf("missing summary:\n%s", buf.String())
	}
}

// The default profile and the connected one are told apart: a disconnected
// daemon marks no row, however a default is set.
func TestWriteVPSTableStates(t *testing.T) {
	cases := []struct {
		name    string
		vpn     vpnView
		row     string // expected VPN cell on alpha's row
		summary string
	}{
		{"disconnected", vpnView{DaemonUp: true, Status: control.StatusSnapshot{State: "disconnected", ActiveProfile: "alpha"}},
			"-", "VPN: disconnected"},
		{"connecting", vpnView{DaemonUp: true, Status: control.StatusSnapshot{State: "connecting", ActiveProfile: "alpha"}},
			"CONNECTING", "VPN: connecting to alpha"},
		{"error", vpnView{DaemonUp: true, Status: control.StatusSnapshot{State: "error", ActiveProfile: "alpha", LastError: "dial failed"}},
			"-", "VPN: disconnected after an error: dial failed"},
		{"no daemon", vpnView{Socket: "/tmp/x.sock"}, "-", "VPN: unknown, no daemon at /tmp/x.sock"},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		writeVPSTable(&buf, tableFixture(), "alpha", tc.vpn)
		rows := tableRows(t, buf.String())
		fields := strings.Fields(rows[1])
		if fields[0] != "alpha" || fields[4] != tc.row || fields[5] != "*" {
			t.Errorf("%s: alpha row = %q, want VPN %q and default *", tc.name, rows[1], tc.row)
		}
		if !strings.Contains(buf.String(), tc.summary) {
			t.Errorf("%s: missing %q in\n%s", tc.name, tc.summary, buf.String())
		}
	}
}

func TestFormatDaemonStatus(t *testing.T) {
	got := formatDaemonStatus("/run/sshvpn/control.sock", control.StatusSnapshot{
		State: "connected", ActiveProfile: "alpha", User: "root", Host: "203.0.113.10", Port: 22,
		Mode: "tun", KillSwitch: true, UptimeSeconds: 3725, HealthyTunnels: 2, TotalTunnels: 3, Disconnects: 1,
		SOCKS5Listen: "127.0.0.1:1080", HTTPListen: "127.0.0.1:8080", DNSListen: "127.0.0.1:53",
		TXBytes: 2048, RXBytes: 0,
	})
	for _, want := range []string{
		"sshvpn daemon is running (socket /run/sshvpn/control.sock)\n",
		"  vpn: CONNECTED\n",
		"  profile: alpha (root@203.0.113.10:22)\n",
		"  mode: TUN, kill switch on\n",
		"  uptime: 1h2m5s\n",
		"  tunnels: 2/3 healthy, 1 disconnects\n",
		"  socks5: 127.0.0.1:1080\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}

	if strings.Contains(got, "ssh engine") {
		t.Errorf("OpenSSH (default) engine shown in\n%s", got)
	}
	native := formatDaemonStatus("/s", control.StatusSnapshot{State: "connected", ActiveProfile: "alpha", Mode: "proxy", Engine: "native"})
	if !strings.Contains(native, "  ssh engine: native (built-in client)\n") {
		t.Errorf("native engine not shown in\n%s", native)
	}

	got = formatDaemonStatus("/s", control.StatusSnapshot{State: "disconnected", ActiveProfile: "alpha"})
	want := "sshvpn daemon is running (socket /s)\n  vpn: DISCONNECTED\n  default profile: alpha (used by `sshvpn connect` with no name)\n"
	if got != want {
		t.Errorf("disconnected =\n%s\nwant\n%s", got, want)
	}
}

func TestFormatNotRunningHint(t *testing.T) {
	if got := formatNotRunning("/tmp/x.sock", false); strings.Contains(got, "sudo") {
		t.Errorf("unexpected hint:\n%s", got)
	}
	if got := formatNotRunning("/tmp/x.sock", true); !strings.Contains(got, "run this with sudo") {
		t.Errorf("missing hint:\n%s", got)
	}
}
