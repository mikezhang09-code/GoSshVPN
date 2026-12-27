//go:build netns

package tun

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestNetNSRestoreDefault checks restoreDefault against real routes in a
// fresh network namespace (see TestNetNSRouteBatch for how it re-execs):
// the exact DHCP route comes back with proto/src/metric, a route the DHCP
// client already re-added is not duplicated, and a stale src falls back
// to a bare route.
//
//	go test -tags netns -run TestNetNSRestoreDefault ./internal/tun/
func TestNetNSRestoreDefault(t *testing.T) {
	if os.Getenv("SSHVPN_NETNS_INNER") == "" {
		exe, err := os.Executable()
		if err != nil {
			t.Skipf("os.Executable: %v", err)
		}
		cmd := exec.Command("unshare", "-rn", exe, "-test.run", "^TestNetNSRestoreDefault$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "SSHVPN_NETNS_INNER=1")
		out, err := cmd.CombinedOutput()
		switch {
		case strings.Contains(string(out), "NETNS_RESTORE_OK"):
			t.Logf("inner netns run passed")
			return
		case strings.Contains(string(out), "--- FAIL"):
			t.Fatalf("inner netns run failed (err=%v):\n%s", err, out)
		default:
			t.Skipf("unshare/netns unavailable (err=%v):\n%s", err, out)
		}
	}

	must := func(args ...string) {
		t.Helper()
		if err := run("ip", args...); err != nil {
			t.Fatalf("ip %s: %v", strings.Join(args, " "), err)
		}
	}
	defaults := func() []string {
		t.Helper()
		out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
		if err != nil {
			t.Fatalf("ip route show default: %v", err)
		}
		var lines []string
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
		return lines
	}
	must("link", "set", "dev", "lo", "up")
	must("link", "add", "dummy0", "type", "dummy")
	must("addr", "add", "10.9.0.2/24", "dev", "dummy0")
	must("link", "set", "dev", "dummy0", "up")
	orig := "default via 10.9.0.1 dev dummy0 proto dhcp src 10.9.0.2 metric 1002"
	must(append([]string{"route", "add"}, strings.Fields(orig)...)...)
	before := defaults()
	if len(before) != 1 {
		t.Fatalf("setup: defaults = %q", before)
	}
	out, _ := exec.Command("ip", "route", "show", "default").Output()
	spec := parseDefaultRouteSpec(string(out))
	gw := net.ParseIP("10.9.0.1")

	// 1. Exact delete (as Setup does), then exact restore.
	must(append([]string{"route", "del", "default"}, spec...)...)
	if got := defaults(); len(got) != 0 {
		t.Fatalf("after exact delete: defaults = %q", got)
	}
	restoreDefault(spec, gw, "dummy0")
	if got := defaults(); len(got) != 1 || got[0] != before[0] {
		t.Fatalf("after restore: defaults = %q, want %q", got, before)
	}

	// 2. Route already back (DHCP renewal): no duplicate.
	restoreDefault(spec, gw, "dummy0")
	if got := defaults(); len(got) != 1 {
		t.Fatalf("restore with route present: defaults = %q, want one", got)
	}

	// 3. Stale src (address changed): falls back to a bare route.
	must(append([]string{"route", "del", "default"}, spec...)...)
	stale := []string{"via", "10.9.0.1", "dev", "dummy0", "proto", "dhcp", "src", "10.9.0.99", "metric", "1002"}
	restoreDefault(stale, gw, "dummy0")
	if got := defaults(); len(got) != 1 || !strings.HasPrefix(got[0], "default via 10.9.0.1 dev dummy0") {
		t.Fatalf("stale src: defaults = %q, want one bare default", got)
	}

	fmt.Println("NETNS_RESTORE_OK")
}
