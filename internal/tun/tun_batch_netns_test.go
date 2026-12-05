//go:build netns

package tun

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"sshvpn/internal/log"
)

// TestNetNSRouteBatch is an end-to-end test of the `ip -batch -`
// path (runRouteBatch): it re-execs the test binary inside a fresh
// network namespace (unshare -rn, where it can install and delete
// real routes as root) and runs the checks there. Run with:
//
//	go test -tags netns -run TestNetNSRouteBatch ./internal/tun/
//
// The test is skipped (not failed) when unshare is unavailable —
// the pure unit tests in tun_test.go cover the script generation
// without root or a real `ip` command.
func TestNetNSRouteBatch(t *testing.T) {
	if os.Getenv("SSHVPN_NETNS_INNER") == "" {
		exe, err := os.Executable()
		if err != nil {
			t.Skipf("os.Executable: %v", err)
		}
		cmd := exec.Command("unshare", "-rn", exe, "-test.run", "^TestNetNSRouteBatch$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "SSHVPN_NETNS_INNER=1")
		out, err := cmd.CombinedOutput()
		switch {
		case strings.Contains(string(out), "NETNS_BATCH_OK"):
			t.Logf("inner netns run passed")
			return
		case strings.Contains(string(out), "--- FAIL"):
			t.Fatalf("inner netns run failed (err=%v):\n%s", err, out)
		default:
			t.Skipf("unshare/netns unavailable (err=%v):\n%s", err, out)
		}
	}

	// --- Inner run: inside the fresh network namespace. ---
	if err := run("ip", "link", "set", "dev", "lo", "up"); err != nil {
		t.Fatalf("ip link set lo up: %v", err)
	}
	d := &Device{Name: "tun0", log: log.New(log.ErrorLevel)}

	countRoutes := func(ipv6 bool) int {
		args := []string{"route", "show"}
		if ipv6 {
			args = append([]string{"-6"}, args...)
		}
		out, err := exec.Command("ip", args...).Output()
		if err != nil {
			t.Fatalf("ip %s: %v", strings.Join(args, " "), err)
		}
		n := 0
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "10.") || strings.HasPrefix(line, "2001:db8:") {
				n++
			}
		}
		return n
	}

	// 1. Tolerable per-line failures: a duplicate add ("File
	// exists") and a delete of a missing route ("No such process")
	// must not fail the batch, and the route must still land.
	dupScript := "route add 10.99.0.0/24 dev lo\n" +
		"route add 10.99.0.0/24 dev lo\n" +
		"route del 10.99.1.0/24 dev lo\n"
	if err := runRouteBatch(false, dupScript); err != nil {
		t.Fatalf("runRouteBatch(duplicate add + missing del) = %v, want nil", err)
	}
	if !d.routeExists("10.99.0.0/24", nil, "lo") {
		t.Fatalf("routeExists(10.99.0.0/24) = false after duplicate-add batch")
	}

	// 2. A 200-route v4 add batch lands in one invocation.
	var v4 []string
	for i := 0; i < 200; i++ {
		v4 = append(v4, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	if err := runRouteBatch(false, routeBatchScript("add", v4, []string{"dev", "lo"})); err != nil {
		t.Fatalf("runRouteBatch(v4 add, 200 routes) = %v", err)
	}
	if got := countRoutes(false); got != 201 { // 200 + the 10.99.0.0/24 above
		t.Fatalf("v4 routes present = %d, want 201", got)
	}

	// 3. A 50-route v6 add batch lands via `ip -6`.
	var v6 []string
	for i := 0; i < 50; i++ {
		v6 = append(v6, fmt.Sprintf("2001:db8:%x::/48", i))
	}
	if err := runRouteBatch(true, routeBatchScript("add", v6, []string{"dev", "lo"})); err != nil {
		t.Fatalf("runRouteBatch(v6 add, 50 routes) = %v", err)
	}
	if got := countRoutes(true); got != 50 {
		t.Fatalf("v6 routes present = %d, want 50", got)
	}
	if !d.routeExists("2001:db8::/48", nil, "lo") {
		t.Fatalf("routeExists(2001:db8::/48) = false after v6 add batch")
	}

	// 4. Delete batches remove everything (missing deletes
	// tolerated); a real failure still surfaces.
	if err := runRouteBatch(false, routeBatchScript("del", append(v4, "10.99.0.0/24"), []string{"dev", "lo"})); err != nil {
		t.Fatalf("runRouteBatch(v4 del) = %v, want nil", err)
	}
	if err := runRouteBatch(true, routeBatchScript("del", v6, []string{"dev", "lo"})); err != nil {
		t.Fatalf("runRouteBatch(v6 del) = %v, want nil", err)
	}
	if got := countRoutes(false); got != 0 {
		t.Fatalf("v4 routes present after del = %d, want 0", got)
	}
	if got := countRoutes(true); got != 0 {
		t.Fatalf("v6 routes present after del = %d, want 0", got)
	}
	if d.routeExists("10.99.0.0/24", nil, "lo") {
		t.Fatalf("routeExists(10.99.0.0/24) = true after del batch")
	}
	if err := runRouteBatch(false, "route add 10.98.0.0/24 via 203.0.113.1 dev nonexistent0\n"); err == nil {
		t.Fatalf("runRouteBatch(bad device) = nil, want an error")
	}

	fmt.Println("NETNS_BATCH_OK")
}
