package main

import (
	"bytes"
	"strings"
	"testing"

	"sshvpn/internal/profiles"
)

// Every column starts at the same offset on every row, however long an
// endpoint is.
func TestWriteVPSTableAligned(t *testing.T) {
	list := []profiles.Profile{
		{Name: "seoul", Host: "158.247.219.151", Port: 22, User: "root", Mode: "proxy"},
		{Name: "long-endpoint-vps", Host: "198.51.100.200", Port: 22, User: "a_rather_long_username", Mode: "proxy", LastRTTMs: 41},
		{Name: "files", Host: "192.0.2.2", Port: 2222, User: "root", SSHOnly: true},
	}
	var buf bytes.Buffer
	writeVPSTable(&buf, list, "long-endpoint-vps")
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d lines:\n%s", len(lines), buf.String())
	}
	header := lines[0]
	for _, col := range []string{"ENDPOINT", "MODE", "RTT"} {
		at := strings.Index(header, col)
		for _, row := range lines[1:] {
			if at >= len(row) || row[at-1] != ' ' || row[at] == ' ' {
				t.Fatalf("column %s (offset %d) misaligned in %q\n%s", col, at, row, buf.String())
			}
		}
	}
	if !strings.Contains(lines[2], "41ms") || !strings.HasSuffix(lines[2], "*") || !strings.Contains(lines[3], "SSH-ONLY") {
		t.Fatalf("unexpected rows:\n%s", buf.String())
	}
}
