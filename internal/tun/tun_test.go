package tun

import (
	"net"
	"testing"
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
