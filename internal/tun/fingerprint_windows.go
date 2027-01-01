package tun

import (
	"net"
	"sort"
	"strings"
	"time"
)

// currentFingerprint is the Windows form of the network fingerprint,
// used only by proxy mode's change watcher. Windows has no `ip`
// command, so it is built from the standard library instead:
//
//   - the local address the system would use to reach the SSH host
//     (a UDP "connect" picks a route without sending a packet), and
//     the interface that holds it;
//   - every interface that is up, with its addresses, so joining or
//     leaving a network (Wi-Fi switch, cable, VPN adapter) shows up
//     as a change even when the route to the SSH host looks the same.
//
// Gateways are not visible without the IP Helper API, so the gateway
// fields stay empty; proxy mode only needs "something changed".
func currentFingerprint(sshHost string) networkFingerprint {
	var fp networkFingerprint
	var local net.IP
	if sshHost != "" {
		if c, err := net.DialTimeout("udp", net.JoinHostPort(sshHost, "22"), time.Second); err == nil {
			if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
				local = ua.IP
				fp.addr = local.String()
			}
			c.Close()
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return fp
	}
	var up []string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		var list []string
		for _, a := range addrs {
			list = append(list, a.String())
			if local != nil {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(local) {
					fp.sshDev = ifc.Name
					if ifc.Flags&net.FlagUp != 0 {
						fp.link = "UP,"
					} else {
						fp.link = "DOWN,"
					}
				}
			}
		}
		if ifc.Flags&net.FlagUp == 0 || len(list) == 0 {
			continue
		}
		sort.Strings(list)
		up = append(up, ifc.Name+"="+strings.Join(list, ","))
	}
	sort.Strings(up)
	fp.defRoutes = strings.Join(up, ";")
	return fp
}
