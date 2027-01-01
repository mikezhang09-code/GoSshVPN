package tun

import (
	"os/exec"
	"strings"
)

func currentFingerprint(sshHost string) networkFingerprint {
	var fp networkFingerprint
	gw, dev, err := RouteTo(sshHost)
	if err != nil {
		// No route to the SSH host (yet): fall back to the default
		// route so a later recovery is still a visible change.
		gw, dev, err = DefaultRoute()
	}
	if err == nil {
		if gw != nil {
			fp.sshGW = gw.String()
		}
		fp.sshDev = dev
		if addr, err := InterfaceAddr(dev); err == nil {
			fp.addr = addr.String()
		}
		if out, err := exec.Command("ip", "link", "show", "dev", dev).Output(); err == nil {
			fp.link = parseLinkState(string(out))
		}
	}
	if out, err := exec.Command("ip", "route", "show", "default").Output(); err == nil {
		fp.defRoutes = strings.TrimSpace(string(out))
		// First default with a gateway wins: in TUN mode the
		// tun0 default has none, so a DHCP-added default via
		// the new gateway is the one that matters.
		for _, line := range strings.Split(fp.defRoutes, "\n") {
			f := strings.Fields(line)
			for i, tok := range f {
				if tok == "via" && i+1 < len(f) {
					fp.newGW = f[i+1]
					break
				}
			}
			if fp.newGW != "" {
				break
			}
		}
	}
	// The exception route itself: the kernel flushes static routes
	// via an interface when it goes down and does not restore them,
	// so a vanished exception route must be a visible change even
	// when the gateway and address are unchanged.
	if sshHost != "" {
		if out, err := exec.Command("ip", "route", "show", sshHost).Output(); err == nil {
			fp.excRoute = strings.TrimSpace(string(out))
		}
	}
	return fp
}
