//go:build !windows

package main

import (
	"fmt"
	"os"
)

// start, stop and autostart are the Windows background commands. On
// Linux the daemon and GUI run under systemd (see README).
func cmdStart([]string)     { linuxUseSystemd("start") }
func cmdStop([]string)      { linuxUseSystemd("stop") }
func cmdAutostart([]string) { linuxUseSystemd("autostart") }

func linuxUseSystemd(cmd string) {
	fmt.Fprintf(os.Stderr, "sshvpn %s is for Windows; on Linux run the daemon and GUI with systemd (sshvpnd and sshvpn-gui, see README)\n", cmd)
	os.Exit(2)
}

// launchedFromExplorer is the Windows double-click check; never on Linux.
func launchedFromExplorer() bool { return false }
func doubleClickStart()          {}
