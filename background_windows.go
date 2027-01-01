package main

// Windows background mode: `sshvpn start` runs the daemon and the web
// GUI as hidden processes of the current user (no admin, no service:
// proxy mode needs neither), `sshvpn stop` stops them, and
// `sshvpn autostart on|off|status` adds or removes a per-user logon
// entry that runs `sshvpn start`.

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"sshvpn/internal/control"
	"sshvpn/internal/proc"
)

const (
	createNewProcessGroup  = 0x00000200
	createNoWindow         = 0x08000000
	createBreakawayFromJob = 0x01000000
	runKey                 = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	runValue               = "sshvpn"
)

// stateDir is %LocalAppData%\sshvpn: logs and pid files for the
// background processes, next to the control socket.
func stateDir() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil || dir == "" {
		return "", fmt.Errorf("find %%LocalAppData%%: %v", err)
	}
	dir = filepath.Join(dir, "sshvpn")
	return dir, os.MkdirAll(dir, 0o700)
}

// spawnHidden starts exe with args as a hidden process that outlives
// this one, with stdout and stderr appended to logPath. It first asks
// to leave the caller's job object (a terminal or CI step may kill its
// job on exit) and retries without that when the job forbids it.
func spawnHidden(exe string, args []string, logPath string) (int, error) {
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	defer logf.Close()
	var lastErr error
	for _, flags := range []uint32{createNoWindow | createNewProcessGroup | createBreakawayFromJob, createNoWindow | createNewProcessGroup} {
		cmd := exec.Command(exe, args...)
		cmd.Stdout = logf
		cmd.Stderr = logf
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: flags}
		if err := cmd.Start(); err != nil {
			lastErr = err
			continue
		}
		pid := cmd.Process.Pid
		_ = cmd.Process.Release()
		return pid, nil
	}
	return 0, lastErr
}

func writeBGPID(path string, pid int) {
	_ = os.WriteFile(path, []byte(strconv.Itoa(pid)+"\n"), 0o600)
}

// livePID returns the pid in path when it still names a running
// sshvpn.exe; a stale or reused pid yields 0.
func livePID(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || !proc.Alive(pid) || !proc.IsSSHVPNProcess(pid) {
		return 0
	}
	return pid
}

func cmdStart(args []string) {
	fs := flag.NewFlagSet("start", flag.ExitOnError)
	noGUI := fs.Bool("no-gui", false, "start only the daemon, not the web GUI")
	listen := fs.String("listen", "127.0.0.1:18080", "GUI listen address")
	_ = fs.Parse(args)

	dir, err := stateDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "find sshvpn.exe: %v\n", err)
		os.Exit(1)
	}
	client := control.NewClient(control.DefaultSocketPath())
	if client.Ping() {
		fmt.Println("daemon: already running")
	} else {
		pid, err := spawnHidden(exe, []string{"daemon", "--import-config="}, filepath.Join(dir, "daemon.log"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "start daemon: %v\n", err)
			os.Exit(1)
		}
		writeBGPID(filepath.Join(dir, "daemon.pid"), pid)
		deadline := time.Now().Add(10 * time.Second)
		for !client.Ping() {
			if time.Now().After(deadline) {
				fmt.Fprintf(os.Stderr, "daemon (pid %d) did not answer within 10s; see %s\n", pid, filepath.Join(dir, "daemon.log"))
				os.Exit(1)
			}
			time.Sleep(100 * time.Millisecond)
		}
		fmt.Printf("daemon: started (pid %d), log %s\n", pid, filepath.Join(dir, "daemon.log"))
	}
	if *noGUI {
		return
	}
	if pid := livePID(filepath.Join(dir, "gui.pid")); pid != 0 {
		fmt.Printf("GUI: already running (pid %d)\n", pid)
		return
	}
	pid, err := spawnHidden(exe, []string{"gui", "--no-open", "--listen", *listen}, filepath.Join(dir, "gui.log"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "start GUI: %v\n", err)
		os.Exit(1)
	}
	writeBGPID(filepath.Join(dir, "gui.pid"), pid)
	fmt.Printf("GUI: started (pid %d) at http://%s\n", pid, *listen)
}

func cmdStop(args []string) {
	_ = args
	dir, err := stateDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	client := control.NewClient(control.DefaultSocketPath())
	if client.Ping() {
		// Disconnect first so the session ends the normal way
		// before the process goes.
		_, _ = client.Disconnect()
	}
	for _, name := range []string{"gui", "daemon"} {
		pidPath := filepath.Join(dir, name+".pid")
		pid := livePID(pidPath)
		if pid == 0 {
			fmt.Printf("%s: not running\n", name)
			_ = os.Remove(pidPath)
			continue
		}
		p, err := os.FindProcess(pid)
		if err == nil {
			err = p.Kill()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: stop pid %d: %v\n", name, pid, err)
			continue
		}
		// Wait for the process object itself: Windows reports an
		// exit code as soon as termination starts, before the
		// process's sockets are closed.
		exited := make(chan struct{})
		go func() { _, _ = p.Wait(); close(exited) }()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
		_ = os.Remove(pidPath)
		fmt.Printf("%s: stopped (pid %d)\n", name, pid)
	}
	for i := 0; i < 20 && client.Ping(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if client.Ping() {
		fmt.Fprintln(os.Stderr, "a daemon is still answering on the control socket (not started by `sshvpn start`?)")
	}
}

func cmdAutostart(args []string) {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: sshvpn autostart on|off|status")
		os.Exit(2)
	}
	switch args[0] {
	case "on":
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "find sshvpn.exe: %v\n", err)
			os.Exit(1)
		}
		cmdline := `"` + exe + `" start`
		if out, err := exec.Command("reg", "add", runKey, "/v", runValue, "/t", "REG_SZ", "/d", cmdline, "/f").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "autostart on: %v: %s\n", err, strings.TrimSpace(string(out)))
			os.Exit(1)
		}
		fmt.Printf("autostart: on (runs %s at logon)\n", cmdline)
	case "off":
		out, err := exec.Command("reg", "delete", runKey, "/v", runValue, "/f").CombinedOutput()
		var ee *exec.ExitError
		if err != nil && !(errors.As(err, &ee) && autostartValue() == "") {
			fmt.Fprintf(os.Stderr, "autostart off: %v: %s\n", err, strings.TrimSpace(string(out)))
			os.Exit(1)
		}
		fmt.Println("autostart: off")
	case "status":
		if v := autostartValue(); v != "" {
			fmt.Printf("autostart: on (%s)\n", v)
		} else {
			fmt.Println("autostart: off")
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: sshvpn autostart on|off|status")
		os.Exit(2)
	}
}

// autostartValue is the logon command in the Run key, or "".
func autostartValue() string {
	out, err := exec.Command("reg", "query", runKey, "/v", runValue).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if _, v, ok := strings.Cut(line, "REG_SZ"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
