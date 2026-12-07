package main

// Plan C (C1) — SSH terminal for a saved VPS profile.
//
// SwiftSshVPN has an SSH Terminal window: pick a profile, get an interactive
// shell on that VPS (SwiftTerm in-app, plus "open in Terminal.app"). The Go
// equivalent starts at the CLI, where no terminal emulator or PTY library is
// needed: `sshvpn ssh <name>` replaces this process with /usr/bin/ssh, so
// the shell, signals, window size and exit code are ssh's own, exactly as if
// the user had typed the command by hand.
//
// The ssh invocation reuses the profile's saved endpoint and key and the
// same options the tunnel pool and `vps test` already use: -F /dev/null so
// ~/.ssh/config cannot inject a conflicting ProxyCommand/ControlMaster,
// explicit -i key, IdentitiesOnly, StrictHostKeyChecking from the profile
// (accept-new by default), ServerAliveInterval/CountMax from the profile's
// config (imported Base tunables survive via ToConfig).
//
// What this deliberately does NOT do (unlike Swift's multiplexed mode):
// the Go tunnel pool runs `ssh -D` with no ControlMaster socket, so there
// is no authenticated connection to multiplex over. C1 opens a fresh,
// key-authenticated ssh session instead. Adding ControlMaster to the pool
// would change tunnel behaviour and is a separate decision, not smuggled
// in here.
//
// File transfer (scp/sftp, dual-pane) is NOT part of C1: Swift's file
// transfer is still in progress and unpushed (2026-12-07), so there is
// nothing to copy yet. It lands as C3 once Swift's design exists.

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"sshvpn/internal/profiles"
)

// buildSSHArgs builds the ssh argv (argv[0] is "ssh") for a profile.
// remote is empty for an interactive shell (adds -t); otherwise the words
// are appended after the destination as the remote command. It also
// returns a short, copyable preview in the style of Swift's
// shellCommandPreview (only -p when non-22, only -i when a key is set).
func buildSSHArgs(p profiles.Profile, remote []string) (args []string, preview string) {
	p = p.Defaults()
	cfg := p.ToConfig("")
	interval := cfg.SSH.ServerAliveInterval
	if interval <= 0 {
		interval = 10
	}
	countMax := cfg.SSH.ServerAliveCountMax
	if countMax <= 0 {
		countMax = 3
	}
	dest := fmt.Sprintf("%s@%s", p.User, p.Host)

	args = []string{
		"ssh",
		"-F", "/dev/null",
		"-p", strconv.Itoa(p.Port),
		"-o", "StrictHostKeyChecking=" + cfg.SSH.StrictHostKeyCheckingMode(),
		"-o", "IdentitiesOnly=yes",
		"-o", fmt.Sprintf("ServerAliveInterval=%d", interval),
		"-o", fmt.Sprintf("ServerAliveCountMax=%d", countMax),
		"-o", "ConnectTimeout=15",
		"-o", "TCPKeepAlive=yes",
	}
	if p.KeyFile != "" {
		args = append(args, "-i", p.KeyFile)
	}
	if len(remote) == 0 {
		args = append(args, "-t")
	}
	args = append(args, dest)
	args = append(args, remote...)

	previewParts := []string{"ssh"}
	if p.Port != 22 {
		previewParts = append(previewParts, "-p", strconv.Itoa(p.Port))
	}
	if p.KeyFile != "" {
		previewParts = append(previewParts, "-i", shellQuote(p.KeyFile))
	}
	previewParts = append(previewParts, dest)
	for _, w := range remote {
		previewParts = append(previewParts, shellQuote(w))
	}
	return args, strings.Join(previewParts, " ")
}

// shellQuote quotes one word for display/copy only (not for execution:
// buildSSHArgs passes words as separate argv entries, never via a shell).
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n\"'\\$`!*?~#&;()<>|") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func cmdSSH(args []string) {
	// Support `sshvpn ssh <name> [-- <command...>]`: the name may come
	// before the flags, like `vps add`.
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("ssh", flag.ExitOnError)
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	printOnly := fs.Bool("print", false, "print the ssh command and exit without connecting")
	_ = fs.Parse(args)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	remote := fs.Args()
	if name != "" {
		// fs.Args() still holds the name when it was given after flags.
		if len(remote) > 0 && remote[0] == name {
			remote = remote[1:]
		}
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "Usage: sshvpn ssh <name> [-- <command...>] [--print]")
		os.Exit(2)
	}

	store, err := profiles.Open(*profPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open profiles: %v\n", err)
		os.Exit(1)
	}
	p, ok := store.Get(name)
	if !ok {
		list, _ := store.List()
		names := make([]string, 0, len(list))
		for _, q := range list {
			names = append(names, q.Name)
		}
		fmt.Fprintf(os.Stderr, "unknown VPS %q", name)
		if len(names) > 0 {
			fmt.Fprintf(os.Stderr, " (available: %s)", strings.Join(names, ", "))
		}
		fmt.Fprintln(os.Stderr)
		os.Exit(1)
	}

	sshArgs, preview := buildSSHArgs(p, remote)
	if *printOnly {
		fmt.Println(preview)
		return
	}
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh not found in PATH: %v\n", err)
		os.Exit(1)
	}

	// Interactive shell on a real terminal: replace this process with
	// ssh so job control, signals, resize and the exit code are ssh's
	// own. Anything else (piped stdin, or a remote command) runs ssh
	// as a child with stdio attached and propagates its exit code.
	if len(remote) == 0 {
		if st, err := os.Stdin.Stat(); err == nil && (st.Mode()&os.ModeCharDevice) != 0 {
			if err := syscall.Exec(sshPath, sshArgs, os.Environ()); err != nil {
				fmt.Fprintf(os.Stderr, "exec ssh: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}
	cmd := exec.Command(sshPath, sshArgs[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "ssh: %v\n", err)
		os.Exit(1)
	}
}
