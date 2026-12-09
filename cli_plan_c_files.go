package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"sshvpn/internal/filetransfer"
	"sshvpn/internal/profiles"
	"sshvpn/internal/sshargs"
)

func cmdPut(args []string) { cmdFileTransfer(filetransfer.Upload, args) }
func cmdGet(args []string) { cmdFileTransfer(filetransfer.Download, args) }

func cmdFileTransfer(dir filetransfer.Direction, args []string) {
	name, rest, choice, profPath, err := parseTransferArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(rest) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: sshvpn put|get <name> <source...> <destination-directory> [--replace|--skip|--keep-both] [--profiles <path>]")
		os.Exit(2)
	}
	dest := rest[len(rest)-1]
	sources := rest[:len(rest)-1]
	if dir == filetransfer.Download {
		if err := mustLocalDir(dest); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	store, err := profiles.Open(profPath)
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
		os.Exit(2)
	}
	sftpArgs := sshargs.SFTP(p)
	launch := filetransfer.Launch{Executable: "/usr/bin/ssh", Args: sftpArgs[1:], Env: os.Environ()}
	resolve := makeResolver(choice)
	var lastAt time.Time
	var lastMoved uint64
	var speed float64
	job := filetransfer.NewJob(dir, sources, dest, fmt.Sprintf("%s %s@%s:%d", p.Name, p.User, p.Host, p.Port), launch.Connect, resolve, func(pr filetransfer.Progress) {
		now := time.Now()
		if !lastAt.IsZero() && now.Sub(lastAt) < 150*time.Millisecond {
			return
		}
		if !lastAt.IsZero() && pr.BytesMoved >= lastMoved {
			inst := float64(pr.BytesMoved-lastMoved) / now.Sub(lastAt).Seconds()
			if speed == 0 {
				speed = inst
			} else {
				speed = 0.7*speed + 0.3*inst
			}
		}
		lastAt, lastMoved = now, pr.BytesMoved
		fmt.Fprintf(os.Stderr, "%s %s %d/%d files %s/%s %s/s\n", pr.Phase, pr.CurrentName, pr.FilesDone, pr.FilesTotal, formatBytes(pr.BytesDone), formatBytes(pr.BytesTotal), formatBytes(uint64(speed)))
	})
	ctx, stop := signalContext()
	defer stop()
	summary, runErr := job.Run(ctx)
	if errors.Is(runErr, context.Canceled) {
		job.RemovePartials(context.Background(), nil)
		fmt.Fprintln(os.Stderr, "File transfer cancelled.")
		os.Exit(1)
	}
	if runErr != nil {
		fmt.Fprintf(os.Stderr, "File transfer failed: %v\n", runErr)
		if dir == filetransfer.Download {
			job.RemovePartials(context.Background(), nil)
		}
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "Copied %d, skipped %d, problems %d.\n", summary.Copied, summary.Skipped, len(summary.Problems))
	for _, p := range summary.Problems {
		fmt.Fprintf(os.Stderr, "%s: %s\n", p.Name, p.Reason)
	}
	if len(summary.Problems) > 0 {
		os.Exit(1)
	}
}

func parseTransferArgs(args []string) (string, []string, string, string, error) {
	choice := ""
	prof := profiles.DefaultPath()
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--replace", "--skip", "--keep-both":
			choice = strings.TrimPrefix(args[i], "--")
		case "--profiles":
			if i+1 >= len(args) {
				return "", nil, "", "", errors.New("--profiles needs a path")
			}
			i++
			prof = args[i]
		default:
			rest = append(rest, args[i])
		}
	}
	if len(rest) == 0 {
		return "", nil, "", "", errors.New("missing profile name")
	}
	return rest[0], rest[1:], choice, prof, nil
}

func makeResolver(flagChoice string) func([]filetransfer.Conflict) (map[int]filetransfer.ConflictChoice, bool) {
	return func(cs []filetransfer.Conflict) (map[int]filetransfer.ConflictChoice, bool) {
		m := make(map[int]filetransfer.ConflictChoice)
		if flagChoice != "" {
			c := filetransfer.Skip
			if flagChoice == "replace" {
				c = filetransfer.Replace
			}
			if flagChoice == "keep-both" {
				c = filetransfer.KeepBoth
			}
			for _, x := range cs {
				m[x.ID] = c
			}
			return m, true
		}
		if !stdinIsTerminal() {
			for _, x := range cs {
				m[x.ID] = filetransfer.Skip
			}
			return m, true
		}
		fmt.Fprintln(os.Stderr, "Conflicts:")
		for _, x := range cs {
			fmt.Fprintf(os.Stderr, "  %s\n", x.Name)
		}
		fmt.Fprint(os.Stderr, "[s]kip (default) / [r]eplace / [k]eep both / [c]ancel: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "r":
			for _, x := range cs {
				m[x.ID] = filetransfer.Replace
			}
		case "k":
			for _, x := range cs {
				m[x.ID] = filetransfer.KeepBoth
			}
		case "c":
			return nil, false
		default:
			for _, x := range cs {
				m[x.ID] = filetransfer.Skip
			}
		}
		return m, true
	}
}

// stdinIsTerminal reports whether stdin is a real terminal. A character
// device check is not enough: /dev/null is one too, and prompting there
// would read EOF and silently skip.
func stdinIsTerminal() bool {
	var termios [64]byte
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), 0x5401, uintptr(unsafe.Pointer(&termios[0])))
	return errno == 0
}

func mustLocalDir(name string) error {
	st, err := os.Stat(name)
	if err != nil {
		return fmt.Errorf("destination directory: %w", err)
	}
	if !st.IsDir() {
		return fmt.Errorf("destination %q is not a directory", name)
	}
	return nil
}
func formatBytes(n uint64) string {
	if n < 1024 {
		return strconv.FormatUint(n, 10) + " B"
	}
	units := []string{"KiB", "MiB", "GiB"}
	v := float64(n)
	for _, u := range units {
		v /= 1024
		if v < 1024 {
			return fmt.Sprintf("%.1f %s", v, u)
		}
	}
	return fmt.Sprintf("%.1f TiB", v)
}
func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}
