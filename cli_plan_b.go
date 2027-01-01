package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/control"
	"sshvpn/internal/gui"
	"sshvpn/internal/profiles"
)

func cmdGUI(args []string) {
	fs := flag.NewFlagSet("gui", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:18080", "local HTTP listen address for the GUI")
	noOpen := fs.Bool("no-open", false, "do not automatically open the GUI window in a browser")
	sockPath := fs.String("socket", control.DefaultSocketPath(), "Unix control socket path")
	profPath := fs.String("profiles", profiles.DefaultPath(), "VPS profiles JSON file path")
	importCfg := fs.String("import-config", "", "optional legacy config.json to import if profiles store is empty")
	_ = fs.Parse(args)

	if !config.IsLoopbackListen(*listen) {
		fmt.Fprintf(os.Stderr, "warning: GUI listening on non-loopback address %s\n", *listen)
	}

	store, err := profiles.Open(*profPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open profiles: %v\n", err)
		os.Exit(1)
	}
	if *importCfg != "" {
		if _, err := os.Stat(*importCfg); err == nil {
			_ = store.ImportLegacyConfig(*importCfg)
		}
	}

	client := control.NewClient(*sockPath)
	gui.Version = version
	srv := gui.NewServer(*listen, client, store)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	url := "http://" + *listen
	fmt.Printf("GoSshVPN GUI running at %s (daemon socket: %s)\n", url, *sockPath)
	if !*noOpen {
		go func() {
			time.Sleep(250 * time.Millisecond)
			gui.OpenBrowser(url)
		}()
	}
	if err := srv.ListenAndServe(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "gui server error: %v\n", err)
		os.Exit(1)
	}
}
