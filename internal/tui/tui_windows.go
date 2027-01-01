// Package tui is the terminal UI. On Windows it is not available yet
// (it drives the terminal through Linux termios); the web GUI covers
// the same tasks there.
package tui

import (
	"errors"

	"sshvpn/internal/control"
	"sshvpn/internal/profiles"
)

// ErrUnsupported is returned by Run on Windows.
var ErrUnsupported = errors.New("the terminal UI is not available on Windows yet; use `sshvpn gui` instead")

// Run reports that the terminal UI is not available on Windows.
func Run(*control.Client, *profiles.Store) error { return ErrUnsupported }
