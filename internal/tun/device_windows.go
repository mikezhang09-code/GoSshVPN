package tun

import (
	"errors"

	"sshvpn/internal/log"
)

// ErrUnsupported is returned by Open on platforms without TUN
// support in sshvpn. Proxy mode does not need a TUN device.
var ErrUnsupported = errors.New("TUN mode is not supported on Windows yet; use proxy mode")

// CheckSupported reports whether this platform can run TUN mode.
func CheckSupported() error { return ErrUnsupported }

// Open always fails on Windows: TUN mode needs a virtual adapter
// driver (Wintun) and Windows routing, which sshvpn does not have yet.
func Open(string, *log.Logger) (*Device, error) { return nil, ErrUnsupported }

// Read, Write and Close exist so the TUN packet loop compiles; no
// Device is ever created on Windows.
func (d *Device) Read([]byte) (int, error)  { return 0, ErrUnsupported }
func (d *Device) Write([]byte) (int, error) { return 0, ErrUnsupported }
func (d *Device) Close() error              { return nil }
