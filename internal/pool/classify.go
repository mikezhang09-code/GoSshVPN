package pool

import (
	"errors"
	"strings"

	"sshvpn/internal/sshnative"
)

// FailClass says where a dial/SSH failure comes from. The distinction
// drives retry behaviour (Swift PR1/PR2 + Sprint 6, N4): a local fault
// (the network just changed, Wi-Fi still down) must never be counted
// as a server failure — it gets a fast flat retry and a route rebuild
// instead of exponential backoff and an unhealthy mark.
type FailClass string

const (
	// FailLocal is a fault on this machine / local network: the
	// address is about to disappear, there is no route, the local
	// SOCKS listener is gone.
	FailLocal FailClass = "local"
	// FailRemote is a fault at or beyond the SSH endpoint: auth,
	// host key, the VPS refusing or timing out.
	FailRemote FailClass = "remote"
	// FailUnknown could not be attributed to either side.
	FailUnknown FailClass = "unknown"
)

var localSubstrings = []string{
	"eaddrnotavail",
	"cannot assign requested address",
	"address not available",
	"enetunreach",
	"network is unreachable",
	"no route to host",
	"ehostunreach",
	"enetdown",
	"network is down",
	"network unreachable",
}

var remoteSubstrings = []string{
	"permission denied",
	"publickey",
	"password",
	"authentication failed",
	"host key verification failed",
	"host key",
	"connection timed out",
	"i/o timeout",
	"connection reset by peer",
	"socks5: connect failed",
	"socks5: bad reply",
	"banner timeout",
	"ssh: handshake failed",
}

// ClassifyDialError classifies a dial or SSH-process failure from its
// error text plus the ssh process stderr (empty when not applicable).
// Local patterns win: "ssh: connect to host X: No route to host" is
// local even though it also mentions the remote host. A "connection
// refused" to 127.0.0.1 is the local SOCKS listener being gone
// (local); a refusal reported by the SOCKS layer (rep=5) is the VPS
// side refusing the target (remote).
func ClassifyDialError(err error, stderr string) FailClass {
	// Native engine errors carry their type. A refused channel is the
	// target (or the server's policy) refusing, like SOCKS rep=5; auth
	// and host-key failures are the server's side. Network errors
	// from the native client fall through to the text rules below,
	// which already read Go's net error messages.
	var openErr *sshnative.OpenError
	var authErr *sshnative.AuthError
	switch {
	case errors.As(err, &openErr), errors.As(err, &authErr),
		errors.Is(err, sshnative.ErrHostKeyChanged),
		errors.Is(err, sshnative.ErrHostKeyUnknown),
		errors.Is(err, sshnative.ErrHostKeyRevoked):
		return FailRemote
	}
	text := ""
	if err != nil {
		text = err.Error()
	}
	if stderr != "" {
		text += "\n" + stderr
	}
	lower := strings.ToLower(text)
	for _, s := range localSubstrings {
		if strings.Contains(lower, s) {
			return FailLocal
		}
	}
	if strings.Contains(lower, "127.0.0.1") && strings.Contains(lower, "connection refused") {
		return FailLocal
	}
	if strings.Contains(lower, "127.0.0.1") && strings.Contains(lower, "i/o timeout") {
		return FailLocal
	}
	for _, s := range remoteSubstrings {
		if strings.Contains(lower, s) {
			return FailRemote
		}
	}
	if strings.Contains(lower, "connection refused") {
		// Refused and not to localhost: the far end refused (the
		// VPS, or the SSH daemon on it).
		return FailRemote
	}
	return FailUnknown
}
