package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"sshvpn/internal/profiles"
)

// Client communicates with a running sshvpn daemon over its Unix socket.
type Client struct {
	sockPath string
	http     *http.Client
}

// NewClient returns a Client targeting sockPath (or DefaultSocketPath if empty).
func NewClient(sockPath string) *Client {
	if sockPath == "" {
		sockPath = DefaultSocketPath()
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
	}
	return &Client{
		sockPath: sockPath,
		http:     &http.Client{Transport: tr, Timeout: 60 * time.Second},
	}
}

// SocketPath returns the configured Unix socket path.
func (c *Client) SocketPath() string { return c.sockPath }

// Ping reports whether the daemon socket is reachable.
func (c *Client) Ping() bool {
	conn, err := net.DialTimeout("unix", c.sockPath, 300*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (c *Client) doJSON(method, path string, reqBody, respOut any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://sshvpn"+path, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &errResp) == nil && errResp.Error != "" {
			return fmt.Errorf("%s", errResp.Error)
		}
		return fmt.Errorf("daemon returned HTTP %d: %s", resp.StatusCode, string(data))
	}
	if respOut != nil && len(data) > 0 {
		return json.Unmarshal(data, respOut)
	}
	return nil
}

// Status fetches the live daemon StatusSnapshot.
func (c *Client) Status() (StatusSnapshot, error) {
	var st StatusSnapshot
	err := c.doJSON(http.MethodGet, "/v1/status", nil, &st)
	return st, err
}

// Logs fetches recent daemon log lines.
func (c *Client) Logs() ([]string, error) {
	var resp struct {
		Lines []string `json:"lines"`
	}
	err := c.doJSON(http.MethodGet, "/v1/logs", nil, &resp)
	return resp.Lines, err
}

// ListVPS returns all saved VPS profiles and the active profile name.
func (c *Client) ListVPS() ([]profiles.Profile, string, error) {
	var resp struct {
		Active   string             `json:"active"`
		Profiles []profiles.Profile `json:"profiles"`
	}
	err := c.doJSON(http.MethodGet, "/v1/vps", nil, &resp)
	return resp.Profiles, resp.Active, err
}

// UpsertVPS adds or updates a VPS profile.
func (c *Client) UpsertVPS(p profiles.Profile) error {
	return c.doJSON(http.MethodPost, "/v1/vps", p, nil)
}

// SetSSHOnly turns SSH-only ("Use as VPN" off) on or off for a profile.
func (c *Client) SetSSHOnly(name string, on bool) error {
	return c.doJSON(http.MethodPost, "/v1/vps/ssh-only", map[string]any{"name": name, "ssh_only": on}, nil)
}

// SetEngine sets a profile's tunnel SSH engine ("openssh" or "native").
func (c *Client) SetEngine(name, engine string) error {
	return c.doJSON(http.MethodPost, "/v1/vps/engine", map[string]any{"name": name, "engine": engine}, nil)
}

// RemoveVPS deletes a VPS profile by name.
func (c *Client) RemoveVPS(name string) error {
	return c.doJSON(http.MethodDelete, "/v1/vps?name="+url.QueryEscape(name), nil, nil)
}

// TestVPS tests TCP/SSH reachability and latency for a named VPS profile.
func (c *Client) TestVPS(name string) (profiles.TestResult, error) {
	var res profiles.TestResult
	err := c.doJSON(http.MethodPost, "/v1/vps/test", map[string]string{"name": name}, &res)
	return res, err
}

// Connect connects (or hot-switches) to profileName with an optional mode override ("proxy" or "tun").
func (c *Client) Connect(profileName, mode string) (StatusSnapshot, error) {
	var st StatusSnapshot
	err := c.doJSON(http.MethodPost, "/v1/connect", map[string]string{
		"profile": profileName,
		"mode":    mode,
	}, &st)
	return st, err
}

// Disconnect stops the active VPN session.
func (c *Client) Disconnect() (StatusSnapshot, error) {
	var st StatusSnapshot
	err := c.doJSON(http.MethodPost, "/v1/disconnect", nil, &st)
	return st, err
}

// ReloadSplit reloads the split-tunnel direct list on the active session.
func (c *Client) ReloadSplit() (int, error) {
	var resp struct {
		CIDRs int `json:"cidrs"`
	}
	err := c.doJSON(http.MethodPost, "/v1/reload-split", nil, &resp)
	return resp.CIDRs, err
}

// GenerateKey asks the daemon to create (or reuse) an ed25519 SSH keypair for name.
func (c *Client) GenerateKey(name string) (keyFile, pubKey string, err error) {
	var resp struct {
		KeyFile string `json:"key_file"`
		PubKey  string `json:"pub_key"`
	}
	err = c.doJSON(http.MethodPost, "/v1/vps/gen-key", map[string]string{"name": name}, &resp)
	return resp.KeyFile, resp.PubKey, err
}

// Cleanup removes stale TUN/nftables artefacts when disconnected.
func (c *Client) Cleanup() error {
	return c.doJSON(http.MethodPost, "/v1/cleanup", nil, nil)
}
