// Package config loads the sshvpn JSON configuration file.
package config

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config is the whole sshvpn configuration.
type Config struct {
	Profile  string       `json:"profile"`
	SSH      SSHConfig    `json:"ssh"`
	SOCKS5   ListenConfig `json:"socks5"`
	HTTP     ListenConfig `json:"http"`
	DNS      DNSConfig    `json:"dns"`
	LogLevel string       `json:"log_level"`
	PIDFile  string       `json:"pid_file"`
}

// SSHConfig describes the remote SSH endpoint and the tunnel pool.
type SSHConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	User                string `json:"user"`
	KeyFile             string `json:"key_file"`
	PoolSize            int    `json:"pool_size"`
	ServerAliveInterval int    `json:"server_alive_interval"`
	ServerAliveCountMax int    `json:"server_alive_count_max"`
}

// ListenConfig is a single listen address.
type ListenConfig struct {
	Listen string `json:"listen"`
}

// DNSConfig describes the local DNS-over-TCP service.
type DNSConfig struct {
	Listen    string   `json:"listen"`
	Upstreams []string `json:"upstreams"`
	CacheSize int      `json:"cache_size"`
}

// Load reads and validates a JSON config file, applying defaults.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if c.SSH.Port == 0 {
		c.SSH.Port = 22
	}
	if c.SSH.User == "" {
		c.SSH.User = "root"
	}
	if c.SSH.PoolSize <= 0 {
		c.SSH.PoolSize = 2
	}
	if c.SSH.PoolSize > 4 {
		c.SSH.PoolSize = 4
	}
	if c.SSH.ServerAliveInterval <= 0 {
		c.SSH.ServerAliveInterval = 15
	}
	if c.SSH.ServerAliveCountMax <= 0 {
		c.SSH.ServerAliveCountMax = 3
	}
	if c.SOCKS5.Listen == "" {
		c.SOCKS5.Listen = "127.0.0.1:1080"
	}
	if c.HTTP.Listen == "" {
		c.HTTP.Listen = "127.0.0.1:8080"
	}
	if c.DNS.Listen == "" {
		c.DNS.Listen = "127.0.0.1:53"
	}
	if len(c.DNS.Upstreams) == 0 {
		c.DNS.Upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if c.DNS.CacheSize <= 0 {
		c.DNS.CacheSize = 1024
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.PIDFile == "" {
		c.PIDFile = "sshvpn.pid"
	}
	if c.SSH.Host == "" {
		return nil, fmt.Errorf("ssh.host is required")
	}
	if c.SSH.KeyFile == "" {
		return nil, fmt.Errorf("ssh.key_file is required")
	}
	return &c, nil
}
