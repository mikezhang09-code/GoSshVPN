# sshvpn — Linux SSH VPN (Phase 1)

A Linux SSH VPN client in Go. It keeps a pool of OpenSSH `-D` (dynamic
SOCKS5) tunnels to a remote host and serves three local services on top
of them:

- **SOCKS5 proxy** (`127.0.0.1:1080`) — RFC 1928, no-auth, CONNECT
  (IPv4 / domain / IPv6). UDP ASSOCIATE is refused in Phase 1; DNS is
  handled by the DNS service instead.
- **HTTP proxy** (`127.0.0.1:8080`) — CONNECT for HTTPS and plain
  absolute-URI forwarding for HTTP.
- **DNS-over-TCP** (`127.0.0.1:53`) — UDP queries on localhost are
  forwarded over TCP through the tunnel to a configurable upstream
  (default 1.1.1.1 and 8.8.8.8 with failover). Answers are cached
  honoring TTL. This is the DNS-leak fix: no DNS query ever leaves
  the machine outside the tunnel.

No server-side setup is needed on the remote host: anyone with SSH
access can use it. The remote side only needs a running `sshd`.

## Architecture

```
                  +------------------ tunnel pool ------------------+
                  |  ssh -D 127.0.0.1:12100  ─┐                     |
  clients ──►     |  ssh -D 127.0.0.1:12101  ─┼──► user@remote:22 ──► internet
  (apps)          +---------------------------┘   (SOCKS5 via ssh -D)
        ▲
        │ dial through least-loaded healthy tunnel
   ┌────┴─────────────────────────────────────────────────┐
   │ SOCKS5 :1080  ·  HTTP proxy :8080  ·  DNS-over-TCP :53 │
   └──────────────────────────────────────────────────────┘
```

- `internal/pool` — spawns and supervises `ssh -D` processes, health
  checks each tunnel (SOCKS5 CONNECT to 1.1.1.1:443), restarts with
  backoff, picks the least-loaded healthy tunnel per connection.
- `internal/socks5` — SOCKS5 server.
- `internal/httpproxy` — HTTP CONNECT + absolute-URI proxy.
- `internal/dns` — UDP/53 listener, DNS-over-TCP via the pool,
  TTL cache, EDNS size handling, SERVFAIL on upstream failure.
- `internal/config` — JSON config loading with defaults.
- `internal/log` — leveled stdout logging.
- `internal/relay` — bidirectional copy with half-close.

Phase 1 makes **no system-wide changes**: no TUN device, no routing
table or firewall changes, no system proxy settings. Everything
listens on localhost only.

## Build

Requires Go 1.22+ (stdlib only, no external dependencies).

```bash
cd /root/sshvpn
go build ./...
go vet ./...
gofmt -l .          # should print nothing
CGO_ENABLED=0 go build -o sshvpn .
```

## Configure

Copy `config.example.json` to `config.json` and set `ssh.host`,
`ssh.user` and `ssh.key_file`. The key must already be authorized on
the remote host. Defaults: pool size 2, SOCKS5 `127.0.0.1:1080`,
HTTP `127.0.0.1:8080`, DNS `127.0.0.1:53`, upstreams
`1.1.1.1:53` + `8.8.8.8:53`, log level `info`.

## Run

```bash
# start (foreground, blocks until SIGINT/SIGTERM)
./sshvpn up -c config.json

# in another shell
./sshvpn status -c config.json
./sshvpn down -c config.json
```

Graceful shutdown kills the ssh children, closes the listeners and
removes the pidfile.

## Smoke test (against a working tunnel)

With the Seoul test config (tunnel endpoint 158.247.219.151):

```bash
# (a) SOCKS5 — egress IP must be the tunnel endpoint
curl -s --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
# (b) HTTP proxy, HTTPS (CONNECT) and plain HTTP
curl -s -x http://127.0.0.1:8080 https://ifconfig.me
curl -s -x http://127.0.0.1:8080 http://ifconfig.me
# (c) DNS through the local resolver
dig @127.0.0.1 -p 53 example.com A +short
dig @127.0.0.1 -p 53 example.com A +short   # second run: cache hit
```

## Phase 2 (planned)

- TUN full-VPN mode (`/dev/net/tun`, routing via `ip rule`/`ip route`)
- Split tunneling (CIDR lists, e.g. CN IPs direct, rest via tunnel)
- Kill switch (nftables: block non-tunnel egress when the tunnel is down)
- Full-UDP relay via badvpn-udpgw auto-detection on the remote host
- systemd unit
