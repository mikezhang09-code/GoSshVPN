# sshvpn — Linux SSH VPN (Phase 4)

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

Phase 2 adds **TUN full-VPN mode**: all of the machine's traffic (or
all but a split-tunnel direct list) goes through the SSH tunnel via a
userspace TCP stack, with a fail-closed kill switch and optional
full-UDP relay.

## Quick start

```bash
# 1. Build (Go 1.22+, stdlib only)
CGO_ENABLED=0 go build -o sshvpn .

# 2. Configure — copy the example and point it at your VPS
cp config.example.json config.json
# edit config.json: ssh.host, ssh.user, ssh.key_file (see below)

# 3. Start (foreground; Ctrl-C stops it cleanly)
./sshvpn up -c config.json

# 4. Use it — egress must be the VPS, not this machine
curl -s --socks5 127.0.0.1:1080 https://ifconfig.me
curl -s -x http://127.0.0.1:8080 https://ifconfig.me
dig +short @127.0.0.1 example.com
```

## Add a VPS (tunnel endpoint)

A "VPS" here is just an SSH endpoint: any Linux host with `sshd`
running. No software is installed on it (except `badvpn-udpgw` if
you want full UDP relay — see below). To add one:

```bash
# 1. One dedicated keypair per machine. Never copy a private key
#    between machines. Generate on the machine that runs sshvpn:
ssh-keygen -t ed25519 -f /root/.ssh/id_ed25519 -N "" -C "<machine>-sshvpn"

# 2. Authorize it on the VPS (append the public key):
cat /root/.ssh/id_ed25519.pub
#    → add that line to <user>@<vps>:~/.ssh/authorized_keys

# 3. Test plain SSH first — if this fails, sshvpn will fail too:
ssh -i /root/.ssh/id_ed25519 <user>@<vps> 'echo OK'

# 4. Point the config at it (config.json):
#    "ssh": { "host": "<vps-ip-or-hostname>", "user": "<user>",
#             "key_file": "/root/.ssh/id_ed25519", ... }

# 5. (Re)start:
sudo systemctl restart sshvpn
#    or, foreground: ./sshvpn down -c config.json && ./sshvpn up -c config.json
```

Switching to a different VPS later is the same steps 3–5: change
`ssh.host` (and `key_file` if that VPS uses another key) and
restart. The pool keeps 2 tunnels to the one configured host;
there is no multi-endpoint failover inside one config.

**Two endpoints at the same time** (e.g. Seoul + Tokyo): run a
second instance from a second config file with its own `profile`,
its own `pid_file`, and different listen ports — the three
listeners cannot be shared. DNS `:53` can only be bound once, so
the second instance must use another DNS port (e.g.
`127.0.0.1:5353`) and its clients must point there. TUN mode is
exclusive: only one instance may own `tun0` and the default route.
For the second instance you also need a second systemd unit
(copy `systemd/sshvpn.service`, change `ExecStart` to the second
config and the unit name).

**Full UDP relay (optional):** non-DNS UDP only works if
`badvpn-udpgw` runs on the VPS (`--listen-addr 127.0.0.1:7300`,
the default `udp.udpgw_addr`). Without it, sshvpn logs
`udpgw not detected, non-DNS UDP will be dropped (TCP fallback)`
and UDP apps must fall back to TCP. `badvpn` is not in Ubuntu
apt; build it from source on the VPS
(`cmake -DBUILD_NOTHING_BY_DEFAULT=1 -DBUILD_UDPGW=1`).

## Two run modes

| | Proxy-only (default) | TUN full-VPN (`"tun": {"enabled": true}`) |
|---|---|---|
| What it does | SOCKS5 `:1080` + HTTP `:8080` + DNS `:53` on localhost; apps must be configured to use them | `tun0` becomes the machine's default route; **all** traffic goes through the tunnel unless split-listed |
| Routing changes | None | Default route → `tun0`; exception routes via the normal gateway for the SSH endpoint, management peers and split direct CIDRs |
| Kill switch | Not applicable | nft `inet sshvpn` table drops anything that would leak; survives a crash (fail-closed) until `sshvpn cleanup` |
| Needs | Any user (except DNS `:53`, which needs root) | Root / `CAP_NET_ADMIN` |
| Test first | — | In a network namespace (`vpntest`), never on the management session's own namespace — see the verification section |

## Start options

Commands (all take `-c <config>`; default `config.json`):

| Command | What it does |
|---|---|
| `sshvpn up -c config.json` | Start everything in the foreground (blocks until SIGINT/SIGTERM). Waits up to 45s for a healthy tunnel; exits if none appears. Refuses to start if the pidfile says an instance is already running. |
| `sshvpn down -c config.json` | SIGTERM the running instance (from the pidfile) and wait up to 20s for it to stop. Graceful: kills the `ssh -D` children, closes listeners, removes the pidfile; in TUN mode also disarms the nft table and restores routes. |
| `sshvpn status -c config.json` | Running or not; when running, shows profile, `user@host:port` (pool size), the three listen addresses and the TUN settings. |
| `sshvpn cleanup -c config.json` | Remove stale TUN/nft artefacts after a crash (restores the default route from `/run/sshvpn-tun-gateway`). Refuses to run while an instance is alive — stop it first. |
| `sshvpn version` | Print the version (`0.4.0-phase4`). |

Config reference (`config.json`; only `ssh.host` and `ssh.key_file`
are required — everything else has a default):

| Field | Default | Meaning |
|---|---|---|
| `profile` | `""` | Name for this instance; recorded in the TUN state file and shown in logs/`status`. Use a distinct value per config when running two instances. |
| `ssh.host` | — (required) | VPS address (IP or hostname). Prefer an IP literal: a hostname is resolved once by the system resolver at startup. |
| `ssh.port` | `22` | SSH port on the VPS. |
| `ssh.user` | `root` | SSH login user on the VPS. |
| `ssh.key_file` | — (required) | Private key for this machine (dedicated keypair, see above). |
| `ssh.pool_size` | `2` | Number of `ssh -D` tunnels kept up (clamped to 1–4). |
| `ssh.server_alive_interval` | `10` (s) | SSH keepalive interval, passed to `ssh -o ServerAliveInterval=`. |
| `ssh.server_alive_count_max` | `3` | Missed keepalives before ssh gives up the tunnel. |
| `socks5.listen` | `127.0.0.1:1080` | SOCKS5 listen address. |
| `http.listen` | `127.0.0.1:8080` | HTTP proxy listen address. |
| `dns.listen` | `127.0.0.1:53` | Local DNS listen address (privileged port → run as root). |
| `dns.upstreams` | `1.1.1.1:53`, `8.8.8.8:53` | Upstream resolvers, reached over TCP through the tunnel. |
| `dns.cache_size` | `1024` | Cached answers (TTL-honouring). |
| `tun` | disabled | `true` enables TUN mode with defaults, or an object (below). |
| `tun.interface` | `tun0` | TUN device name. |
| `tun.address` | `10.8.0.1/24` | Address assigned to the TUN device. |
| `tun.mtu` | `1500` | TUN MTU. |
| `tun.kill_switch` | `false` | Arm the nft kill switch in TUN mode. Must be opted into; the shipped example sets it `true`. |
| `split.direct` | `[]` | CIDRs that bypass the tunnel (TUN exception routes + split-aware dial). |
| `split.direct_file` | `""` | File with one CIDR per line (same effect; reloadable with SIGHUP in TUN mode). |
| `udp.relay` | `false` | Enable the badvpn-udpgw full-UDP relay (needs udpgw on the VPS). |
| `udp.udpgw_addr` | `127.0.0.1:7300` | udpgw address **on the VPS** (reached through the tunnel). |
| `log_level` | `info` | `debug` / `info` / `warn` / `error`. |
| `pid_file` | `sshvpn.pid` | Pidfile path; must differ per instance when running two. |

Other runtime behaviour: `SIGHUP` reloads the split direct list
(TUN mode only — any other config change needs a restart);
`systemctl start/stop/restart sshvpn` wraps the same binary via
`systemd/sshvpn.service` (installed disabled; `enable` it only if
it should start on boot; `Restart=on-failure`, 5s delay).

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
  Phase 3 classifies failures as local / remote / unknown: local
  faults retry on a flat 2s cadence for 20s and never mark a tunnel
  unhealthy, remote faults use exponential backoff; each launch bumps
  a per-tunnel generation so stale probe/dial results are ignored;
  `Nudge()` wakes supervisors immediately after a network change.
  Keepalive default is 10s x 3 (was 15s x 3).
- `internal/socks5` — SOCKS5 server.
- `internal/httpproxy` — HTTP CONNECT + absolute-URI proxy.
- `internal/dns` — UDP/53 listener, DNS-over-TCP via the pool,
  TTL cache, EDNS size handling, SERVFAIL on upstream failure.
  Phase 3 bounds it (Swift N2): 256 outstanding questions, 32
  waiters per question (identical questions coalesce onto one
  upstream query), 2 reused TCP connections per upstream / 6 total /
  64 queries per connection, one 5s deadline per query covering
  queueing + all upstream attempts; failures are classified and only
  timeouts + failed connections count against an upstream's health
  (3 in a row rests it 30s); counters via `Server.Stats()`.
- `internal/config` — JSON config loading with defaults.
- `internal/log` — leveled stdout logging.
- `internal/relay` — bidirectional copy with half-close.

Phase 2 adds:

- `internal/tun` — opens `/dev/net/tun`, installs the routing (main
  default route via the TUN device + exception routes via the normal
  gateway for the SSH endpoint, the management SSH session and
  split-tunnel direct CIDRs), records the pre-TUN gateway in
  `/run/sshvpn-tun-gateway` for crash recovery. The state file also
  records the run owner (`# owner_pid=`, `# profile=`,
  `# kill_switch=`, `# started=`) so `sshvpn cleanup` can refuse to
  tear down a live run's table; `RebuildExceptions` re-installs the
  exception routes via a new gateway after a network change, and
  `WatchNetworkChanges` polls the physical network fingerprint every
  2s — the route to the SSH endpoint, the raw default-route table and
  the physical interface address (the main default route alone cannot
  see a change while it points at tun0) — (Phase 3, Swift N4).
- `internal/tunmode` — packet loop: TCP to the userspace stack, UDP/53
  to the DNS-over-TCP service, other UDP to the badvpn-udpgw relay when
  detected, everything else dropped.
- `internal/tcpip` — minimal userspace TCP stack (IPv4 only, in-order,
  retransmission) that terminates kernel connections and relays them
  through the pool; plus IPv4/TCP/UDP parse/build helpers.
- `internal/split` — split-tunnel direct CIDR list (inline or file);
  used by the TUN exception routes, the nft filter and the
  split-aware dial path (SOCKS5/HTTP dial direct for listed hosts).
- `internal/killswitch` — nftables `inet sshvpn` filter chain: accepts
  loopback, the SSH endpoint, the management SSH session, the TUN
  interface and split direct destinations, drops everything else.
  The table survives a crash (fail-closed) and is removed by clean
  shutdown or by `sshvpn cleanup`. Phase 3: `Arm` is atomic
  (delete+create in one `nft -f` transaction, never Disarm-then-Arm)
  and verified after every apply (`nft list table` must show the
  filtering chain), with 3x/2s retry; `tunmode.Start` arms the kill
  switch *before* restoring the normal default route, and any error
  after arming fails closed (no route restored, table stays armed —
  run `sshvpn cleanup` to restore connectivity).
- `internal/udpgw` — badvpn-udpgw probe + multiplexed relay client.
- `systemd/sshvpn.service` — systemd unit (proxy-only `config.json`).

Phase 3 (SwiftSshVPN Sprint 5 N2 + Sprint 6 N4 ports) adds:

- **Fail-closed restart**: kill-switch arming moved before route
  restoration, atomic + verified, owner recorded in the state file
  (see `internal/killswitch` and `internal/tun` above).
- **Bounded DNS forwarder**: limits, coalescing, reused connections,
  single 5s deadline, resolver health (see `internal/dns` above).
- **Network-switch recovery**: a watcher polls the default route
  every 2s; on a change it rebuilds the exception routes, re-arms
  the kill switch and nudges the pool, and local dial failures retry
  every 2s for 20s instead of backing off to 30s (see
  `internal/pool` above). In proxy-only mode the watcher only nudges
  the pool.

Phase 4 (DNS hardening, from the Tencent Phase 3 test) adds:

- **TXID rewrite for coalesced waiters**: every caller gets its own
  Transaction ID back — previously a waiter received the leader's
  response slice verbatim and its stub resolver dropped the reply
  (verified live on Tencent: waiter 0xBBBB got leader 0xAAAA's
  response). The cache-hit path already rewrote the ID; the
  forward path now does too, on a per-caller copy.
- **Stale pooled-connection retry**: an EOF/reset on a reused
  connection is retried exactly once on a freshly dialed connection
  inside the same 5s per-query deadline, and does not count against
  resolver health. Rationale: on Tencent's lossy China–Seoul link
  (232ms, ~2/3 packet loss) connections idle 30s+ go stale and the
  first query after the gap got EOF → SERVFAIL. Pooled connections
  idle past 15s are now closed at hand-out instead of reused.
  EOF on a fresh connection still counts as a failure, as before.
- **Case-insensitive cache key**: QNAME labels are lowercased when
  building the cache/coalescing key, so `Example.COM` and
  `example.com` share entries. Only the key is normalised; the
  response itself is untouched.

Phase 4 continued (Gemini review, Sprint 1 + Sprint 2 items 1, 3–7):

- **readLoop no longer blocks on DNS/UDP** (item 1): TUN-mode DNS
  queries are dispatched to a bounded worker pool (256 in-flight,
  matching the DNS forwarder cap) and udpgw sends go through a
  bounded queue drained by a single sender goroutine, so a stalled
  DNS upstream (5s) or udpgw reconnect (~10s) can no longer freeze
  TCP/ACK processing on tun0.
- **Pool hardening** (item 3): `Nudge()` is now a broadcast
  (close-and-replace channel) so every supervisor and the health
  loop wake up, not just one consumer; `launch()` SIGTERMs (then
  SIGKILLs) a stray ssh child when it times out or the pool stops,
  instead of leaking it; `socks5Dial` honours the caller's context
  deadline (capped at 10s); health probes run concurrently and a
  successful launch triggers an immediate probe; ssh is started
  with `-F /dev/null` so a host `~/.ssh/config` cannot inject a
  conflicting ProxyCommand/ControlMaster.
- **TUN via poll(2)** (item 4): `Device.Read` uses `poll` instead
  of `syscall.Select`, removing the panic if the TUN fd ever reaches
  1024 (unlikely in practice — the fd is opened early and is
  normally a low number — but real); `Write` waits briefly for
  POLLOUT on EAGAIN instead of silently dropping; a default route
  with no gateway (`default dev eth0`) now installs exception
  routes as `dev <iface>` instead of `via <nil>`, and failure to
  install the SSH-host exception route is fatal in `Setup`.
- **Userspace TCP stack flow control** (item 5): `sendBuf` is
  capped at 256 KiB per connection with backpressure to the SSH
  tunnel (was unbounded); the advertised window is computed from
  remaining `inBuf` capacity (0 when full, for clean zero-window
  probing, instead of always advertising 65535 while dropping);
  a cumulative ACK covering data+FIN now trims `sendBuf`
  correctly; a lost FIN is retransmitted by `Tick`. The optional
  SYN-ACK deferral was left as a follow-up (larger behavioural
  change, current path already works).
- **HTTP proxy** (item 6): header parsing is case-insensitive
  (`Content-Length:123` and `content-length:` now work; malformed
  or conflicting duplicate Content-Length → 400);
  `Transfer-Encoding: chunked` request bodies are forwarded
  byte-for-byte (chunked wins over Content-Length, which is
  stripped); stalled upstream responses are cut off after 60s
  idle so a handler goroutine cannot park forever.
- **udpgw hardening** (item 7): `f.rebind`/`f.lastSeen` are now
  only touched under the client mutex; `connID` allocation probes
  for a free ID on wraparound instead of colliding; IPv6 replies
  are parsed at the right offset instead of mis-sliced; every
  relay write has a 5s deadline; the flow table is capped at 1024
  with oldest-idle eviction.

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

See [Start options](#start-options) for the full config reference.
The short version: copy `config.example.json` to `config.json` and
set `ssh.host`, `ssh.user` and `ssh.key_file` (adding a VPS is
covered in [Add a VPS](#add-a-vps-tunnel-endpoint)). The key must
already be authorized on the remote host.

## Deploy to a new machine

Prerequisites: a Linux x86_64 host, `sudo`/root access, and SSH
access to the remote (tunnel) host. Go 1.22+ is needed only to build
from source — the binary is static (`CGO_ENABLED=0`), so a copied
binary runs anywhere with no runtime dependencies.

```bash
# 1. Get the code. Build from source:
git clone https://github.com/mikezhang09-code/GoSshVPN.git sshvpn-src
cd sshvpn-src
CGO_ENABLED=0 go build -o sshvpn .
# ... or copy an already-built static binary instead of building.

# 2. Install (root layout; this is the layout the reference
#    installs use — tokyo-dev and tencent-china both use it)
sudo mkdir -p /root/sshvpn
sudo cp sshvpn /root/sshvpn/sshvpn
sudo cp config.example.json /root/sshvpn/config.json
# edit /root/sshvpn/config.json: ssh.host, ssh.user, ssh.key_file,
# pid_file. The other defaults (pool 2, :1080/:8080/:53) are fine.

# 3. SSH key — one dedicated keypair per machine. Never copy a
#    private key between machines. Generate on the new machine:
sudo ssh-keygen -t ed25519 -f /root/.ssh/id_ed25519 -N "" -C "<machine>-sshvpn"
#    Append the public key to the remote host's authorized_keys:
sudo cat /root/.ssh/id_ed25519.pub
#    (add that line to <user>@<remote>:~/.ssh/authorized_keys)
#    Test it before starting sshvpn:
sudo ssh -i /root/.ssh/id_ed25519 <user>@<remote> 'echo OK'

# 4. systemd (proxy-only; it runs the proxy config, so it makes
#    no routing changes)
sudo cp systemd/sshvpn.service /etc/systemd/system/sshvpn.service
sudo systemctl daemon-reload
sudo systemctl start sshvpn
sudo systemctl is-active sshvpn
```

DNS listens on `127.0.0.1:53` (a privileged port) and TUN mode
needs `CAP_NET_ADMIN`, so the service runs as root — the unit
already does that. The unit is installed **disabled**; run
`sudo systemctl enable sshvpn` only if it should start on boot.

Current deployments (2026-12-04): `tokyo-dev` (149.28.28.12) and
`tencent-china` / `VM-0-15-ubuntu` (Tailscale 100.108.39.71), both
tunneling to Seoul (158.247.219.151), each with its own keypair.

## Run

Commands are listed in [Start options](#start-options). The usual
way to run it is the systemd service (proxy-only config, so it
makes no routing changes):

```bash
cp systemd/sshvpn.service /etc/systemd/system/sshvpn.service
systemctl daemon-reload
systemctl start sshvpn    # start / stop / status as usual
systemctl is-active sshvpn
```

The unit runs the proxy-only `config.json` (`tun` unset), so it makes
no routing changes. It is installed disabled; enable it only if the
service should start on boot.

Graceful shutdown kills the ssh children, closes the listeners and
removes the pidfile. In TUN mode it also disarms the nft table,
restores the default route and removes the exception routes.

## Operate

Day-to-day commands (all as root / via `sudo`):

```bash
# service lifecycle
sudo systemctl status sshvpn
sudo systemctl start sshvpn
sudo systemctl stop sshvpn
sudo systemctl restart sshvpn
sudo systemctl enable sshvpn    # start on boot (off by default)

# the CLI against the same config
sudo /root/sshvpn/sshvpn status -c /root/sshvpn/config.json
sudo /root/sshvpn/sshvpn down -c /root/sshvpn/config.json
# up in the foreground (blocks); prefer the systemd service instead:
sudo /root/sshvpn/sshvpn up -c /root/sshvpn/config.json

# logs (sshvpn logs to stdout, captured by the journal)
sudo journalctl -u sshvpn --no-pager -n 50
sudo journalctl -u sshvpn -f

# verify the egress is the tunnel endpoint — it must NOT be the
# machine's own public IP
curl -s --socks5 127.0.0.1:1080 https://ifconfig.me
curl -s --proxy http://127.0.0.1:8080 https://ifconfig.me
dig +short @127.0.0.1 example.com

# after a crash: remove stale TUN/nft artefacts (restores the
# default route from /run/sshvpn-tun-gateway)
sudo /root/sshvpn/sshvpn cleanup -c /root/sshvpn/config.json
```

Operational notes:

- **A crash orphans the `ssh -D` tunnels.** A clean shutdown
  (`down` / `systemctl stop`) kills them, but `kill -9` leaves the
  ssh children running (reparented to PID 1). Kill them by hand
  after a crash (`pgrep -f 'ssh -N -D 127.0.0.1:'`, checking the
  PPID is 1 first).
- **GitHub can be unreachable from mainland China.** A `git clone`
  of this repo from a China VPS can time out (300 s, no route) even
  though a small `ls-remote` may succeed — the connection is flaky,
  not fully down. If sshvpn is already running on that machine,
  route git through it (egress is the tunnel endpoint, e.g. Seoul):
  `git -c http.proxy=http://127.0.0.1:8080 clone https://…`
  (or `socks5://127.0.0.1:1080`). A Tailscale exit node works the
  same way (route the machine's traffic out through a non-China
  node) — note a machine cannot advertise an exit node and use one
  at the same time, so turn advertising off first if it is on. If
  neither is available, transfer the source as a tarball over `scp`
  instead of cloning. (`scp` is the reliable file transfer here;
  `rsync` over SSH and `git clone` over SSH can fail in restricted
  environments — plain `ssh` shell commands and `scp` work.)
- **SSH host key verification.** If a fresh `ssh`/`scp` to a known
  host fails with "Host key verification failed" (missing
  `known_hosts` entry), add the key with
  `ssh-keyscan -t ed25519 <host> >> ~/.ssh/known_hosts` after
  confirming the fingerprint is the host you expect.
- **The service is proxy-only by default.** TUN full-VPN mode is
  off unless the config sets `"tun": {"enabled": true, ...}`.
  Enabling it changes the machine's default route — test it in a
  network namespace first (see the verification section below),
  never on the management session's own namespace.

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

## Phase 2 verification (2026-12-04, tokyo-dev → Seoul 158.247.219.151)

All tests run inside a network namespace (`vpntest`, veth pair
10.200.0.0/24 + NAT, resolv.conf → 127.0.0.1) so a mistake cannot cut
the management SSH session. Test configs: `config-tun.json` (TUN,
no split list) and `config-split.json` (TUN + `split.direct`
`["1.1.1.1/32"]`).

```bash
# set up the namespace once (on the dev box)
ip netns add vpntest
ip link add veth-host type veth peer name veth-test
ip link set veth-test netns vpntest
ip addr add 10.200.0.1/24 dev veth-host; ip link set veth-host up
ip netns exec vpntest ip addr add 10.200.0.2/24 dev veth-test
ip netns exec vpntest ip link set veth-test up
ip netns exec vpntest ip route add default via 10.200.0.1
sysctl -w net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 10.200.0.0/24 -o enp1s0 -j MASQUERADE
iptables -A FORWARD -s 10.200.0.0/24 -o enp1s0 -j ACCEPT
iptables -A FORWARD -d 10.200.0.0/24 -i enp1s0 -j ACCEPT
mkdir -p /etc/netns/vpntest; printf 'nameserver 127.0.0.1\n' > /etc/netns/vpntest/resolv.conf

# start TUN mode in the namespace
ip netns exec vpntest /root/sshvpn/sshvpn up -c /root/sshvpn/config-tun.json
```

Results (all observed 2026-12-04):

- **Build**: `go build ./...`, `go vet ./...`, `gofmt -l .` clean;
  static binary rebuilt, `sshvpn version` → `0.2.0-phase2`.
- **TUN mode**: log `TUN routing installed dev=tun0 addr=10.8.0.1/24
  gateway=10.200.0.1 exceptions=1`; main table `default dev tun0`,
  exception `158.247.219.151 via 10.200.0.1`; `curl https://ifconfig.me`
  → `158.247.219.151`; `curl https://1.1.1.1/cdn-cgi/trace` →
  `ip=158.247.219.151 loc=KR`. DNS inside the namespace resolves via
  the local service. Stop restores `default via 10.200.0.1`, removes
  tun0, the nft table and `/run/sshvpn-tun-gateway`.
- **Split tunneling** (`config-split.json`, direct `1.1.1.1/32`):
  TUN path — `1.1.1.1` → `149.28.28.12` (direct, `loc=JP`),
  `ifconfig.me` → `158.247.219.151` (tunnel); SOCKS5 path — the same
  two IPs (split-aware dial). Route `1.1.1.1 via 10.200.0.1` and nft
  `ip daddr 1.1.1.1 accept` present.
- **Kill switch**: killing both `ssh -D` tunnels → `curl` fails
  (exit 35), tcpdump on veth-test shows 0 packets to the target (no
  leak); pool restarts both tunnels in ~4 s and egress returns to
  `158.247.219.151`. `kill -9` on sshvpn (crash) → tun0 and the
  default route are gone but the nft `inet sshvpn` table **remains**
  (fail-closed); egress fails (exit 6), 0 leaked packets;
  `ip netns exec vpntest ./sshvpn cleanup -c config-split.json`
  removes the table, restores the default route and the exception
  routes, egress back to direct `149.28.28.12`.
- **UDP relay**: badvpn is not in Ubuntu 24.04 apt; built from source
  on Seoul (`/root/badvpn`, `cmake -DBUILD_NOTHING_BY_DEFAULT=1
  -DBUILD_UDPGW=1`, binary `build/udpgw/badvpn-udpgw`), run as
  `badvpn-udpgw --listen-addr 127.0.0.1:7300`. With it running, log
  `udpgw detected, full-UDP relay enabled` and an NTP request from
  the namespace to 162.159.200.1:123 gets a 48-byte reply in 0.07 s.
  With it stopped, log `udpgw not detected, non-DNS UDP will be
  dropped (TCP fallback)` and the same NTP request times out.
- **systemd**: unit installed, `daemon-reload`, `systemctl start
  sshvpn` → `active (running)`, main PID + 2 ssh children, SOCKS5
  egress `158.247.219.151`; `systemctl stop` → `inactive (dead)`,
  journal `shutdown signal received`, `sshvpn stopped`,
  `Deactivated successfully`. Unit left `disabled`.

## Findings from verification (read before changing TUN/routing)

- **fwmark policy routing does not work here.** The original design
  marked packets in an nft route chain and selected a policy table
  with `ip rule fwmark`. nft tracing showed the mark was set, and
  `ip route get … mark` returned the tunnel table — but packets kept
  their original route and never entered the TUN device (they were
  dropped by the kill switch instead). A mark applied in the route
  chain is set after the initial routing lookup and no re-route
  follows. TUN mode now points the **main default route** at the
  TUN device and installs explicit exception routes via the normal
  gateway (SSH endpoint, management peers, split direct CIDRs).
  The fwmark/table-100 code and the nft mark chain were removed.
- **Go's `os.File` cannot read `/dev/net/tun`.** `os.OpenFile` +
  `Read` fails immediately with `read /dev/net/tun: not pollable`
  (Go's runtime poller rejects the fd), so the packet loop spun on
  errors and no packet ever reached the userspace stack — while
  tcpdump proved packets were arriving on tun0. `internal/tun`
  now uses raw syscalls: `syscall.Open`, non-blocking fd,
  `syscall.Select` + `syscall.Read`/`syscall.Write`. Note the
  stdlib `syscall` package has no `FDSet`/`FDZero` helpers on Linux;
  the code sets the bit in `FdSet.Bits` directly.
- **`ip -s link` counters on a TUN device are not a reliable
  packet-flow signal** in this setup: tcpdump on tun0 showed SYNs
  arriving while TX/RX stayed 0. Use tcpdump, not the counters,
  to confirm packets reach the device.
- **Split direct list size**: a full APNIC CN list would mean
  thousands of individual `ip route add` calls at startup (one per
  CIDR). Acceptable for small lists; a large list needs batching or
  an ipset/nft-set approach before it is used in production.
- **Crash orphans the `ssh -D` tunnels.** A clean shutdown
  (SIGTERM via `down` / systemd stop) kills them, but `kill -9` on
  sshvpn leaves the ssh children running (reparented to PID 1).
  They hold idle tunnels to Seoul; kill them by hand after a crash
  (`ps --ppid 1` / `pgrep -f 'ssh -N -D 127.0.0.1:'`, checking the
  PPID is 1 first). A future fix is to run the pool children in
  their own process group and kill the group on shutdown/cleanup.
- **Netns DNS**: `/etc/netns/vpntest/resolv.conf` points at
  127.0.0.1 (sshvpn's DNS service). After sshvpn stops, name
  resolution inside the namespace fails until the service is back
  or the file is pointed at a public resolver — that is expected,
  not a routing failure.
