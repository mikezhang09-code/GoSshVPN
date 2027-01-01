# sshvpn — Linux SSH VPN

A Linux SSH VPN client in Go (stdlib only). It keeps a pool of OpenSSH
`-D` (dynamic SOCKS5) tunnels to a remote host and serves three local
services on top of them:

- **SOCKS5 proxy** (`127.0.0.1:1080`) — RFC 1928, no-auth, CONNECT
  (IPv4 / domain / IPv6).
- **HTTP proxy** (`127.0.0.1:8080`) — CONNECT for HTTPS and plain
  absolute-URI forwarding for HTTP.
- **DNS-over-TCP** (`127.0.0.1:53`) — UDP queries on localhost are
  forwarded over TCP through the tunnel to a configurable upstream
  (default 1.1.1.1 and 8.8.8.8 with failover). Answers are cached
  honoring TTL. This is the DNS-leak fix: no DNS query ever leaves
  the machine outside the tunnel.

No server-side setup is needed on the remote host: anyone with SSH
access can use it. The remote side only needs a running `sshd`.

TUN full-VPN mode is available too: `tun0` becomes the machine's
default route, with exception routes via the normal gateway for the
SSH endpoint, current management SSH peers and split-tunnel direct
CIDRs, and an nft kill switch drops anything that would otherwise leak
out the normal interface.

**Windows (proxy mode):** the same binary builds for Windows 10/11
(`sshvpn.exe`) with SOCKS5, the HTTP proxy, DNS, the daemon, CLI, web
GUI and file transfer. TUN mode and the terminal UI are Linux-only;
see [Windows](#windows-proxy-mode).

There is also a **daemon + terminal UI** mode: one persistent daemon
manages several saved VPS endpoints (each with its own keypair) and
you switch between them live — from the TUI or with
`sshvpn connect <name>` — without restarting anything.

> Development history (phases, sprints, audits, verification
> results, lessons learned) lives in [JOURNAL.md](JOURNAL.md).
> This file is the user manual.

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

## Two ways to run

| | Legacy single-config (`up`) | Daemon + TUI (`daemon` / `ui`) |
|---|---|---|
| VPS endpoints | One, from `config.json` | Several, saved as profiles |
| Switching VPS | Edit the config and restart | `sshvpn connect <name>` or Enter in the TUI — live, no restart |
| Runs as | Foreground process or `sshvpn.service` | Persistent daemon (`sshvpnd.service`), controlled over a Unix socket |
| Best for | A fixed single-purpose box | Interactive use, several endpoints |

The two modes bind the same ports (1080 / 8080 / 53), so they
cannot run at the same time on one machine.

## Multi-VPS with the daemon

```bash
# Start the daemon (as root; it owns the socket and the profiles file)
sudo sshvpn daemon
# or: sudo systemctl start sshvpnd   (see systemd below)

# Add a VPS — one dedicated keypair per machine, generated here
sudo sshvpn vps add tokyo --host 149.28.28.12 --gen-key
#    → prints the public key; append it to the VPS's authorized_keys:
#      echo 'ssh-ed25519 AAAA... sshvpn-tokyo' >> ~/.ssh/authorized_keys
#    (or use an existing key: --key /path/to/private-key)

# Test it, then connect (or hot-switch from another VPS)
sudo sshvpn vps test tokyo
sudo sshvpn connect tokyo
sudo sshvpn vps list          # all profiles: latency, which one is CONNECTED, default (*)
sudo sshvpn status            # is the VPN connected, and via which VPS?
sudo sshvpn logs [-n 50]      # recent daemon logs
sudo sshvpn disconnect        # disconnect the active session

# Interactive UI (same profiles, same daemon)
sudo sshvpn ui

# Web UI (loopback only; opens the Files view as well)
sudo sshvpn gui --no-open
```

`vps add` options: `--user` (default `root`), `--port` (default
`22`), `--pool` (1–4, default `2`), `--mode proxy|tun` (default
`proxy`), `--split-file`, `--notes`, `--ssh-only`, and the jump host
options `--jump-host`, `--jump-port`, `--jump-user`, `--jump-key`,
`--jump-profile` (see "Jump host" below). `vps list --json` prints JSON
(with `vpn_state` and `vpn_profile`).

In `vps list`, the **VPN** column shows `CONNECTED` (or `CONNECTING`) on
the VPS the daemon is using right now, and a line under the table says
whether the VPN is up. **DEFAULT** `*` only marks the VPS that
`sshvpn connect` uses when no name is given; it does not mean connected.
The daemon socket is root-only, so run both commands with `sudo`.
The latency column is filled in by `vps test` (or `t` in the TUI);
connecting alone does not measure it, so an untested profile shows
`-`.

The web UI's **Files** view shows this machine and a selected VPS side by
side. It browses through a separate SFTP connection, so file transfers work
with the VPN disconnected, and keeps one transfer alive in the GUI service
while the browser tab is closed. The view supports multi-select upload and
download, progress, cancellation, reconnect resume, and one global choice
for conflicts. The local pane is the filesystem visible to the GUI process;
the GUI listens on loopback and keeps the existing local trust model.

**SSH and files only profiles.** A VPS you only want to log into or
copy files to — not route traffic through — can have **Use as VPN**
turned off: `sudo sshvpn vps ssh-only <name> on` (or `vps add
--ssh-only`, `v` in the TUI, the **SSH only** / **Use as VPN** button
in the web UI). Such a profile is listed as `SSH-ONLY` and is never
connected as a VPN or proxy: `connect` refuses it (exit code 1), as do
the TUI, the web UI and `daemon --connect`, and a VPN already running on
another VPS is left alone. `sshvpn ssh` (and `s` in the TUI), `put` /
`get` and the Files views work as before. The VPS in use cannot be made SSH-only until you
disconnect; `vps ssh-only <name> off` turns it back into a VPN profile.
Profiles saved before this setting existed stay VPN profiles.

**Native SSH engine (optional, per VPS).** By default each tunnel is an
OpenSSH `ssh -D` process, whose fixed 2 MB channel window caps a single
download at about 8 MB/s on a 250 ms link. `sudo sshvpn vps engine <name>
native` switches that VPS's tunnels to the built-in SSH client, which
grows the window with the round trip (measured Japan → Frankfurt: single
downloads 9–26 MB/s against 7.5–8.3 with OpenSSH; parallel downloads on
par). It takes effect at the next connect and is refused for the VPS in
use; `vps engine <name> openssh` switches back. Native supports
curve25519 key exchange, AES-GCM, ed25519 / ECDSA / RSA host keys
checked against `known_hosts` with the profile's host-key policy, and
key login with a key **without a passphrase** (as `--gen-key` creates).
It does not read `~/.ssh/config`, the SSH agent or certificates; such
setups stay on `openssh`. File transfer (`put` / `get` and the Files
views) follows the same setting: on `native` it runs SFTP over the
built-in client, which makes downloads faster on long links (Japan →
Frankfurt, 64 MB: 7.6 MB/s against 4.5 over OpenSSH). Uploads change
little, because for them the server's own SSH window sets the pace.
`sshvpn ssh` (and `s` in the TUI) always uses OpenSSH: a terminal
gains nothing from a larger window. `sshvpn status` shows `ssh engine: native`
while a native session runs, and the tunnel tiles say `native SSH`.

**Jump host (optional, per VPS).** A VPS that this machine cannot reach
directly — a private or tailnet address, or a host behind a bastion — can
be reached through another SSH host, like OpenSSH's `ProxyJump`. The
jump host only opens a TCP channel to the VPS (it needs
`AllowTcpForwarding` to allow that); the SSH login and the host key check
are end to end with the VPS, and nothing is installed or run on either
machine.

```bash
# 10.0.0.5 is only reachable from bastion.example.com
sudo sshvpn vps add office --host 10.0.0.5 --user ubuntu --key /root/.ssh/office \
     --jump-host bastion.example.com --jump-user ops --jump-key /root/.ssh/bastion
# or copy the jump host from a VPS you already saved:
sudo sshvpn vps add office --host 10.0.0.5 --user ubuntu --key /root/.ssh/office --jump-profile bastion
sudo sshvpn vps test office      # tests both hops and says which one failed
```

`--jump-port` defaults to `22`, `--jump-user` to the VPS's user and
`--jump-key` to the VPS's key, so with the same key on both machines
only `--jump-host` is needed. Everything that opens an SSH connection
goes through the jump host: the tunnels (both engines), `vps test`,
`sshvpn ssh` and `s` in the TUI, `put` / `get` and the Files views, with
the VPN connected or not. On `openssh` it is a `ProxyCommand` running a
second hardened `ssh -W` (`-F /dev/null`, the jump key only, the
profile's host-key policy), so `~/.ssh/config` is still not read; on
`native` the built-in client logs in to the jump host and runs the VPS's
SSH connection inside a channel of it, one jump connection per tunnel.
Both hosts' keys are checked against `known_hosts`. On Windows, where
`native` is the default, jump profiles work the same way, including the
GUI Files view. In TUN mode the exception route and the kill switch
allow the jump host, the machine this computer actually connects to;
the kill switch needs it as an IP address. One jump host per VPS
(no chains). `vps list` shows a **JUMP** column when any profile has
one. In the TUI wizard, the question after the key asks for it (the name
of a saved VPS copies that VPS; `none` removes it); in the web GUI it
is under **Jump host** in the VPS form. Profiles without a jump host are
unchanged: no new fields are written and the same commands run.

**TUI keys:** `1/2/3/4` switch views (VPS Servers / Dashboard /
Logs / Files), `↑/↓` or `j/k` select, `Enter` connect, `a` add VPS
(wizard: name → host → port → user → key → jump host → use as VPN →
mode → pool size), `e` edit the selected VPS (the same wizard with every answer
pre-filled — Enter keeps it; the name is fixed, and fields the wizard
does not ask about such as notes and the split list are kept),
`d` delete (asks `y/N` first), `s` SSH terminal (shell on the
selected VPS, back to the TUI on exit), `f` Files, `t` test, `m`
toggle proxy/tun mode, `v` toggle SSH and files only, `p`
export/import VPS profiles (see below), `x` disconnect, `q` quit. The VPN in use cannot be edited or deleted (from any client)
until you disconnect.

The TUI **Files** view (`4` or `f`, bound to the selected VPS) is a
dual-pane browser — this machine on the left, the VPS on the right —
over the same SFTP engine as `put`/`get` and the web GUI, so it works
with the VPN disconnected. `Tab`/`←`/`→` switch pane, `↑/↓` select,
`Enter` opens a directory (on a file: sends it to the other pane),
`h`/`Backspace` goes to the parent directory, `Space` marks entries
for multi-select, `u` uploads marked/cursor local entries into the
remote folder, `g` downloads marked/cursor remote entries into the
local folder, `r` refreshes, `x` cancels a running transfer, `Esc`
returns to the VPS view. Progress and conflicts (`s` skip / `r`
replace / `k` keep both / `c` cancel) are shown under the panes.

**Daemon flags:** `--socket` (default: `/run/sshvpn/control.sock`
as root, `$XDG_RUNTIME_DIR/sshvpn.sock` otherwise),
`--profiles` (default: `/etc/sshvpn/profiles.json` as root,
`~/.config/sshvpn/profiles.json` otherwise),
`--import-config` (imports a legacy `config.json` when the
profiles store is empty — the whole config is kept, so
non-default tunables such as `server_alive_interval` survive),
`--connect <name>` (connect on startup), `--mode`,
`--log-level`. `SSHVPN_SOCKET` / `SSHVPN_PROFILES` env vars
override the defaults.

**Note:** the daemon starts idle — with no `--connect` it listens
on the control socket but opens no tunnels until you run
`sshvpn connect <name>` (or press Enter in the TUI).

## Export and import VPS profiles

Setting up a VPS profile takes work: the endpoint, a key authorized on
the server, the pinned host key, the engine and VPN settings. An
export saves all of that in one file, so you can move it to another
machine (Linux or Windows) or keep it as a backup:

```bash
sudo sshvpn vps export ~/vps.sshvpn               # every profile, with keys
sudo sshvpn vps export ~/two.sshvpn seoul tokyo   # just these
sudo sshvpn vps import ~/vps.sshvpn --list        # show what it holds, change nothing
sudo sshvpn vps import ~/vps.sshvpn               # import (existing names are skipped)
sudo sshvpn vps import ~/vps.sshvpn seoul --replace
```

- **What the file holds:** each profile's settings (including a config
  imported with `--import-config`), its private and public key, and the
  `known_hosts` lines that pin the server's host key. Test results are
  left out. `--no-keys` leaves the private keys out; the imported
  profiles then need a key set with `vps add <name> --key ...`.
- **Encryption:** the whole content, server addresses included, is
  encrypted with a passphrase you choose (AES-256-GCM, key derived with
  PBKDF2-SHA256, 600,000 rounds). The file is written readable by you
  only. Without the passphrase it cannot be opened, and nothing can
  recover it.
- **Passphrase input:** asked twice on the terminal for an export, once
  for an import. For scripts, use `--passphrase-file <file>` or the
  `SSHVPN_PASSPHRASE` environment variable.
- **On import:** keys go to `~/.ssh/sshvpn_<name>` (owner-only) of the
  user running the command, and the profile points at that path, so a
  file made on Linux works on Windows and the other way round. A
  different key already at that path is never overwritten; the import
  uses `sshvpn_<name>-2` instead. Host-key lines already in
  `known_hosts` are not added twice. A profile whose name already exists
  is skipped unless you pass `--replace`.
- **Engine:** the file records each profile's effective engine, so a
  Linux profile on the default `openssh` stays `openssh` on Windows
  (where the default is `native`), and the other way round.
- **Jump hosts:** a profile's jump host settings are kept, the
  `known_hosts` lines of both the VPS and the jump host are exported,
  and a separate jump key is imported as `~/.ssh/sshvpn_<name>-jump`
  (a jump key that is the profile's own key is stored once).
- **Not included:** split-rule files (`split_file`) are paths on the
  old machine; the import warns when one does not exist.

Run it with `sudo` on Linux, like the other `vps` commands: the keys
then go to root's `~/.ssh`, where the daemon reads them. The TUI (`p`
on the VPS Servers view) and the web GUI (Export / Import on the VPS
Servers page) do the same, with a file picker and a download in the
GUI.

## Web GUI

The same daemon can be driven from a browser. The GUI is an
embedded web app (zero dependencies, served from the binary):

```bash
sudo sshvpn gui [--listen 127.0.0.1:18080] [--no-open]
```

It opens the browser automatically (Chrome/Chromium `--app`
window, otherwise `xdg-open`) and shows: a connection switch with
proxy/TUN mode toggle, live throughput chart, local endpoints and
DNS stats, the SSH tunnel pool, the VPS table (add/test/connect/
delete, with one-click ed25519 key generation, and encrypted
export/import of the profiles), and logs plus a
recovery button (cleanup of stale TUN/nft artefacts). It polls the
daemon once a second.

For everyday use, run it as a service instead:

```bash
sudo cp systemd/sshvpn-gui.service /etc/systemd/system/sshvpn-gui.service
sudo systemctl daemon-reload
sudo systemctl enable --now sshvpn-gui
```

The service runs as root — that is required, because the daemon's
control socket is root-only: a GUI started as an ordinary desktop
user cannot reach the daemon. The desktop entry in
`desktop/sshvpn.desktop` (install to
`~/.local/share/applications/`) therefore does not start a GUI
process; it just opens the browser to
`http://127.0.0.1:18080`, and the root-run service provides the
page. The service must be running before the icon works.

The GUI listens on loopback only by default (a warning is printed
for a non-loopback address), and mutating API calls require a
loopback `Origin` (CSRF guard). To view the GUI of a remote
machine, forward the port over SSH instead of exposing it:
`ssh -L 18080:127.0.0.1:18080 <host>`, then open
`http://127.0.0.1:18080` in a local browser.

## SSH terminal (open a shell on a VPS)

Pick any saved profile and get a shell on that VPS — the
equivalent of SwiftSshVPN's SSH Terminal window:

```bash
sudo sshvpn ssh seoul                  # interactive shell
sudo sshvpn ssh seoul -- uptime        # run one command, then exit
sudo sshvpn ssh seoul --print          # show the ssh command, don't connect
```

It runs `/usr/bin/ssh` with the profile's endpoint and key and
the same options as the tunnel pool (`-F /dev/null`, explicit
`-i` key, `IdentitiesOnly`, `StrictHostKeyChecking` from the
profile, keepalives from the profile). The interactive shell
replaces the `sshvpn` process, so job control, signals and the
exit code behave exactly like plain `ssh`. It opens a fresh
key-authenticated session — unlike Swift, it does not multiplex
over an already-connected tunnel, because the Go tunnel pool
runs `ssh -D` with no ControlMaster socket.

**From the TUI:** press `s` on a VPS (VPN or SSH-only) in the VPS
Servers view. The TUI steps aside and the same ssh command runs in
the same terminal window; when the shell exits (`exit`, Ctrl-D, or the
connection drops) the TUI comes back with a "SSH session ended" line.
The daemon and any running VPN are not touched. If ssh itself fails
(connection refused, key rejected, host key changed — exit code 255),
its error stays on screen until you press Enter. A Ctrl-C while ssh is
still connecting stops ssh, not the TUI.

## File transfer (headless SFTP)

The CLI copies files through a separate SSH/SFTP connection, so the VPN may
be disconnected while a transfer runs. The complete source tree is scanned
before anything is written. Existing names default to **skip**; use one of
the flags below to choose a different answer for every conflict.

```bash
sudo sshvpn put seoul ./photo.jpg ./folder /home/root/inbox
sudo sshvpn get seoul /home/root/inbox ./downloads
sudo sshvpn put seoul ./folder /home/root/inbox --keep-both
```

`put` and `get` require the final argument to be an existing destination
directory. Folders are copied recursively. New files and folders retain
their permissions (setuid/setgid stripped) and modification times; a
replaced file keeps the permissions it already had. An interrupted file is kept as a
`.sshvpn-*.part` file and resumed by a later invocation; cancellation removes
the partials. Without a conflict flag, an interactive terminal prompts once
for `skip`, `replace`, `keep both`, or `cancel`. Non-interactive input uses
skip. Use `--profiles <path>` to select a profile store.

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
```

With the daemon this is one command instead
(`sudo sshvpn vps add <name> --host <ip> --gen-key`, then step 2
with the printed public key). The profile is only a bookmark —
it grants nothing by itself. What grants access is the public
key in the VPS's `authorized_keys`: the VPS sends a random
challenge, the client signs it with the private key, the VPS
verifies the signature with the stored public key. The private
key never leaves the client machine.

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
| Test first | — | In a network namespace (`vpntest`), never on the management session's own namespace — see JOURNAL.md |

## Commands

Legacy single-config commands (take `-c <config>`; default
`config.json`):

| Command | What it does |
|---|---|
| `sshvpn up -c config.json` | Start everything in the foreground (blocks until SIGINT/SIGTERM). Waits up to 45s for a healthy tunnel; exits if none appears. Refuses to start if the pidfile says an instance is already running. |
| `sshvpn down -c config.json` | SIGTERM the running instance (from the pidfile) and wait up to 20s for it to stop. Graceful: kills the `ssh -D` children, closes listeners, removes the pidfile; in TUN mode also disarms the nft table and restores routes. |
| `sshvpn status [-c config.json] [--json]` | Asks the daemon first: whether the VPN is connected, which VPS (`user@host:port`), mode, uptime, healthy tunnels, listen addresses and traffic; when disconnected, the default VPS and any last error. Also reports a legacy `sshvpn up -c config.json` instance if one is running (the default `config.json` is only checked when it exists). |
| `sshvpn cleanup -c config.json` | Remove stale TUN/nft artefacts after a crash (restores the default route from `/run/sshvpn-tun-gateway`). Refuses to run while an instance is alive — stop it first. |
| `sshvpn version` | Print the version (`0.23.0-jump-host`). |

Daemon / multi-VPS commands:

| Command | What it does |
|---|---|
| `sshvpn daemon [flags]` | Run the persistent multi-VPS daemon (see above). |
| `sshvpn ui` (`tui`) | Launch the interactive terminal UI against the daemon. |
| `sshvpn vps list [--json]` | List saved VPS profiles with latency, the connected one (VPN column) and the default (`*`). |
| `sshvpn vps add <name> --host <ip> [--user root] [--port 22] [--key path \| --gen-key] [--mode proxy\|tun] [--pool 2] [--ssh-only] [--jump-host <host> [--jump-user u] [--jump-port 22] [--jump-key path] \| --jump-profile <name>]` | Save a VPS profile (generates a dedicated keypair with `--gen-key`). |
| `sshvpn vps rm <name>` | Delete a profile. |
| `sshvpn vps test <name>` | Probe reachability (TCP + SSH login, with the profile's SSH engine and through its jump host if it has one); records the latency shown by `vps list`. |
| `sshvpn vps pubkey <name>` | Print the profile's public key (to authorize on the VPS). |
| `sshvpn vps ssh-only <name> on\|off` | `on`: SSH terminal and files only, never connected as a VPN. `off`: a VPN profile again. Refused for the VPS in use. |
| `sshvpn vps engine <name> openssh\|native` | SSH engine for this VPS's tunnels and file transfer: `openssh` (the Linux default, `ssh` processes) or `native` (the Windows default; built-in client, faster single downloads on long links; needs a key without a passphrase). Tunnels switch at the next connect, file transfer at the next transfer; refused for the VPS in use. `sshvpn ssh` always uses OpenSSH. |
| `sshvpn vps export <file> [name...] [--no-keys] [--force] [--passphrase-file f]` | Save VPS profiles (all, or the named ones) with their keys and pinned host keys to a passphrase-encrypted file. See "Export and import VPS profiles". |
| `sshvpn vps import <file> [name...] [--list] [--replace] [--passphrase-file f]` | Restore them: keys to `~/.ssh/sshvpn_<name>`, host keys to `known_hosts`. `--list` shows the file's content; existing names are skipped unless `--replace`. |
| `sshvpn connect <name> [--mode proxy\|tun]` (`switch` is an alias) | Connect (or hot-switch) to a VPS via the daemon. |
| `sshvpn ssh <name> [-- <command...>]` (`shell` is an alias) | Open an interactive shell on a VPS, or run one remote command; `--print` shows the ssh command without connecting. |
| `sshvpn put <name> <local-path...> <remote-dir>` | Upload files or folders over a separate SFTP connection; `--replace`, `--skip`, and `--keep-both` choose conflicts. |
| `sshvpn get <name> <remote-path...> <local-dir>` | Download files or folders over a separate SFTP connection; conflict flags have the same meaning. |
| `sshvpn disconnect` | Disconnect the active daemon session. |
| `sshvpn logs [-n 50]` | Show recent daemon logs. |
| `sshvpn start [--no-gui] [--no-open] [--listen 127.0.0.1:18080]` | Windows: run the daemon and the web GUI as hidden background processes of the current user (logs in `%LocalAppData%\sshvpn`), then open the GUI in the browser. Double-clicking `sshvpn.exe` does the same. On Linux use systemd. |
| `sshvpn stop` | Windows: disconnect, then stop the processes `sshvpn start` started. |
| `sshvpn autostart on\|off\|status` | Windows: run `sshvpn start --no-open` at logon (a per-user `Run` registry entry). |

## Config reference (`config.json`)

Only `ssh.host` and `ssh.key_file` are required — everything else
has a default. (The daemon stores the whole loaded config with
each profile, so importing a legacy config preserves every
non-default value.)

| Field | Default | Meaning |
|---|---|---|
| `profile` | `""` | Name for this instance; recorded in the TUN state file and shown in logs/`status`. |
| `ssh.host` | — (required) | VPS address (IP or hostname). Prefer an IP literal: a hostname is resolved once by the system resolver at startup. |
| `ssh.port` | `22` | SSH port on the VPS. |
| `ssh.user` | `root` | SSH login user on the VPS. |
| `ssh.key_file` | — (required) | Private key for this machine (dedicated keypair, see above). |
| `ssh.pool_size` | `2` | Number of `ssh -D` tunnels kept up (clamped to 1–4). |
| `ssh.server_alive_interval` | `10` (s) | SSH keepalive interval, passed to `ssh -o ServerAliveInterval=`. |
| `ssh.server_alive_count_max` | `3` | Missed keepalives before ssh gives up the tunnel. |
| `ssh.probe_addr` | `1.1.1.1:443` | Address the tunnel health probe dials through each tunnel. |
| `ssh.strict_host_key_checking` | `accept-new` | `accept-new` trusts a host key on first sight then pins it; `yes` is strict — the key must already be in `~/.ssh/known_hosts`. |
| `ssh.jump_host` | — (none) | Optional jump host (IP or hostname) to reach `ssh.host` through; see "Jump host". In TUN mode with the kill switch it must be an IP. |
| `ssh.jump_port` | `22` | SSH port of the jump host. |
| `ssh.jump_user` | `ssh.user` | Login user on the jump host. |
| `ssh.jump_key_file` | `ssh.key_file` | Private key for the jump host. |
| `ssh.engine` | `openssh` | Tunnel pool SSH engine: `openssh` (one `ssh -D` per tunnel) or `native` (built-in client; see "Native SSH engine"). A profile's `vps engine` setting overrides it. |
| `socks5.listen` | `127.0.0.1:1080` | SOCKS5 listen address. |
| `socks5.max_conns` | `0` (unlimited) | Cap on simultaneous SOCKS5 connections. |
| `socks5.relay_idle_timeout_seconds` | `0` | Idle timeout for a relayed SOCKS5 connection. |
| `http.listen` | `127.0.0.1:8080` | HTTP proxy listen address. |
| `http.max_conns` | `0` (unlimited) | Cap on simultaneous HTTP proxy connections. |
| `http.relay_idle_timeout_seconds` | `0` | Idle timeout for a relayed HTTP proxy connection. |
| `dns.listen` | `127.0.0.1:53` | Local DNS listen address (privileged port → run as root). |
| `dns.upstreams` | `1.1.1.1:53`, `8.8.8.8:53` | Upstream resolvers, reached over TCP through the tunnel. |
| `dns.cache_size` | `1024` | Cached answers (TTL-honouring). |
| `tun` | disabled | `true` enables TUN mode with defaults, or an object (below). |
| `tun.interface` | `tun0` | TUN device name. |
| `tun.address` | `10.8.0.1/24` | Address assigned to the TUN device. |
| `tun.mtu` | `1500` | TUN MTU. |
| `tun.kill_switch` | `false` | Arm the nft kill switch in TUN mode. Must be opted into; the shipped example sets it `true`. |
| `tun.block_ipv6` | `true` | Black-hole IPv6 while the kill switch is off / TUN is up. |
| `tun.manage_dns` | `true` | On hosts that resolve through **systemd-resolved** (Ubuntu's default), point it at the tunnel while TUN mode is up: `tun0` gets the DNS upstreams (IPv4 ones, e.g. `1.1.1.1`) and routing domain `~.`, so every lookup goes through the tunnel. Otherwise cloud resolvers with their own route (such as `169.254.169.254`) bypass `tun0`: they leak with the kill switch off and fail with it on. Undone on stop (`resolvectl revert tun0`); after a crash, resolved drops the settings itself when `tun0` disappears. Nothing on disk is changed. Hosts with a plain `/etc/resolv.conf` (or one written by Tailscale) are left alone, since their queries already enter the tunnel. |
| `tun.allow_interfaces` | `["tailscale0"]` | Interfaces the kill switch and the IPv6 block let through. Meant for overlay VPNs like Tailscale, which encrypt their packets and send them out over the default route (the tunnel), so this is not a leak; without it the kill switch breaks the tailnet and MagicDNS (so all DNS on a Tailscale host). `[]` allows none. If a Tailscale **exit node** is in use, traffic follows it via `tailscale0` instead of the sshvpn tunnel; sshvpn logs a warning at start. |
| `split.direct` | `[]` | CIDRs that bypass the tunnel (TUN exception routes + split-aware dial). |
| `split.direct_file` | `""` | File with one CIDR per line (same effect; reloadable with SIGHUP). |
| `udp.relay` | `false` | Enable the badvpn-udpgw full-UDP relay (needs udpgw on the VPS). |
| `udp.udpgw_addr` | `127.0.0.1:7300` | udpgw address **on the VPS** (reached through the tunnel). |
| `log_level` | `info` | `debug` / `info` / `warn` / `error`. |
| `pid_file` | `sshvpn.pid` | Pidfile path. |

Other runtime behaviour: `SIGHUP` reloads the split direct list
(any other config change needs a restart).

## systemd

Two units ship in `systemd/`:

- `sshvpn.service` — legacy single-config mode:
  `ExecStart=/root/sshvpn/sshvpn up -c /root/sshvpn/config.json`.
- `sshvpnd.service` — daemon mode:
  `ExecStart=/root/sshvpn/sshvpn daemon --socket /run/sshvpn/control.sock --profiles /etc/sshvpn/profiles.json --import-config /root/sshvpn/config.json`.

```bash
sudo cp systemd/sshvpnd.service /etc/systemd/system/sshvpnd.service
sudo systemctl daemon-reload
sudo systemctl enable --now sshvpnd
sudo systemctl is-active sshvpnd
```

Both units are `Restart=on-failure` (5s delay). DNS listens on
`127.0.0.1:53` (a privileged port) and TUN mode needs
`CAP_NET_ADMIN`, so the service runs as root — the units already
do that. Install **disabled** unless the service should start on
boot; the daemon unit starts idle (no tunnels) unless
`--connect <name>` is added to its `ExecStart`.

## Windows (proxy mode)

`sshvpn.exe` runs on Windows 10 1803+ / Windows 11 (amd64 or arm64)
as a normal user: no admin rights, no service, no driver. It gives
the same SOCKS5 (`127.0.0.1:1080`), HTTP proxy (`127.0.0.1:8080`) and
DNS (`127.0.0.1:53`) as proxy mode on Linux, plus the daemon, CLI,
web GUI, `sshvpn ssh` and `put`/`get`.

Download `sshvpn-<version>-windows-amd64.zip` (or `-arm64`) from the
[Releases page](https://github.com/mikezhang09-code/GoSshVPN/releases)
and unpack it, or build it yourself on any machine with Go:
`GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o sshvpn.exe .`

Double-clicking `sshvpn.exe` starts it: the daemon and the web GUI
run in the background and the GUI opens in the default browser. The
same from a terminal:

```powershell
.\sshvpn.exe start                      # daemon + GUI in the background, opens the GUI
.\sshvpn.exe vps add tokyo --host 203.0.113.10 --gen-key
.\sshvpn.exe vps pubkey tokyo           # authorize it on the VPS
# ... or bring your Linux profiles over instead of adding them again:
#   (on Linux)   sudo sshvpn vps export vps.sshvpn
#   (on Windows) .\sshvpn.exe vps import vps.sshvpn
.\sshvpn.exe connect tokyo
.\sshvpn.exe status
curl.exe --socks5-hostname 127.0.0.1:1080 https://1.1.1.1/cdn-cgi/trace
.\sshvpn.exe autostart on               # optional: start at logon
.\sshvpn.exe stop
```

How it differs from Linux:

- **Engine.** The default SSH engine is `native` (built-in client), so
  no `ssh.exe` is needed for the tunnels or file transfer.
  `vps engine <name> openssh` uses Windows' own OpenSSH client
  (`C:\Windows\System32\OpenSSH\ssh.exe`); its `ssh.exe` children sit
  in a kill-on-close job object, so they die with sshvpn even after a
  crash. `sshvpn ssh` and `--gen-key` always use the OpenSSH client.
- **Files.** Profiles live in `%AppData%\sshvpn\profiles.json`; the
  control socket, logs and pid files in `%LocalAppData%\sshvpn`; keys
  and `known_hosts` in `%USERPROFILE%\.ssh`, as for OpenSSH. Both
  folders are private to the user.
- **Not on Windows:** TUN mode (`connect --mode tun` is refused before
  the running session is touched), the kill switch, system DNS
  handling, `cleanup` (nothing to clean) and the terminal UI (use the
  web GUI). The GUI hides the TUN controls (mode switch, TUN default
  in Add VPS, route cleanup) and always connects in proxy mode, so a
  profile imported from Linux with TUN as its default still connects.
- **Using it:** point apps or the system proxy (Settings → Network →
  Proxy, `127.0.0.1:8080`) at the local proxies, as with proxy mode on
  Linux. System DNS is not changed.
- **Autostart** runs `sshvpn start --no-open` from the per-user `Run`
  key, so no browser opens at logon; a console window may flash
  briefly. Run `autostart on` again to update an entry made by 0.21 or
  earlier, which opened the browser.

## Deploy to a new machine

Prerequisites: a Linux x86_64 host, `sudo`/root access, and SSH
access to the remote (tunnel) host. Go 1.22+ is needed only to build
from source — the binary is static (`CGO_ENABLED=0`), so a copied
binary runs anywhere with no runtime dependencies.

Ready-made binaries are on the
[Releases page](https://github.com/mikezhang09-code/GoSshVPN/releases):
Linux `.tar.gz` (amd64, arm64, riscv64) and Windows `.zip` (amd64,
arm64), with `SHA256SUMS` to check them. Each archive holds the binary,
this README, `config.example.json`, and on Linux the systemd units.
Unpack one and continue at step 2 with its `sshvpn` binary.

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

# 4. systemd — daemon mode (recommended; see above)
sudo cp systemd/sshvpnd.service /etc/systemd/system/sshvpnd.service
sudo systemctl daemon-reload
sudo systemctl enable --now sshvpnd
# then: sudo sshvpn vps list / sudo sshvpn connect <name>
```

## Operate

Day-to-day commands (all as root / via `sudo`):

```bash
# service lifecycle (daemon mode)
sudo systemctl status sshvpnd
sudo systemctl start sshvpnd
sudo systemctl stop sshvpnd
sudo systemctl restart sshvpnd
sudo systemctl enable sshvpnd    # start on boot

# the CLI against the daemon
sudo sshvpn vps list
sudo sshvpn connect seoul
sudo sshvpn logs -n 50
sudo sshvpn ui

# logs (sshvpn logs to stdout, captured by the journal)
sudo journalctl -u sshvpnd --no-pager -n 50
sudo journalctl -u sshvpnd -f

# verify the egress is the tunnel endpoint — it must NOT be the
# machine's own public IP
curl -s --socks5 127.0.0.1:1080 https://ifconfig.me
curl -s --proxy http://127.0.0.1:8080 https://ifconfig.me
dig +short @127.0.0.1 example.com

# after a crash: remove stale TUN/nft artefacts (restores the
# default route from /run/sshvpn-tun-gateway)
sudo sshvpn cleanup -c /root/sshvpn/config.json
```

Operational notes:

- **A crash no longer orphans the `ssh -D` tunnels.** Pool
  children run in their own process group with `Pdeathsig`
  SIGKILL, so `kill -9` on sshvpn takes them down with it
  (verified: 0 orphans, 0 leaks). A clean shutdown (`down` /
  `systemctl stop`) also kills them, closes the listeners and
  removes the pidfile. In TUN mode it also disarms the nft table,
  restores the default route and removes the exception routes.
- **GitHub can be unreachable from mainland China.** A `git clone`
  of this repo from a China VPS can time out even though a small
  `ls-remote` may succeed — the connection is flaky, not fully
  down. If sshvpn is already running on that machine, route git
  through it (egress is the tunnel endpoint, e.g. Seoul):
  `git -c http.proxy=http://127.0.0.1:8080 clone https://…`
  (or `socks5://127.0.0.1:1080`). A Tailscale exit node works the
  same way. If neither is available, transfer the source as a
  tarball over `scp` instead of cloning. (`scp` is the reliable
  file transfer here; `rsync` over SSH and `git clone` over SSH
  can fail in restricted environments — plain `ssh` shell commands
  and `scp` work.)
- **SSH host key verification.** If a fresh `ssh`/`scp` to a known
  host fails with "Host key verification failed" (missing
  `known_hosts` entry), add the key with
  `ssh-keyscan -t ed25519 <host> >> ~/.ssh/known_hosts` after
  confirming the fingerprint is the host you expect. (Slow or
  distant hosts may need `ssh-keyscan -T 15` — the default
  timeout is too short.)
- **The service is proxy-only by default.** TUN full-VPN mode is
  off unless the config sets `"tun": {"enabled": true, ...}`.
  Enabling it changes the machine's default route — test it in a
  network namespace first (see JOURNAL.md), never on the
  management session's own namespace.

## Smoke test (against a working tunnel)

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

## Architecture (short version)

```
                  +-------------- tunnel pool -----------------+
                  |  ssh -D 127.0.0.1:<ephemeral>  ─┐         |
  clients ──►     |  ssh -D 127.0.0.1:<ephemeral>  ─┼──► user@remote:22 ──► internet
  (apps)          +---------------------------------┘   (SOCKS5 via ssh -D)
        ▲
        │ dial through least-loaded healthy tunnel
   ┌────┴─────────────────────────────────────────────────┐
   │ SOCKS5 :1080  ·  HTTP proxy :8080  ·  DNS-over-TCP :53 │
   └──────────────────────────────────────────────────────┘
```

- `internal/pool` — spawns and supervises `ssh -D` processes
  (ephemeral local SOCKS ports), health checks each tunnel,
  restarts with backoff, picks the least-loaded healthy tunnel
  per connection.
- `internal/socks5` — SOCKS5 server. `internal/httpproxy` —
  HTTP CONNECT + absolute-URI proxy. `internal/dns` — UDP/53
  listener, DNS-over-TCP via the pool, TTL cache.
- `internal/tun` / `internal/tunmode` / `internal/tcpip` —
  TUN device, packet loop and the userspace TCP stack (TUN mode).
- `internal/split` — split-tunnel direct CIDR list.
  `internal/killswitch` — nftables fail-closed filter.
  `internal/udpgw` — badvpn-udpgw probe + relay client.
- `internal/control` / `internal/profiles` / `internal/tui` —
  daemon control API, VPS profile store, terminal UI.
- `internal/config` — JSON config loading with defaults.
  `internal/log` — leveled stdout logging.
  `internal/relay` — bidirectional copy with half-close.
  `internal/runstate` — run ID + disconnect counting for `status`.

See [JOURNAL.md](JOURNAL.md) for how each part evolved and what
was verified live.
