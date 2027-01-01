# JOURNAL — GoSshVPN development history

This is the chronological record of how this program was built:
design decisions, audits, bugs found live, and what was verified
where. [README.md](README.md) is the user manual; this file is
the history behind it.

## 2027-01-01 — Jump hosts (0.23.0-jump-host)

A profile can now reach its VPS through another SSH host, like
OpenSSH's `ProxyJump`: for a VPS on a private or tailnet address, or
behind a bastion. It is purely client side: the jump host only opens a
direct-tcpip channel, login and host-key check stay end to end with the
VPS, and nothing runs on either machine. Started from a proposal the
user pasted; what changed from it is noted below.

- **Fields:** `jump_host`, `jump_port`, `jump_user`, `jump_key_file` on
  the profile and on `config.SSHConfig` (omitempty, so profiles without
  a jump host are written byte for byte as before). Defaults are filled
  in where a connection is made (`SSHConfig.Jump()`: port 22, the VPS's
  user and key), not stored. `ValidateJump` refuses a port out of range,
  a host or user that starts with `-` or holds spaces or `@`, and a jump
  host equal to the VPS itself; `Upsert` and `Load` run it.
- **OpenSSH engine** (`internal/sshjump`): one builder used by the
  pool, `sshargs` (SFTP, `sshvpn ssh`, the TUI terminal) and `vps test`.
  It adds `-o ProxyCommand=<ssh -F /dev/null -T -a -x BatchMode,
  the profile's StrictHostKeyChecking, IdentitiesOnly, ControlPath=none,
  keepalives, -i jump key -W [%h]:%p -- jump host>`. Not `-J` as the
  proposal suggested: OpenSSH starts a `-J` hop with none of the outer
  `-o` options, so that hop would use the default host-key policy, try
  any key or agent and could prompt. Quoting: POSIX single quotes for
  `/bin/sh -c`; Windows `CommandLineToArgvW` rules with the executable
  never quoted first on the line (cmd.exe /c strips a leading quote
  pair), falling back to plain `ssh` if its path has a space. `%` is
  doubled except in `-W`'s own tokens.
- **Native engine:** `sshnative.Config.Jump`. `Dial` logs in to the
  jump host (its own key, its own `known_hosts` check), opens a
  direct-tcpip channel to the VPS and runs the whole SSH handshake over
  that channel; the VPS's host key is checked under its own host:port.
  The two connections live and die together. Each tunnel has its own
  jump connection, so a failing one does not take the others down.
  Errors on the first hop come back as `JumpError` (wrapping AuthError,
  OpenError, host-key errors), so `vps test`, the pool and file transfer
  say which hop failed ("Through the jump host ...: login failed").
  The proposal also said the openssh engine's SFTP is broken on
  Windows; it is not (the live Windows test runs put/get and folder
  trees on both engines), but native jump support was needed anyway,
  since native is the Windows default.
- **`vps test`** now tests the way the tunnels connect: the profile's
  engine, its host-key policy (it used to force `accept-new`) and its
  jump host. With a jump host the TCP check and RTT are for the jump
  host, since the VPS may only be reachable from there. Exit status 255
  is ssh's own failure; any other status means the login worked (an
  SFTP-only account fails `echo OK` but logs in), so a login whose
  command exits non-zero is no longer reported as "ssh auth failed".
- **TUN:** the exception route, the kill switch's SSH allowance and the
  network-change watcher use the first hop (`SSHConfig.FirstHop()`):
  the jump host when there is one. With the kill switch it must be an
  IP, as the VPS host already had to be.
- **Front ends:** `vps add --jump-host/--jump-port/--jump-user/--jump-key`
  and `--jump-profile <saved VPS>`; `vps list` shows a JUMP column only
  when some profile has a jump host; the TUI wizard asks after the key
  (a saved VPS name copies it, `none` removes it); the web GUI has a
  **Jump host** section in the VPS form (with a "copy from saved VPS"
  picker) and shows "via ..." in the table and the import preview.
- **Export/import:** pins for both hops are exported; a separate jump
  key travels in the encrypted file and is imported as
  `~/.ssh/sshvpn_<name>-jump` (same no-overwrite rule as the main key);
  a jump key equal to the profile's key is stored once and follows
  `key_file`. The `--list` table and export summary mention jump keys.
- **Tests:** config defaults/validation/omitempty; profile store round
  trip, clearing and loop refusal; ProxyCommand quoting (the POSIX form
  run through `/bin/sh`); pool and `sshargs` argv with and without a
  jump host; native client through a real jump `sshd` (both hosts
  pinned, 4 MB echo, the jump connection dying ends the client, which
  hop failed); native SFTP round trip through a jump; `vps test` through
  a jump for both engines (an `ssh` wrapper points OpenSSH at a temp
  `known_hosts`, and the test checks both hops got pinned); bundle round
  trip with a jump key and pins; wizard and GUI API; kill switch allows
  the jump host.
- **Live-verified on a1-ubuntu-oracle (arm64), 2027-01-01**, with a
  throwaway `sshd` on oracle-japan listening on 127.0.0.1:2222 only
  (reachable from nowhere but oracle-japan itself) and oracle-japan's
  public sshd as the jump host, separate keys for the two hops:
  `vps add --jump-*`, `vps list`, `vps test` (openssh 685 ms, native
  493 ms), `sshvpn ssh` (`SSH_CONNECTION` shows 127.0.0.1 → :2222),
  `put`/`get` of a tree with a space and a non-ASCII name on both
  engines; an isolated daemon (own socket and ports) connected on both
  engines: SOCKS5, HTTP and DNS exit at oracle-japan, 25 MB at
  6.6–6.8 MB/s; killing the target sessions brought both native tunnels
  back in 2 s with exactly one jump connection per tunnel on the jump
  host. TUN mode with the kill switch in the `vpntest` netns on both
  engines: default via tun0, an exception route for the jump host only,
  the kill switch allowing the jump host, exit IP oracle-japan, 7.3 MB/s
  (openssh), routes and nft table gone after stop. Export → import into
  a fresh home → `vps test` OK with both keys and both pins. GUI: the
  VPS list shows the jump fields, remote listing and a folder download
  through the jump. Windows: the live CI test now adds a jump profile
  (the CI host reached through itself at 127.0.0.1:22, which the CI
  user may now forward to) and runs `vps test`, connect, SOCKS5 and
  put/get on both engines plus a GUI remote listing.
- Not done: chains of jump hosts (one hop only), and a jump host given
  as a hostname in TUN mode with the kill switch (same rule as the VPS
  host).

## 2027-01-01 — Windows GUI polish, profiles shared between processes (0.22.0-windows-gui)

- **The GUI knows the platform.** `/api/status` now reports `platform`
  and `tun_supported`. On Windows the page hides the TUN controls (the
  Proxy/TUN switch, the TUN default in Add VPS, the route-cleanup card)
  and always connects in proxy mode, so a profile imported from Linux
  with TUN as its default still connects from the GUI. The "daemon
  offline" hints say `sshvpn start` on Windows (GUI banner, GUI error,
  CLI `connect`) instead of `sudo sshvpn daemon`.
- **`sshvpn start` opens the GUI** in the default browser once it
  answers (`--no-open` to skip). Double-clicking `sshvpn.exe` (a
  console owned by this process alone, `GetConsoleProcessList`) runs
  `start` and keeps the window up for a few seconds. `autostart on` now
  registers `start --no-open`, so logon doesn't open a browser.
- **Bug, both platforms: the GUI's profile list was read once at
  startup.** The GUI process had its own `profiles.Store`, loaded when
  it started. Profiles added or changed later through the daemon (which
  is where the GUI's own Add VPS goes while the daemon runs), the CLI
  or the TUI were missing from its Files view and Test button ("profile
  not found"), engine or key changes were ignored there, and a GUI save
  with the daemon offline could write its stale list over the file.
  `Store` now re-reads the file at the start of every call when its
  modification time or size changed since the store last read or wrote
  it; a damaged or missing file keeps what is in memory. New test with
  two stores on one file.
- **File transfer on Windows, checked.** The code was already
  platform-aware (remote paths always `/`, local paths by the OS rules,
  `pathOps`), but Windows CI only covered one 8 MB file each way: the
  SFTP integration tests skip there (no `sftp-server`). The live
  Windows test now also sends a folder tree (a folder name with a space,
  Chinese and accented names, an empty file) up and back and compares
  every file, checks that a conflict without a flag is skipped and the
  remote file kept, for both engines, and drives the GUI Files API:
  local listing with Windows paths and parent, remote listing, and a
  folder download through `/api/files/transfer`. Still not covered on
  Windows: resuming an interrupted transfer (the logic is shared and
  tested on Linux).
- **Bug found by that test: downloading a folder with subfolders failed
  on Windows.** `ensureFolders` creates folders depth by depth so parents
  exist first, but measured depth by counting `/`. A download's
  destination is a local path, which uses `\` on Windows, so every folder
  counted as depth 0 and all were made at once: children failed with
  "The system cannot find the path specified" and their files were
  skipped as problems. Uploads (remote paths, always `/`) and everything
  on Linux were fine. `pathOps.Depth` counts the side's own separators
  (both `\` and `/` for local Windows paths). New tests: nested local
  folders listed children first, and `Depth` on each kind of path.

## 2027-01-01 — Export and import of VPS profiles (0.21.0-profile-export)

Setting up a profile (endpoint, an authorized key, the pinned host key,
engine and VPN settings) is work worth keeping. `sshvpn vps export` /
`vps import`, `p` in the TUI and Export / Import in the GUI now move
it between machines, Linux and Windows alike, or keep it as a backup.

- **Format** (`internal/bundle`): one JSON file. A small header (format,
  version, KDF, iterations, salt, nonce) and the encrypted payload:
  profiles, each profile's private and public key, and the
  `known_hosts` lines pinning its host key. AES-256-GCM with the header
  as additional data, so the header cannot be altered either; key from
  PBKDF2-HMAC-SHA256, 600k iterations. Go 1.22 has no PBKDF2 in the
  standard library and the module takes no dependencies, so it is
  hand-written (checked against the RFC 7914 vectors). Decrypt accepts
  100k-10M iterations only, so a crafted file cannot make import spin
  or derive with a trivial factor. Nothing is in the clear: not even
  server addresses.
- **Keys:** the user chose encrypted keys in the file over profiles
  only or plain keys. `--no-keys` still exists.
- **Import** writes keys to `~/.ssh/sshvpn_<name>` of the running user
  and points the profile there, so paths from another OS don't matter.
  A different key at that path is never overwritten (`-2`, `-3`, ... are
  used); an identical one is reused, so importing twice is harmless.
  Host-key lines are appended only if missing. Existing names are
  skipped unless `--replace`; one profile's failure does not stop the
  others. Profiles are written through the daemon when it runs
  (`UpsertVPS`), so the connected-profile rules still apply.
- **Engine:** an unset engine means the platform default, which differs
  between Linux (openssh) and Windows (native). Export writes the
  effective engine explicitly, so a profile behaves the same after a
  move; the local store then drops it again if it equals the local
  default.
- `sshnative` exports `UserSSHDir`, `KnownHostsFiles` and
  `KnownHostsEntries` (reusing its known_hosts matcher, including
  hashed and `[host]:port` entries) for this.
- **Passphrase input:** no-echo terminal read on Linux (termios) and
  Windows (console mode), `--passphrase-file`, or `SSHVPN_PASSPHRASE`;
  with no terminal and neither set, the command fails instead of
  hanging.

Verified: `go test -race ./...` and `go vet` (also GOOS=windows) clean;
riscv64 build OK. New tests cover the PBKDF2 vectors, the round trip,
tampered headers, wrong passphrases, weak iteration counts, key
conflicts, skip/replace/only, the GUI endpoints (including the CSRF
guard) and the TUI flow driven through its key channel. On this box, an
end-to-end CLI run with temporary homes copied the key byte for byte
and pinned the host key. An export of the six real profiles
(`--no-keys`, through the running 0.19 daemon) found host-key pins for
all six and no address in the clear; the file was deleted. The Windows
live test now exports the CI profile, deletes it and its key, imports
it, and runs both engines with the imported key.

Also new: GitHub releases. Pushing a tag `vX.Y.Z` runs
`.github/workflows/release.yml`: it calls the full CI (made callable
with `workflow_call`, live Windows test forced on), refuses a tag that
does not match `const version`, builds stripped static binaries
(`-trimpath -ldflags "-s -w"`) for linux amd64/arm64/riscv64 and windows
amd64/arm64, packs them (`.tar.gz` with README, example config, systemd
units and desktop entry; `.zip` for Windows) with `SHA256SUMS`, and
publishes them with this JOURNAL entry as the notes. Branch pushes no
longer also run CI for tags. v0.21.0 is the first release.

## 2027-01-01 — Proxy mode on Windows, and CI (0.20.0-windows-proxy)

`sshvpn.exe` now builds and runs on Windows 10 1803+/11 (amd64, arm64)
in proxy mode: SOCKS5, HTTP proxy, DNS, the daemon, CLI, web GUI,
`sshvpn ssh` and `put`/`get`, as a normal user with no service, driver
or admin rights. TUN mode, the kill switch, sysdns and the TUI stay
Linux-only. Same repo, same packages: 17 of 23 packages already built
for Windows; the rest were split by filename (`_linux.go` /
`_windows.go`) so the Linux code paths are unchanged.

- **Process handling:** `proc` reads liveness with OpenProcess and the
  image path with QueryFullProcessImageNameW (Windows cannot cheaply
  read another process's arguments, so an `ssh.exe` never matches the
  pool signature; `sshvpn.exe` does). `pool` puts every `ssh.exe` child
  into one kill-on-close job object whose handle is never closed, the
  Windows counterpart of Pdeathsig (children die with sshvpn, crash
  included), starts it without a console window, and stops it with a
  kill (no SIGTERM for console programs).
- **TUN on Windows:** `tun.CheckSupported()` fails; `Manager.Connect`
  refuses a TUN connect before tearing down the running session, the
  legacy `up` refuses before starting the pool, and `cleanup` has
  nothing to do. Proxy mode's network-change watcher has a Windows
  fingerprint built from the standard library (route choice via a UDP
  "connect", plus up interfaces and their addresses) instead of `ip`.
- **Defaults and paths:** the default engine (`config.DefaultEngine`)
  is `native` on Windows, so no `ssh.exe` is needed; the platform
  default is what an unset engine means and is stored as unset.
  Control socket, logs and pid files in `%LocalAppData%\sshvpn`
  (AF_UNIX works on Windows 10 1803+), profiles in
  `%AppData%\sshvpn`, keys and known_hosts under `%USERPROFILE%\.ssh`,
  system known_hosts in `%ProgramData%\ssh`. `-F` uses `os.DevNull`
  (`NUL`). `sshvpn ssh` runs ssh.exe as a child (no exec on Windows);
  SFTP over OpenSSH runs `ssh` from PATH instead of `/usr/bin/ssh`.
  The control server dials before removing a stale socket instead of
  stat-ing it (stat can fail on a Windows socket file).
- **Background mode (new commands):** `sshvpn start [--no-gui]` runs
  the daemon and GUI as hidden processes that leave the caller's job
  object when allowed, `sshvpn stop` disconnects and stops them (pid
  files checked against the image name), `sshvpn autostart on|off|status`
  manages a per-user `Run` entry. A Task Scheduler entry was the plan;
  the Run key needs no XML or elevation and does the same job. On Linux
  these commands point to systemd.
- **Bugs found on the way (both platforms' code, Windows-visible):**
  file transfer split and joined destination paths with `filepath`,
  which on Windows would turn an upload's remote `/upload/x` into
  `\upload\x`; paths now go through `pathOps` (slash rules for the
  remote side, OS rules for the local side; identical on Linux). The
  GUI's remote listing computed its parent folder the same way (fixed).
  `Store.SetEngine` now clears an engine carried in an imported Base
  config, so choosing the default (stored as unset) cannot let Base's
  value come back: a latent Linux bug too, for a profile imported from
  a config with `ssh.engine` set.
- **CI (new, `.github/workflows/ci.yml`):** Linux job (gofmt; vet,
  including `-tags livevps` and GOOS=windows; cross builds for
  linux/amd64, arm64, riscv64 and windows/amd64, arm64; `go test -race`
  with openssh-server installed so the sshd and SFTP integration tests
  run) and Windows job (vet, `go test ./...`, builds the
  `sshvpn-windows-amd64` artifact). Test changes for Windows: the fake
  ssh is a copy of the test binary named `ssh.exe` that an init func
  turns into the fake (before the test flags are parsed), and it idles
  with a sleep loop (a bare `select{}` trips the deadlock detector
  when it is the only goroutine); tests of Linux-only features
  (`/proc` argv, TUN state, the SO_REUSEPORT fake DNS, udpgw) skip on
  Windows; a job-object test replaces the Pdeathsig test there.
- **Live test on the Windows runner (`windows-live`):** runs
  `.github/scripts/windows-live.ps1` against vultr-free on demand
  (workflow_dispatch or `[live]` in a pushed commit message, never for
  pull requests), with a CI-only key in repo secrets and a dedicated
  `sshvpnci` user on vultr-free: SFTP-only in a chroot
  (`ForceCommand internal-sftp`, `/srv/sshvpn-ci`), no PTY, forwarding
  only to 1.1.1.1:443/80/53 and 8.8.8.8:53
  (`/etc/ssh/sshd_config.d/60-sshvpn-ci.conf`; root's settings checked
  unchanged with `sshd -T`). It starts the background daemon and GUI,
  toggles autostart, adds the VPS, checks that TUN is refused, then for
  each engine connects, checks the exit IP through SOCKS5 and the HTTP
  proxy (CONNECT and plain HTTP) and DNS through 127.0.0.1:53, and
  does an 8 MiB SFTP put/get with matching SHA-256; on openssh it
  kills the daemon hard and checks no `ssh.exe` is left (job object);
  finally `stop` must leave no sshvpn or ssh process.

## 2026-12-27 — File transfer over the native engine (0.19.0-native-sftp)

A profile on `ssh.engine: native` now also runs SFTP over the built-in
client: `put` / `get`, the web Files view and the TUI Files tab all
connect through the new `internal/sftpconn.Connect`, which picks `ssh -s
sftp` (openssh) or `filetransfer.ConnectNative`. Native opens one SSH
connection per SFTP session, a "session" channel with a want-reply
"subsystem sftp" request (`sshnative.Client.Subsystem`; channel opening
is now shared with direct-tcpip), and closes the connection with it.
Errors keep the same classes as the ssh path: auth refused, host key
changed/unknown/revoked and "SFTP is turned off" are rejections (never
retried); anything else is a lost connection, so reconnect-and-resume
works unchanged. Each SFTP connection now carries its pipeline depth:
64 x 32 KiB (2 MiB) over OpenSSH, whose window caps it anyway; 512
(16 MiB, the native per-connection budget) over native. `sshvpn ssh`
stays on OpenSSH.

- **Live, vultr-free, 64 MB file, alternating runs, root's profile:**
  download 4.4–4.6 MB/s (installed 0.18, OpenSSH) vs 7.6–7.7 MB/s
  (native), uploads 4.2–4.3 vs 4.6–4.8. Checksums matched both ways.
  Uploads gain little because there the receiver is sshd, whose
  session-channel window is fixed at 2 MiB; no client change helps.
- **Tests:** `Subsystem` against the throwaway sshd (version handshake,
  budget returned on close, refused subsystem leaves the connection
  usable); `sftpconn` end to end over native (tree + 20 MiB upload and
  download byte-identical; rejections for SFTP off, wrong key, changed
  host key; unreachable stays retryable; a proxy that cuts the first
  connection at 9 MiB mid-download, after which the job reconnects and
  the file is byte-identical).

## 2026-12-27 — Native engine in the tunnel pool, phase 3 (0.18.0-native-pool)

`ssh.engine` (`openssh` default | `native`), set per profile with
`sshvpn vps engine <name> openssh|native` (daemon socket or the store
offline; refused for the VPS in use, like an edit). With `native`, each
pool worker is an `sshnative` connection (`pool/native.go`): launch is
`sshnative.Dial` (key re-read on every launch, keepalives from
`server_alive_*`, host-key policy from the profile, known_hosts in the
running user's home, falling back to the passwd entry because systemd
services have no `$HOME`), dial and probe open a direct-tcpip channel,
and the worker "exits" when the connection ends. Supervision, backoff,
generations, in-flight counts and health are unchanged. No SOCKS port is
allocated per tunnel; status/TUI/GUI show `native SSH` instead, and
`sshvpn status` prints `ssh engine: native`. `ClassifyDialError` treats a
refused channel, an auth failure and host-key errors as remote, so a
closed target port does not mark tunnels unhealthy (same as SOCKS rep=5).

- **Bug found live, in 0.17's window growth:** through the full sshvpn
  stack a single download sat at a flat 4.4 MB/s while the bare client
  did 17–20. An instrumented build showed why: window-limited, half a
  window drains about once per RTT (230–300 ms at RTT 242 ms), not
  every RTT/2 as 0.17 assumed, so "grow if under one RTT" sat exactly
  on the boundary; whether a channel ever left 2 MB depended on jitter.
  Now the threshold is 2 RTTs (`TestWindowGrowthRule` pins it).
- **Budget 32 → 16 MB per connection:** with the more eager growth and a
  pool of 2 connections, 32 MB each again pushed the 458 MB VPS into TCP
  memory pressure with 4 parallel downloads (9.2–9.7 MB/s vs OpenSSH's
  14.9). At 16 MB a connection still allows ~33 MB/s at 245 ms
  (half a window per RTT), above this path's capacity.
- **Live, vultr-free, temporary `sshvpn up` instances side by side
  (native vs OpenSSH engine, side ports, interleaved), 50 MB from a
  server on the VPS's loopback, MB/s:**

| | native engine | OpenSSH engine |
|---|---|---|
| 1 download (4 rounds) | 9.8 / 9.5 / 20.1 / 17.5 | 8.3 / 7.7 / 8.1 / 7.7 |
| 4 parallel (2 rounds) | 7.3 / 23.1 | 23.2 / 22.8 |

  The first native rounds run while the outer TCP connections are still
  in slow start. Parallel results on this VPS are noisy (the source on
  the same 458 MB box buffers every stream twice). Also verified through
  that instance: exit IP and `loc=DE` via SOCKS5 and the HTTP proxy, DNS
  over the tunnel, both tunnels `engine=native` and healthy, no warnings
  in the log, root's known_hosts unchanged. speed.cloudflare.com began
  answering vultr-free with HTTP 429 after the benchmarks, hence the
  on-VPS source.
- **Tests:** pool tests against a throwaway sshd (dial + health +
  in-flight, reconnect after the connection drops, refused target keeps
  health, wrong key is a remote failure, Stop during a hung handshake,
  probes and closed relays leave no window budget behind); config,
  profile store and control-socket tests for the engine setting.
- **Not done yet (plan phases 4–5):** fuzzing the packet parser and KEX
  test vectors; TUN mode with the native engine; deciding whether
  native becomes the default.

## 2026-12-27 — Native SSH client, phases 1–2 (0.17.0-native-ssh)

New package `internal/sshnative`: a stdlib-only SSH client for the
tunnel pool, so the per-channel receive window is ours to size instead
of OpenSSH's fixed 2 MB (the single-stream cap found in the benchmark
below). Not wired into anything yet; phase 3 adds it to the pool behind
a per-profile switch, default off.

- **Subset:** curve25519-sha256 with strict KEX (Terrapin) and rekey
  (1 GB / 1 h, both directions, server- or client-initiated);
  aes128/256-gcm@openssh.com; host keys ssh-ed25519,
  ecdsa-sha2-nistp256, rsa-sha2-512/256 checked against known_hosts
  (hashed entries, `[host]:port`, wildcards, `@revoked`) with the
  yes / accept-new / no policies; publickey auth from unencrypted
  OpenSSH or PEM keys (encrypted keys are refused: bcrypt-pbkdf is not
  in the stdlib); direct-tcpip channels as `net.Conn` with half-close
  and deadlines; keepalive@openssh.com with a dead-path timeout.
- **Windows:** a channel starts at 2 MB and doubles when half of it
  is consumed in under one RTT. All channels of a connection share a
  32 MB budget, and a channel above 2 MB gives credit back when the
  connection is over budget. The first design let each channel grow to
  32 MB on its own: with 4 downloads, vultr-free (458 MB RAM, so
  `tcp_mem` low/pressure 4950/6603 pages) sat at 6002 pages of TCP
  memory, stopped growing socket buffers and stalled for ~10 s at a
  time (2–6 MB/s; `TcpExtTCPMemoryPressures` rising). A leak in the
  budget (channels growing while their buffered tail was read after
  CLOSE) was caught by a repeated `-race` run and fixed.
- **Read-loop rule:** messages the read loop sends (CLOSE replies,
  request failures) are queued during a key exchange rather than
  blocking, since the read loop must receive the server's KEXINIT.
- **Tests:** 38 tests, run against a real OpenSSH sshd started as the
  current user on loopback (`SSHVPN_TEST_SSHD` if it is not in
  /usr/sbin; skipped without one): all key types and ciphers, host-key
  policies, wrong key, open failures, 24 concurrent channels, rekey
  under load (≥5 server rekeys at `RekeyLimit 1M`), dead path via an
  in-test freezing TCP relay, budget sharing. Live checks are behind
  the `livevps` build tag (`TestLiveConnect`, `TestLiveBench`).
- **Live (a1-ubuntu-oracle):** 5 of 6 profiles connected and forwarded
  (OpenSSH 9.2–10.0 servers, strict KEX everywhere) with
  StrictHostKeyChecking=yes; root's known_hosts unchanged.
  us-central1-gcp refused its key, and so does plain OpenSSH.
- **Benchmark gate (≥ 9 MB/s single stream), JP → vultr-free, RTT
  ~250 ms, MB/s, back to back:**

| | 1 stream | 4 streams, one connection |
|---|---|---|
| native | 9.0 cold, 10.1–24 warm | 7.4 cold, 17.3–21 warm |
| Tailscale (tailnet IP) | 7.5–8.9 | 20.8–22.6 |
| OpenSSH `ssh -D` | 5.4–8.2 | 7.5–29.5 |

  Gate met. "Cold" is the first download on a new connection (outer
  TCP still in slow start). Downloads from speed.cloudflare.com via
  the VPS gave the same single-stream picture (9.2 / 17–21 vs
  OpenSSH 5.4 / 7.5). Uploads stay capped by sshd's own 2 MB window.

## 2026-12-27 — TUN mode points systemd-resolved at the tunnel (0.16.0-tun-dns)

- New `internal/sysdns`: when TUN is up and the host resolves through
  systemd-resolved (stub `127.0.0.53/54` in resolv.conf, or `resolve` in
  the NSS hosts line, and `resolvectl status` answers), it runs
  `resolvectl dns tun0 <IPv4 upstreams>`, `resolvectl domain tun0 ~.`,
  `resolvectl default-route tun0 yes` (tolerated on old resolved) and
  flushes caches. Queries to those servers enter tun0: UDP/53 is answered
  by the DNS service, the TCP fallback goes through the tunnel. Applied
  last in `tunmode.Start` (best effort, never fails the start), reverted
  first in `Stop`. A crash needs nothing: resolved drops per-link
  settings when tun0 disappears. `tun.manage_dns` (default true) turns it
  off. Hosts with a plain or Tailscale-written resolv.conf are left
  alone (logged).
- Adviser review (same day): rejected adding exception routes for the
  DNS upstreams: the DNS service always dials them through the pool, so
  those routes only let other resolvers' queries leave outside the
  tunnel. Rejected rewriting /etc/resolv.conf with a snapshot: it fights
  resolved/NetworkManager, misses nss-resolve clients and needs crash
  recovery, which the per-link approach gets for free.
- Verified: unit tests (detection matrix, server list, command sequence,
  revert on failure, config default); `go test -race ./...` green. Live
  on vultr-free with systemd-resolved installed temporarily and a
  simulated cloud resolver (`resolvectl dns enp1s0 8.8.4.4` plus a host
  route via the gateway), kill switch on: with `manage_dns: false`
  lookups failed and nft dropped 25 packets; with it on, `getent` and
  `resolvectl query` answered via tun0 (github.com resolved to a Japan
  address, the tunnel's exit), 0 drops, HTTPS 200. Graceful stop removed
  the tun0 DNS settings; after `kill -9` resolved had dropped them
  itself, lookups stayed blocked (fail-closed) until `sshvpn cleanup`.
  vultr-free restored afterwards: systemd-resolved and the NSS modules
  purged, `resolvconf` (removed by the install) reinstalled, resolv.conf
  and the NSS hosts line identical to before, test key removed.

## 2026-12-27 — Throughput vs Tailscale (benchmark, no code change)

a1-ubuntu-oracle (JP) downloading a 50 MB random file from vultr-free (DE),
RTT ~245 ms, both ends BBR. Tailscale path: direct WireGuard to the
tailnet IP (the same transport an exit node uses). sshvpn: a temporary
proxy-mode instance (0.14.0, pool 2) via SOCKS5 to the VPS's loopback.

| | Tailscale | sshvpn | plain `ssh cat` |
|---|---|---|---|
| 1 stream, MB/s (3 runs) | 8.7 / 8.8 / 8.7 | 5.4 / 7.9 / 5.8 | 4.4 / 4.5 / 4.5 (incl. handshake) |
| 4 streams, MB/s aggregate (2 runs) | 18.7 / 22.6 | 13.9 / 29.5 | — |
| 1 KB fetch, new connection | 0.484 s | 0.481 s | — |

- Latency is equal (2 RTT each). Multi-stream is comparable and noisy.
- Single stream is ~75% of Tailscale. The cap is OpenSSH's per-channel
  window (2 MB for `-D` forwards): 2 MB / 245 ms is about 8.5 MB/s at
  best, and the outer single TCP connection pays for any loss on the
  path. Neither can be tuned from sshvpn while it drives the stock
  `ssh` client.

## 2026-12-27 — TUN fixes: Tailscale through the kill switch, exact route restore (0.15.0-tun-fixes)

Fixes for both findings of the live TUN test below.

- Kill switch: new `tun.allow_interfaces` (default `["tailscale0"]`,
  `[]` for none). Each name gets `oifname "<if>" accept` in the
  filtering chain and before the drop in the `block_ipv6` chain. Names
  are validated like the tunnel interface (no quote break-out). An
  overlay encrypts and re-sends over the default route (the tunnel), so
  this is not a leak. All arm/re-arm sites build their params through
  one `tunmode.ksParams` so the list cannot drift. When tailscale0 is
  allowed, start-up warns if Tailscale's table 52 has a default route
  (an exit node is in use: that traffic bypasses sshvpn).
- Route restore: Setup records the pre-TUN default route's re-addable
  arguments (`via dev proto src metric scope onlink`), deletes exactly
  that route, and writes it to the state file as `# default_route=`.
  Teardown deletes only `default dev tun0` and `restoreDefault` re-adds
  the recorded route when its gateway/device still match; otherwise (or
  when a stale `src` makes the add fail) it adds the bare route, but
  only if no default via that gateway exists, so a DHCP re-add is never
  duplicated. `sshvpn cleanup` uses the same path from the state file;
  old state files without the field fall back as before.
- Verified: unit tests (spec parsing, matching, state round trip,
  ruleset allow rules and validation, config default/empty/explicit);
  new netns test `TestNetNSRestoreDefault` with real routes (exact
  restore, no duplicate, stale-src fallback) passes with
  `TestNetNSRouteBatch`; `go test -race ./...` green. Live on vultr-free
  with the kill switch on: MagicDNS resolves, tailnet TCP to the Oracle
  box opens, egress via the tunnel; graceful stop and `kill -9` +
  `sshvpn cleanup` both restore `default via … proto dhcp src …
  metric 1002` byte for byte. Test key, units and files removed after.

## 2026-12-27 — TUN mode live test on a real host namespace (vultr-free)

First TUN run outside the `vpntest` netns: on vultr-free (Vultr
Frankfurt, Debian 13, 1 vCPU, Tailscale installed, MagicDNS
`100.100.100.100` in resolv.conf), binary 0.14.0-status, config proxied
through a1-ubuntu-oracle (`ubuntu@`, temporary `restrict,port-forwarding`
key limited to vultr-free's IP), pool 2, no udpgw. Run as a transient
systemd unit with a 20-minute dead-man timer (`systemctl stop` +
`sshvpn cleanup`). Managed over SSH from the same Oracle IP, so the
SSH-endpoint and management-peer exceptions were the same address.

- Kill switch off: `default dev tun0`, exception `/32` to the endpoint;
  egress `ip=<oracle> loc=JP` (was `loc=DE`); system DNS and direct UDP
  DNS to 1.1.1.1 resolve (UDP/53 intercepted); ping 100% loss (ICMP is
  dropped by design); IPv6 none (host has no v6 route); Tailscale ping
  direct, because the peer is the exception address; ~3 MB/s single
  download through the tunnel. Management SSH unaffected.
- Graceful `systemctl stop`: tun0, nft table and gateway state file
  removed, egress back to DE. **Finding:** the default route comes back
  as bare `default via <gw> dev <iface>`; the original
  `proto dhcp src <addr> metric 1002` attributes are lost
  (`Teardown`/`Cleanup` re-add from gateway + iface only). Harmless
  until the DHCP client renews and adds its own route (two defaults);
  restored by hand on vultr-free.
- Kill switch on: egress tunneled, 37 packets dropped by the counter.
  **Finding:** the output chain accepts only `lo`, `tun0`, DHCP and the
  SSH exceptions, so everything to `tailscale0` is dropped: MagicDNS
  (`100.100.100.100`) fails, hence system DNS fails on a Tailscale host,
  and tailnet TCP (`100.113.14.97:22`) is blocked. Tailscale's own
  control path survives via DERP over the tunnel (`via DERP(tok)`).
- Crash (`kill -9` on the main PID): tun0 and the default route gone,
  nft table kept (fail-closed): egress and UDP DNS fail, exception route
  to the endpoint kept, so management SSH survived. No `ssh -D` child
  left. `sshvpn cleanup` restored routes and removed the table.
- Cleanup: test unit/timers, `/root/sshvpn-test`, the known_hosts line
  on vultr-free and the temporary key on the Oracle box all removed.

## 2026-12-27 — status and vps list show the live connection (0.14.0-status)

- `sshvpn status` only knew the legacy `up -c config.json` pidfile, so
  with the daemon (the normal setup) it said "not running" even while
  connected. It now asks the control socket first: CONNECTED /
  CONNECTING / DISCONNECTED, the VPS and endpoint, mode (kill switch for
  TUN), uptime, healthy tunnels, listeners and traffic; when idle, the
  default profile and any last connect error. A legacy instance is still
  reported; the default `config.json` is only consulted when it loads
  (an explicit `-c` that fails is still an error). `--json` added.
- `vps list`: the old ACTIVE `*` was the store's default profile (what
  `connect` with no name uses), not the live session, which read as
  "connected". The column is now DEFAULT, and a new VPN column marks the
  connected/connecting profile from the daemon's status, with a summary
  line under the table. `--json` gains `vpn_state` and `vpn_profile`.
- Non-root runs default to a per-user socket, so they missed the root
  daemon and (for `vps list`) read an empty per-user store. Both commands
  now hint to use sudo when `/run/sshvpn/control.sock` exists.
- Daemon: while a connect is in flight, `Status().ActiveProfile` now
  names the profile being connected instead of the old default (the
  store only moves on success), which also fixes the TUI/GUI header
  during a switch.
- Verified: unit tests for the table states, status formatting and the
  connecting profile; `go test -race ./...` 21 packages green. Live on
  a1-ubuntu-oracle: read-only `status`/`vps list` against the real
  daemon (disconnected), and a throwaway non-root daemon on a temp
  socket connected in proxy mode (alternate ports) to a local sshd:
  status showed CONNECTED with 2/2 tunnels, `vps list` marked the row,
  disconnect went back to DISCONNECTED.
- The vps list test fixtures now use documentation addresses (RFC 5737)
  instead of copies of real endpoints.

## 2026-12-18 — TUI VPS edit, delete confirm, vps list alignment (0.13.0-tui-edit)

- `e` edits the selected VPS with the add wizard (`internal/tui/wizard.go`)
  pre-filled from the stored profile; Enter keeps a value, invalid
  answers are asked again, a summary is confirmed before saving. Edits
  start from the stored profile, so fields the wizard does not ask about
  (notes, split list, UDP relay, imported `Base` tunables) survive; a
  changed endpoint clears the stale latency. The wizard gained a pool
  size question, `a` refuses an existing name (pointing to `e`), and the
  wizard suspends background renders like the SSH terminal does.
- `d` now asks `y/N` on the notice line before deleting (it deleted on
  the keypress before).
- Daemon: `UpsertProfile` and the new `RemoveProfile` refuse the
  connected or connecting profile ("disconnect first"), for every client
  (CLI `vps add` overwrite, TUI, GUI), following Swift's rule that the VPS
  in use cannot be edited. Before, a running session silently kept stale
  settings and a delete left it running on a missing profile.
- `vps list` columns now come from `text/tabwriter`, so a long
  `user@host:port` no longer pushes rows out of line. The TUI footer
  drops the lowest-priority hints first when even short labels do not
  fit (Quit, Connect, SSH, Disconnect stay longest).
- Verified: unit tests for the wizard's profile building/parsers, the
  daemon guards and the table; `go test -race ./...` 21 packages green.
  Drove the TUI through a pty against a test daemon: pre-filled edit with
  an invalid pool answer re-asked, notes and split file kept, duplicate
  add refused, delete n cancels / y deletes. The in-use refusal is unit
  tested only (a live session needs root for DNS :53).

## 2026-12-18 — TUI SSH terminal (0.12.0-tui-ssh)

- `s` on the VPS Servers view opens a shell on the selected VPS in the
  same terminal and returns to the TUI when ssh exits: Swift's SSH
  Terminal button, TUI side. It runs `sshargs.Interactive` (the
  `sshvpn ssh` command) as a child, not via exec, so the TUI survives.
  Works for VPN and SSH-only profiles, daemon online or offline.
- Handoff: the stdin reader became `keyReader`, which reads only after
  ppoll reports input and checks for a pause between reads. `pause()`
  waits for its acknowledgement (also while it is blocked handing a key
  to the main loop), so it cannot steal ssh's first keystrokes. The
  terminal goes back to cooked mode and the main screen for ssh;
  `App.suspended` keeps background goroutines (connect/test/transfer
  callbacks) from rendering over the session. SIGINT/SIGQUIT are caught,
  not ignored (ignored dispositions survive exec and would reach ssh), so
  a Ctrl-C while ssh is connecting kills ssh but not the TUI.
- Exit 255 (ssh's own failure) keeps the error on screen until Enter;
  any other exit returns straight to the TUI with a notice. The footer
  now picks full or short labels to fit the width instead of wrapping
  (it already wrapped below ~130 columns).
- Verified: unit tests for the reader handoff and footer width; vet,
  gofmt, `go test -race ./...` all 21 packages green; builds for 9 Linux
  architectures. Drove the TUI through a pty against a throwaway
  user-level sshd (real OpenSSH both ends): remote command output, exit
  back to the TUI, refused port with the Enter prompt, Ctrl-C during a
  hanging connect, keys working afterwards. GUI SSH terminal deferred
  (needs a pty, a hand-written WebSocket and a browser terminal
  emulator; xterm.js would be the first third-party code).

## 2026-12-18 — SSH and files only profiles (0.11.0-ssh-only)

- Ported SwiftSshVPN sprint 19 ("Use as VPN" off). Profiles gain
  `ssh_only` (omitted = false, so profiles saved earlier stay VPN
  profiles). An SSH-only VPS is never connected as a VPN or proxy:
  `Manager.Connect` refuses it before stopping the current session, so a
  VPN on another VPS stays up, and every path goes through it (`connect`
  exit 1, TUI Enter, web GUI, `daemon --connect`, `Connect("")` on an
  SSH-only active profile). `sshvpn ssh`, `put`/`get` and both Files
  views read profiles directly and are unchanged.
- Like Swift's "cannot edit the VPS in use", the daemon refuses to make
  the connected or connecting profile SSH-only (`SetSSHOnly` and
  `UpsertProfile` check `m.connecting` / the session under `m.mu`, and
  `Connect` now reads the profile under the same lock, so the flag cannot
  flip between the check and the session start). Failover has no Go
  counterpart, so Swift's failover-skip rule has nothing to apply to.
- Surfaces: `vps add --ssh-only`, `vps ssh-only <name> on|off`, `SSH-ONLY`
  in `vps list`; TUI `v` toggle, wizard "Use as VPN?" step (skips the
  mode question), Enter shows how to use Files / `sshvpn ssh` instead;
  web GUI "Use as VPN" checkbox in Add VPS (disables mode and pool),
  `SSH ONLY` badge, Files and Use as VPN / SSH only row buttons, and the
  Active VPS dropdown lists only VPN profiles. New endpoints
  `/v1/vps/ssh-only` and `/api/vps/ssh-only` (CSRF-guarded).
- Verified on a1-ubuntu (arm64, Go 1.22.12): vet/gofmt clean,
  `go test -race ./...` all 21 packages green, amd64 cross-build OK.
  Ran a real daemon on a temp socket (no tunnels): CLI refusal and toggles,
  web GUI driven in headless Chromium (toggle, Add VPS with Use as VPN
  off, Files button), TUI driven through a pty (marker, Enter refusal, `v`,
  wizard). Not live-verified with a connected VPN on a real VPS.
  `TestIsSSHVPNProcessLive` failed once in the baseline run before any
  change and passed afterwards: flaky on this box, unrelated.

## 2026-12-09 — Plan C3 web Files view (0.9.0-files-gui)

- Added a loopback GUI Files view with local and independent VPS browsing in
  two panes. Paths and names cross the HTTP boundary as base64 byte strings so
  Linux filenames that are not UTF-8 survive round trips.
- Added one server-owned background transfer with progress, one global
  conflict decision, cancellation cleanup, reconnect error state, and resume.
  The existing `internal/filetransfer` core remains the transfer authority.
- Added CSRF protection through the existing mutation guard to every file
  mutation endpoint and kept the browsing SFTP connection separate from
  transfer connections.
- Review found a real C2 bug the first patch tried to fix too expensively:
  pipelined chunk writes issued out of order can extend a partial past a
  zero hole that resume (last 2 MiB only) cannot repair. The shipped fix
  issues SFTP writes in offset order asynchronously (64 in flight, replies
  awaited outside the ordering lock), keeping partials contiguous without
  the 60x upload slowdown of waiting for each chunk's ack. Browsing no
  longer blocks transfer status/cancel, and the panes refresh when a
  transfer finishes.

## 2026-12-09 — Plan C2 file transfer (0.8.0-files)

- Added the stdlib-only `internal/filetransfer` SFTP v3 client and transfer
  job, with scan-before-write conflicts, skip as the default, `.sshvpn-*.part`
  resume files, reconnect handling, and the `sshvpn put` / `sshvpn get` CLI.
  Profile-to-ssh argument construction moved to `internal/sshargs`, shared by
  `sshvpn ssh` and the SFTP launch.
- The transfer opens its own hardened `ssh -s ... sftp` process and does not
  use or modify the tunnel pool, TUN, kill switch, or daemon session logic.
- First patch (Croli Sol) never transferred a byte: reply packet type checks
  read the request-ID byte instead of the type, and only unit tests existed.
  Review fixes: correct packet typing, "." / ".." listing filter, pipelined
  chunks (2 MiB in flight, 6 files at once), plan and outcomes kept across
  reconnects (five fruitless reconnects stop), replaced files keep their
  permissions, atomic local rename, ssh stderr drained and awaited before
  classifying a rejected login, cancel unblocks in-flight requests and
  removes partials.
- Verified against a real sftp-server (round trip, conflicts, symlinks,
  connection cut mid-file with resume, rejected login not retried, cancel)
  and live tokyo-dev <-> Seoul: 201 files / 50.9 MiB up and down with
  matching checksums, ssh killed at 36 MiB of 200 MiB resumed to an identical
  file, Ctrl+C left no partial or final file, transfer works with the VPN
  disconnected. C3 GUI dual-pane remains deferred.

Conventions: a commit hash pins the code a claim is about.
"Live-verified" means observed on a real box (tokyo-dev
`vpntest` netns and/or Tencent), not just unit tests.

## 2026-12-04 — Phases 1–3

- **Phase 1+2** built and verified: SOCKS5 / HTTP / DNS-over-TCP
  proxy core, then TUN full-VPN mode (userspace TCP stack,
  split tunneling, nft kill switch, badvpn-udpgw relay).
- **Phase 3** (SwiftSshVPN Sprint 5 N2 + Sprint 6 N4 ports):
  kill-switch fail-open window closed (atomic `Arm`, 0 leaked
  packets), DNS bounds (256 outstanding / 32 waiters / 2 conns
  per resolver / 6 total / 64 per conn, one 5s deadline),
  network-switch recovery (2s watcher, local/remote
  classification, keepalive 15s → 10s).
- **Tencent Phase 3 test**: all three improvements reproduced
  live; found a Tencent-only stale pooled-DNS-connection issue
  and confirmed Gemini's TXID bug live.
- **Gemini review plan** (`IMPLEMENTATION_PLAN.md`, 16 items,
  baseline v0.3.0-phase3) reviewed against the code and judged
  credible.
- **RDP failure on tokyo-dev, fixed**: needrestart restarted
  xrdp-sesman → socksetup wiped `/run/xrdp/sockdir/` → the
  Dec-4 `:10` Xfce session was orphaned yet still owned
  `org.xfce.SessionManager`, so new logins' window managers
  exited in 0–1s. Fix ported from a1-ubuntu-oracle-jp:
  `/usr/local/sbin/xrdp-orphan-reaper` + timer (every 5 min) +
  `/etc/needrestart/conf.d/50-xrdp.conf`. Mike confirmed RDP
  works again 2026-12-05 20:20 CST.

## 2026-12-05 — Phase 4, flap saga, Grok audit, Sprints A–B

- **Phase 4 DNS fixes** (v0.3.1-phase4, `8b8effd` + `8c864be`):
  TXID rewrite for coalesced waiters; stale pooled-connection
  retry (EOF on a reused conn → one retry on a fresh conn, not
  counted toward rest; pooled conns idle past 15s closed at
  hand-out). Verified live on both boxes; Tencent before-fix
  1/3 idle gaps SERVFAIL → after-fix 4/4 NOERROR.
- **Phase 4 Sprint 1+2** (v0.4.0-phase4, `d6784c5`–`e935993`):
  Gemini items 1, 3, 4, 5, 6, 7 implemented in five worktrees,
  `go test -race` green; live verification passed everything
  except a **flap regression**. Root cause: the watcher rebuilt
  the sshHost exception route as bare `via 10.200.0.1` with no
  device pinned. Fix `9b50ab3`: exception routes pinned
  `via <gw> dev <iface>`; `RebuildExceptions` refuses when no
  real device is available.
- **Flap re-verification of `9b50ab3` FAILED as shipped; new fix
  `052002f` verified**: `9b50ab3` never recovered in 60s (the
  kernel rejects `ip route add … via 10.200.0.1 dev veth-test`
  while the link is down; the watcher fingerprint was identical
  down vs up so it never fired on link-up). `052002f`:
  `WatchNetworkChanges` / `shouldFire` fires on every 2s tick
  while the exception route is missing. Re-test: **flap recovery
  1.88s / 1.87s / 1.85s**; kill-switch re-check: `kill -9` →
  **0 leaked packets**; vet / gofmt / `go test -race` green.
- **Grok 4.7 audit** (Kiro CLI, interactive tmux session
  `grok-audit` on tokyo-dev; 57m58s, 17.47 credits): 16
  findings (4 High, 8 Medium, 4 Low) on `internal/dns`,
  `internal/killswitch`, `internal/pool` at `e935993`, plus a
  checked-and-sound list. Report:
  `/home/mike/grok-audit-report.md`. Spot-checked against
  `052002f`: Top 5 all confirmed real — (1) DNS replies rewrite
  TXID but not QNAME case, cache hits / coalesced waiters dropped
  by case-checking stubs; (2) any IPv6 address in the nft
  ruleset fails the whole transaction; (3) tunnel dial failures
  rest both upstreams 30s, DNS blackhole on the recovery path;
  (4) upstream TCP length 1..11 panics the forwarder; (5) one
  refused target or a stale-generation dial marks every SSH
  worker unhealthy. Non-interactive audit runs (5x) all stalled
  identically with no findings — interactive was required.
- **Consolidated plan** (`PLAN-2026-12-05.md`, in the goal
  workspace and synced to tokyo-dev): Gemini's remaining items
  + all 16 Grok findings + open follow-ups, merged into
  Sprints A–D.
- **Sprint A (P0 correctness) DONE**: Grok 4 short-length panic,
  Grok 1 QNAME case, Grok 3 resolver rest, Grok 5 pool health
  (`7989f2b`, `6f27d3d`, `4a9e97c`, `bd5cb27` off `052002f`);
  merged to main `859d2a7`. Also fixed a `052002f` regression
  in `18aed3a` (proxy-mode watcher fired every 2s;
  `watchMissingRoute bool` — true at the tunmode call site,
  false at main.go). Live-verified on tokyo-dev netns; Tencent
  deployed `18aed3a`.
- **Sprint B (security/lifecycle) DONE**: B1 IPv6 per-family nft
  rules + `Params.Validate()` + `block_ipv6` chain; B2 orphan
  ssh (Setpgid + Pdeathsig SIGKILL, `internal/proc.IsSSHVPNProcess`,
  per-profile state/pid files); B3 pool races (single `genMu`).
  Merged to main `c80bf61`; kill -9 → **NONE** ssh children
  left live; Tencent deployed `c80bf61`.
- **README v1** (`434f501`): expanded into a complete manual
  (quick start, add a VPS, modes, CLI, config reference).

## 2026-12-06 — Sprints C–D

- **Sprint C (scale/DNS) DONE**: C1 split.Router sorted disjoint
  prefixes + binary search, named nft sets, SIGHUP in proxy mode,
  IPv6 exception routes when a v6 gateway exists (APNIC CN 10,844
  CIDRs: load ~11.3ms, lookup 1.85µs vs 58.8µs linear); C2 DNS
  truncation on RR boundaries + TCP/53 + LRU cache; C3 conn-pool
  slot reservation + async reaper (accepted deviation from Grok
  8's literal fix, same observable contract); C4
  Nudge-during-launch. Merged (C2→C3→C1→C4) to main `e0a6f59`;
  live-verified incl. packet-capture truncation proof; Tencent
  deployed `e0a6f59`. Caveat: no formal reverse-verification
  evidence exists for C1 (child never delivered its final report;
  coordinator verified diff + tests personally). Flaky
  `TestSocks5DialAfterFuncRace` ultimately fixed in `2e6b1ce`
  (run until 50 successes or 30s budget, then skip after
  asserting dead == 0).
- **Sprint D (ops) DONE**: D1 configurable probe_addr, max_conns
  + relay idle timeout, non-loopback WARN, StrictHostKeyChecking
  config; D2 coverage (config 100%, split 98.5%, socks5 86.4%,
  killswitch 80.5%, httpproxy 91.8%) + real bug fixed (socks5
  dropped bytes pipelined after CONNECT); D3 run_id observability
  (`internal/runstate`, `status` prints run_id + disconnects);
  D4-decided: launch/Stop race fix, 052002f WARN throttling
  (30s), flap-death local/remote classification. Merged
  (D2→D1→D3→D4) to main `f2735b5`; Tencent ended on `2e6b1ce`
  (test-only follow-up). Live-verified on tokyo-dev (flap
  3.19s, `class=local`, kill -9 clean).

## 2026-12-07 — D4, Plan A, daemon switch

- **D4 follow-up items DONE**: D4-1 bounded wait (`maxConnWait
  = 1s` within the 5s query deadline; channel-based waiter
  wakeup; global pool cap 6 untouched) `f50ad51`; D4-2 SYN-ACK
  grace (`synAckGrace = 500ms`; dial failure inside grace →
  RST only) `b99ed07`. Merged to main `0673696`. D4-1
  "leftover corner" (idle 64-use conn clogging a pool slot)
  checked, NOT real: `releaseConn` already removes a conn the
  moment `used >= 64`.
- **Live verification caught a REAL BUG in D4-2 as first
  shipped**: the fast-refuse path sent the *established-connection*
  RST (seq=`oNext()`, RST only, no ACK), which a SYN-SENT kernel
  ignores — curl timed out (exit 28). **Fixed in `4b3ba4c`**:
  `synRefusalRSTLocked` — RST|ACK, seq=0, ack=`c.kSeq`;
  `TestSynAckGraceFastRefused` strengthened to assert the wire
  form and reverse-verified. Live verification (tokyo-dev,
  binary from `4b3ba4c`): proxy smoke PASS; burst 60 parallel
  distinct queries → 60/60 answered, **0 SERVFAIL**; TUN
  refused target: **curl exit 7 in 0.15s**, tcpdump showed one
  SYN → RST|ACK seq 0 ack SYN+1 → silence; **flap recovery
  2.31s**; kill -9 → no orphan ssh, nft armed fail-closed,
  0 leaks. Tencent deployed `4b3ba4c`.
- **Plan A terminal UI** (Gemini patch, 2,931 insertions, 17
  files): TUI (VPS / Dashboard / Logs) + multi-VPS daemon
  (Unix-socket control API) + profiles + TCP window scaling
  (RFC 7323) + fast retransmit + relay buffer pool + byte
  counters + SSH cipher pinning. Review verdict: usable, not
  mergeable as-is. Fixes made by Muse:
  1. TUI nil-restore panic (`makeRaw` failing on re-entry
     left `restore` nil; deferred cleanup panicked calling it).
  2. `ToConfig` dropped non-default tunables — Profile now
     carries `Base *config.Config`; `ToConfig` clones Base
     and overrides only endpoint/mode/split.
  3. `relay.copyCounted` short-write dropped the tail.
  4. **Live test found the add-VPS wizard racing the key
     reader**: two readers on os.Stdin split typed lines
     randomly; wizard now reads from `keyCh`, terminal never
     leaves raw mode; `readKeys` rewritten to byte-wise
     parsing (`parseKeys`, coalesced reads, split escape
     sequences). The parser unit test caught a real ESC+`[`
     handling bug in the first version.
  Live verification (tokyo-dev netns, `0.5.0-terminal` vs
  `0.4.0-phase4`): clean-path throughput identical (~39 vs
  ~39 MB/s — bottleneck is the SSH path, not the window);
  2% loss: plan-a mean ≈36.9 vs baseline ≈33.0 MB/s (high
  variance, weak-to-moderate evidence of a small gain);
  kill-switch clean; flap 2.41s; daemon/CLI/TUI verified
  end-to-end (import preserved `server_alive_interval 15`);
  `systemd-analyze verify` clean. Merged as `d072228`
  (`1598b56` Gemini patch + `ccb8fdc` review fixes +
  `d072228` wizard fix), pushed to GitHub main.
- **Tencent deploy + daemon switch**: build-on-box deploy of
  `d072228` (vet + full tests green, smoke: SOCKS egress
  Seoul, api.github.com 200, DNS resolves, `run_id
  20261207T150042-12a24c`, disconnects 0; service stayed
  active + disabled). Then switched to the daemon:
  `sshvpnd.service` installed + enabled, legacy `sshvpn`
  unit inactive + disabled as fallback. Daemon starts idle
  (no `--connect` in the unit) — needs one
  `sudo sshvpn connect seoul` after boot. Deployment note:
  the 3128 egress proxy refuses CONNECT to Tailscale IPs;
  keyscan via the 3130 proxy.
- **Profiles added on Tencent**: `oracle-tokyo`
  (a1-ubuntu-oracle-jp, first Tailscale IP 100.113.14.97 then
  public IP 168.138.193.187 — keyscan confirmed the same host
  key on both; user ubuntu; test OK), `singapore`
  (52.221.208.151, user ubuntu; pubkey placed by Mike; test OK
  TCP 63ms). Seoul stays the active profile until switched.
  `vps list` RTT is populated only by `vps test` (or `t` in
  the TUI) — connecting alone leaves `-`.
- **Tencent→Seoul link degraded** (~16:00 CST): ping 55% loss,
  ~229ms; tokyo-dev→Seoul 35ms, 0% loss at the same time.
  mtr: domestic hops 1.5–5ms, loss/latency from the
  international segment (via Tokyo NTT to Seoul). Cause is
  Tencent's outbound link congestion, not the Seoul host.
  Singapore (TCP 63ms) was best at the time.

## Plan B — Web GUI (Gemini 2026-12-07, Muse reviewed)

Gemini delivered the patch (1,651 lines, `0.6.0-gui`): an embedded
local web GUI (`//go:embed web/*`, zero dependencies,
`127.0.0.1:18080`) + `sshvpn gui` command + `.desktop` launcher +
`sshvpn-gui.service`. **Not a native GTK app — a web UI in a
browser window.** That form was accepted by Mike (the screenshot
looks good, and it works on GNOME and XFCE with any browser while
preserving the zero-dependency static binary). Features: three
views (Connection / VPS Servers / Logs & Recovery), live
throughput chart, tunnel pool grid, DNS stats, add-VPS modal with
one-click ed25519 key generation, cleanup; daemon gains
`/v1/vps/gen-key` and `/v1/cleanup`; mutating API calls require a
loopback Origin (CSRF guard).

Muse's review (v1) found six issues; Gemini's v2 fixed all six:
1. `.desktop` now opens the browser to the root-run service
   (`xdg-open http://127.0.0.1:18080`) instead of starting a
   user-level GUI — verified live that a desktop-user GUI cannot
   reach the root daemon (socket is 0660 root:root, `/root` is
   0700) and reports daemon offline.
2. `Manager.Cleanup()` holds the manager lock across check +
   teardown (was a TOCTOU race that could disarm a live session's
   kill switch); also rejects state `connecting`.
3. Legacy-config import in `cmdGUI` is an explicit
   `--import-config` flag (was CWD-relative `config.json`).
4. `CleanupAll` takes the TUN interface from the active profile
   (`tun_interface`, default `tun0`) instead of hardcoding it.
5. Power button is an inline SVG (the U+23FB text glyph rendered
   as tofu in headless Chromium).
6. `handleConnect` validates its JSON body and requires a profile
   (400s). Five new tests added (cleanup interface/active-session,
   connect validation, `isLoopbackOrigin`, gen-key and cleanup
   offline/online paths).

v2 verification (tokyo-dev, 2026-12-07 18:17–18:25 CST):
`gofmt`/`vet` clean, `go test -race` 20 packages green; live
end-to-end passed (CSRF 403, connect validation 400, add profile,
gen-key, test TCP 35ms, connect 2/2 tunnels healthy, egress Seoul,
disconnect, cleanup); tun1 cleanup confirmed in the daemon log
(`iface=tun1 profile=tun1test`); decoy-config test proved no import
without the flag and a correct import (Base preserved) with it;
screenshot shows the power icon rendering correctly. Note: the v2
patch did not apply cleanly to main (one `profiles.go` line's
gofmt alignment differed by one space between Gemini's base and
main); the hunk was applied by hand with identical content.

Merged to main as `474c30d` (authored Gemini, code) + `92f3393`
(docs: README Web GUI section, this JOURNAL section). Merge
approved by Mike 2026-12-07 18:26 CST; fast-forward merged and
pushed to GitHub the same evening.

Deployed 2026-12-07 18:30–18:35 CST:
- **Tencent** (build-on-box): pulled `92f3393`, vet + full tests
  green on the box, installed `0.6.0-gui` (old binary kept as
  `sshvpn.v0.5.0-terminal`), installed `sshvpn-gui.service`,
  restarted `sshvpnd`, reconnected to **singapore** (Mike's active
  profile): 2/2 tunnels healthy, egress 52.221.208.151, DNS works,
  GUI page 200 and `daemon_online: true`. The GUI is loopback-only
  on Tencent — view it with an SSH port forward:
  `ssh -L 18080:127.0.0.1:18080 ubuntu@100.108.39.71`, then open
  `http://127.0.0.1:18080` locally.
- **tokyo-dev** (visual install): the dev copy was on a detached
  HEAD at `052002f` with a dirty README and untracked docs — moved
  the untracked docs aside, `checkout -f main`, pulled to
  `92f3393`, restored the docs, built and installed `0.6.0-gui`
  (old binary was `0.4.0-phase4`, kept as
  `sshvpn.before-0.6.0`), enabled + started both services,
  connected to **seoul**: 2/2 tunnels healthy, egress
  158.247.219.151. GUI visible via RDP (Chromium) at
  `http://127.0.0.1:18080`; screenshot saved to the goal files
  (`tokyodev-gui-connected-2026-12-07.png`). Note: both tunnels
  showed probe RTT ~1230–1240ms at that moment (healthy, traffic
  flowing) — worth watching, the Seoul path was 35ms earlier in
  the day.

## Plan C — SSH terminal (Muse, 2026-12-07, C1 CLI)

SwiftSshVPN's SSH Terminal (`SshTerminalView.swift`, SwiftTerm
in-app terminal + "open in Terminal.app") had not been copied to
Go. Swift's file transfer (dual-pane, local ↔ VPS) is still in
progress and unpushed, so there is nothing to copy there yet —
it waits as C3. C1 is the CLI terminal only, built directly by
Muse (no Gemini patch this time): `sshvpn ssh <name>` (alias
`shell`), `sshvpn ssh <name> [--] <command...>`, `--print`
shows the copyable command. It execs `/usr/bin/ssh` with the
profile's endpoint/key and the pool's ssh options (`-F
/dev/null`, explicit `-i`, `IdentitiesOnly`,
`StrictHostKeyChecking` from the profile, keepalives from
`ToConfig` so imported Base tunables survive). Interactive
shell replaces the process via `syscall.Exec` when stdin is a
TTY; a remote command runs as a child with stdio attached and
propagates the exit code. Deliberately no ControlMaster
multiplexing (the Go pool runs `ssh -D` with no ControlMaster
socket) and no file transfer in C1.

Verification (2026-12-07 20:40 CST): `gofmt`/`vet` clean,
`go test -race` 20 packages green (new `cli_plan_c_test.go`:
interactive/batch/no-key/preview). Live on tokyo-dev with an
isolated test binary (`/root/sshvpn-test/sshvpn`, removed
afterwards): `--print` gave
`ssh -i /root/.ssh/id_ed25519 root@158.247.219.151`; remote
commands `hostname` → `tailscale-exit-seoul`, `whoami` →
`root`, `uptime` OK; interactive shell under a pty (`script`)
showed the Seoul MOTD + prompt, ran `hostname`, exited
cleanly. Unknown profile errors with the available list.
Version bumped to `0.7.0-ssh`.

## Architecture (how each part evolved)

- `internal/pool` — spawns and supervises `ssh -D` processes
  (ephemeral local SOCKS ports, not fixed 12100/12101), health
  checks each tunnel (SOCKS5 CONNECT to the probe address),
  restarts with backoff, picks the least-loaded healthy tunnel
  per connection. Phase 3 classifies failures as local / remote
  / unknown: local faults retry on a flat 2s cadence for 20s and
  never mark a tunnel unhealthy, remote faults use exponential
  backoff; each launch bumps a per-tunnel generation so stale
  probe/dial results are ignored; `Nudge()` wakes supervisors
  immediately after a network change. Keepalive default is 10s
  x 3 (was 15s x 3). Sprint B: children in their own process
  group + `Pdeathsig` SIGKILL (no orphans after `kill -9`).
- `internal/socks5` — SOCKS5 server. `internal/httpproxy` —
  HTTP CONNECT + absolute-URI proxy.
- `internal/dns` — UDP/53 listener, DNS-over-TCP via the pool,
  TTL cache, EDNS size handling, SERVFAIL on upstream failure.
  Phase 3 bounds it: 256 outstanding questions, 32 waiters per
  question (identical questions coalesce onto one upstream
  query), 2 reused TCP connections per upstream / 6 total /
  64 queries per connection, one 5s deadline per query covering
  queueing + all upstream attempts; failures are classified and
  only timeouts + failed connections count against an upstream's
  health (3 in a row rests it 30s); counters via
  `Server.Stats()`. Phase 4: TXID rewrite for coalesced waiters
  (per-caller copy), stale-connection retry (EOF on reused conn
  → one retry on a fresh conn; conns idle past 15s closed at
  hand-out), case-insensitive cache key. Sprint A: reject
  upstream TCP length < 12 (was a panic), QNAME case preserved
  per caller, dial errors no longer rest resolvers. Sprint C:
  truncation on RR boundaries, TCP/53 listener, LRU cache. D4:
  bounded 1s wait for a pool slot inside the 5s deadline.
- `internal/config` — JSON config loading with defaults.
  `internal/log` — leveled stdout logging. `internal/relay` —
  bidirectional copy with half-close. `internal/runstate` —
  run ID + disconnect counting.
- `internal/tun` — opens `/dev/net/tun`, installs routing (main
  default route via the TUN device + exception routes via the
  normal gateway for the SSH endpoint, the management SSH
  session and split-tunnel direct CIDRs), records the pre-TUN
  gateway in `/run/sshvpn-tun-gateway` for crash recovery. The
  state file records the run owner (`# owner_pid=`,
  `# profile=`, `# kill_switch=`, `# started=`) so `cleanup`
  can refuse to tear down a live run's table;
  `RebuildExceptions` re-installs the exception routes via a
  new gateway after a network change, and
  `WatchNetworkChanges` polls the physical network fingerprint
  every 2s — the route to the SSH endpoint, the raw
  default-route table and the physical interface address (the
  main default route alone cannot see a change while it points
  at tun0). Flap fix `052002f`: fire on every 2s tick while
  the exception route is missing.
- `internal/tunmode` — packet loop: TCP to the userspace stack,
  UDP/53 to the DNS-over-TCP service, other UDP to the
  badvpn-udpgw relay when detected, everything else dropped.
- `internal/tcpip` — minimal userspace TCP stack (IPv4 only,
  in-order, retransmission) that terminates kernel connections
  and relays them through the pool; plus IPv4/TCP/UDP
  parse/build helpers. Plan A: window scaling (RFC 7323, only
  when the peer offers, shift clamped to 14), fast retransmit,
  `sendBuf` backing reuse, `BuildIPv4TCP`.
- `internal/split` — split-tunnel direct CIDR list (inline or
  file); used by the TUN exception routes, the nft filter and
  the split-aware dial path. Sprint C: sorted disjoint prefixes
  + binary search, named nft sets, SIGHUP in proxy mode.
- `internal/killswitch` — nftables `inet sshvpn` filter chain:
  accepts loopback, the SSH endpoint, the management SSH
  session, the TUN interface and split direct destinations,
  drops everything else. The table survives a crash
  (fail-closed) and is removed by clean shutdown or by
  `sshvpn cleanup`. Phase 3: `Arm` is atomic (delete+create in
  one `nft -f` transaction, never Disarm-then-Arm) and verified
  after every apply (`nft list table` must show the filtering
  chain), with 3x/2s retry; `tunmode.Start` arms the kill
  switch *before* restoring the normal default route, and any
  error after arming fails closed (no route restored, table
  stays armed — run `sshvpn cleanup` to restore connectivity).
- `internal/udpgw` — badvpn-udpgw probe + multiplexed relay
  client.
- `internal/control` / `internal/profiles` / `internal/tui` —
  Plan A: daemon control API (Unix socket), VPS profile store
  (atomic save 0600/0700, `Base *config.Config` preserves
  non-default tunables), terminal UI (raw-mode termios,
  single stdin reader on `keyCh`).
- `systemd/sshvpn.service` — legacy single-config unit.
  `systemd/sshvpnd.service` — daemon unit.

## Phase 2 verification (2026-12-04, tokyo-dev → Seoul)

All tests run inside a network namespace (`vpntest`, veth pair
10.200.0.0/24 + NAT, resolv.conf → 127.0.0.1) so a mistake cannot
cut the management SSH session. Test configs: `config-tun.json`
(TUN, no split list) and `config-split.json` (TUN +
`split.direct` `["1.1.1.1/32"]`).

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

- **Build**: `go build ./...`, `go vet ./...`, `gofmt -l .`
  clean; static binary rebuilt, `sshvpn version` →
  `0.2.0-phase2`.
- **TUN mode**: log `TUN routing installed dev=tun0
  addr=10.8.0.1/24 gateway=10.200.0.1 exceptions=1`; main
  table `default dev tun0`, exception `158.247.219.151 via
  10.200.0.1`; `curl https://ifconfig.me` →
  `158.247.219.151`; `curl https://1.1.1.1/cdn-cgi/trace` →
  `ip=158.247.219.151 loc=KR`. DNS inside the namespace
  resolves via the local service. Stop restores `default via
  10.200.0.1`, removes tun0, the nft table and
  `/run/sshvpn-tun-gateway`.
- **Split tunneling** (`config-split.json`, direct
  `1.1.1.1/32`): TUN path — `1.1.1.1` → `149.28.28.12`
  (direct, `loc=JP`), `ifconfig.me` → `158.247.219.151`
  (tunnel); SOCKS5 path — the same two IPs (split-aware dial).
  Route `1.1.1.1 via 10.200.0.1` and nft `ip daddr 1.1.1.1
  accept` present.
- **Kill switch**: killing both `ssh -D` tunnels → `curl`
  fails (exit 35), tcpdump on veth-test shows 0 packets to the
  target (no leak); pool restarts both tunnels in ~4s and
  egress returns to `158.247.219.151`. `kill -9` on sshvpn
  (crash) → tun0 and the default route are gone but the nft
  `inet sshvpn` table **remains** (fail-closed); egress fails
  (exit 6), 0 leaked packets; `ip netns exec vpntest ./sshvpn
  cleanup -c config-split.json` removes the table, restores
  the default route and the exception routes, egress back to
  direct `149.28.28.12`.
- **UDP relay**: badvpn is not in Ubuntu 24.04 apt; built from
  source on Seoul (`/root/badvpn`, `cmake
  -DBUILD_NOTHING_BY_DEFAULT=1 -DBUILD_UDPGW=1`, binary
  `build/udpgw/badvpn-udpgw`), run as `badvpn-udpgw
  --listen-addr 127.0.0.1:7300`. With it running, log `udpgw
  detected, full-UDP relay enabled` and an NTP request from the
  namespace to 162.159.200.1:123 gets a 48-byte reply in
  0.07s. With it stopped, log `udpgw not detected, non-DNS UDP
  will be dropped (TCP fallback)` and the same NTP request
  times out.
- **systemd**: unit installed, `daemon-reload`, `systemctl
  start sshvpn` → `active (running)`, main PID + 2 ssh
  children, SOCKS5 egress `158.247.219.151`; `systemctl stop`
  → `inactive (dead)`, journal `shutdown signal received`,
  `sshvpn stopped`, `Deactivated successfully`. Unit left
  `disabled`.

## Findings from verification (read before changing TUN/routing)

- **fwmark policy routing does not work here.** The original
  design marked packets in an nft route chain and selected a
  policy table with `ip rule fwmark`. nft tracing showed the
  mark was set, and `ip route get … mark` returned the tunnel
  table — but packets kept their original route and never
  entered the TUN device (they were dropped by the kill switch
  instead). A mark applied in the route chain is set after the
  initial routing lookup and no re-route follows. TUN mode now
  points the **main default route** at the TUN device and
  installs explicit exception routes via the normal gateway
  (SSH endpoint, management peers, split direct CIDRs). The
  fwmark/table-100 code and the nft mark chain were removed.
- **Go's `os.File` cannot read `/dev/net/tun`.** `os.OpenFile` +
  `Read` fails immediately with `read /dev/net/tun: not
  pollable` (Go's runtime poller rejects the fd), so the packet
  loop spun on errors and no packet ever reached the userspace
  stack — while tcpdump proved packets were arriving on tun0.
  `internal/tun` now uses raw syscalls: `syscall.Open`,
  non-blocking fd, `syscall.Select` + `syscall.Read` /
  `syscall.Write`. Note the stdlib `syscall` package has no
  `FDSet` / `FDZero` helpers on Linux; the code sets the bit in
  `FdSet.Bits` directly.
- **`ip -s link` counters on a TUN device are not a reliable
  packet-flow signal** in this setup: tcpdump on tun0 showed
  SYNs arriving while TX/RX stayed 0. Use tcpdump, not the
  counters, to confirm packets reach the device.
- **Split direct list size**: a full APNIC CN list would mean
  thousands of individual `ip route add` calls at startup (one
  per CIDR). Acceptable for small lists; a large list needs
  batching or an ipset/nft-set approach before it is used in
  production. (Sprint C has since moved this to `ip -batch` +
  named nft sets.)
- **Crash orphans the `ssh -D` tunnels.** (Historical — fixed
  by Sprint B2: children now run in their own process group
  with `Pdeathsig` SIGKILL, so `kill -9` takes them down;
  verified 0 orphans.) Before the fix, a clean shutdown
  (SIGTERM via `down` / systemd stop) killed them, but
  `kill -9` on sshvpn left the ssh children running
  (reparented to PID 1).
- **Netns DNS**: `/etc/netns/vpntest/resolv.conf` points at
  127.0.0.1 (sshvpn's DNS service). After sshvpn stops, name
  resolution inside the namespace fails until the service is
  back or the file is pointed at a public resolver — that is
  expected, not a routing failure.
- **Test-environment notes**: after a kill -9 in TUN mode the
  `vpntest` netns can lose its default route (re-add via
  veth-test after `sshvpn cleanup`); `pgrep` patterns
  self-match the remote shell — use the `[s]sh` bracket trick;
  test binaries must be named exactly `sshvpn`
  (`proc.IsSSHVPNProcess` requires argv[0] basename ==
  "sshvpn"); starting sshvpn in the netns via ssh needs
  stdin redirected (`< /dev/null`) or the session hangs;
  this VM's sandbox UDP loopback is one-way broken (tests
  needing a live UDP round-trip on 127.0.0.1 must call
  handlers directly in-process); this VM is 1.5 CPUs, so
  timing-sensitive tests must not use fixed success floors.

## Known gaps and deferred decisions

- **IPv6 direct CIDRs get the nft exception but no `ip -6`
  exception route when no v6 gateway exists.** C1 installs
  them when a gateway is discoverable; the netns skip path was
  verified, the install path was not.
- **Client-stops-reading write block** (Gemini plan item 6):
  if a relay client stops reading, the write side blocks with
  no timeout. Still open.
- **Netlink instead of `ip` polling** (Gemini 12): deferred —
  2s `ip` polling is fine, stdlib netlink is easy to get wrong.
- **gVisor** (Gemini 16): rejected — zero external dependencies
  is a deliberate design constraint.
- **EAGAIN POLLOUT branch** (Gemini 4): defensive-only code,
  never triggered live; kept as-is.
- **SYN-ACK deferral follow-up**: D4-2 shipped the 500ms grace
  with refusal RST; the pre-D4 "optional SYN-ACK deferral" note
  in the TCP-stack section is superseded by it.
- **Daemon auto-connect**: `sshvpnd.service` has no
  `--connect`; the daemon starts idle after boot until someone
  runs `sshvpn connect <name>`. Undecided whether to add it.

## Deployments and access (2026-12-07)

- **tokyo-dev** (Vultr Tokyo, 149.28.28.12, Ubuntu 24.04, Go
  1.27.4): dev copy at `/home/mike/GoSshVPN` (mike-owned; mike
  cannot see `/root`, deploy via sudo copy + restart); service
  at `/root/sshvpn` (root), systemd service **inactive +
  disabled** (netns test instances are ad-hoc). Host key
  ED25519 SHA256:YjpjvUj/ENg6N7SnlJJoftZ65225CgIabS7+OpYviZI.
  Backups in `/root/sshvpn` include `sshvpn.v0.4.0-*` and
  `sshvpn.v0.5.0-terminal`.
- **tencent-china** (`VM-0-15-ubuntu`, Tailscale 100.108.39.71,
  Ubuntu 26.04, 2 GB RAM, user `ubuntu`, passwordless sudo):
  access only via the Tailscale tunnel proxy
  (`ProxyCommand="nc -X connect -x hatch-egress-proxy:3130 %h
  %p"`). Host key ED25519
  SHA256:ubqYsIIgs+u6FMi7wzLf2pepEaTWb1V4m47ViKflfns.
  Install at `/root/sshvpn/`; daemon `sshvpnd` **active +
  enabled**, legacy `sshvpn` unit inactive + disabled.
  Build-on-box: repo at `/home/ubuntu/GoSshVPN-repo`, Go
  1.25.1 at `/home/ubuntu/toolchain/go`, snapshot at
  `/home/ubuntu/GoSshVPN/` (no `.git`). known_hosts entries
  for port 22 must be the bare host, not `[host]:22`. The
  3128 egress proxy refuses CONNECT to Tailscale IPs; use
  the 3130 proxy for those.
- **Seoul exit node / SSH endpoint**: 158.247.219.151 (Vultr
  icn). badvpn-udpgw there is stopped; leave it stopped.
- Config on both boxes: Seoul host, pool 2, SOCKS5
  127.0.0.1:1080, HTTP 127.0.0.1:8080, DNS 127.0.0.1:53,
  proxy-only on host (TUN only ever tested inside the
  `vpntest` netns).
- GitHub: https://github.com/mikezhang09-code/GoSshVPN
  (public, main). Pushes go through this VM's `gh` auth
  (mikezhang09-code); tokyo-dev's root has no `gh`.
