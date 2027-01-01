# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`sshvpn` (Go module `sshvpn`, repo GoSshVPN) is a Linux SSH VPN client; proxy mode also builds and runs on Windows (see below). It keeps a pool of OpenSSH `ssh -D` tunnels to any host running `sshd` and serves local SOCKS5 (`:1080`), HTTP proxy (`:8080`) and DNS-over-TCP (`:53`) on top of them, with an optional TUN full-VPN mode (default route via `tun0`, split-tunnel CIDRs, nft kill switch). On top of that sit a multi-VPS daemon, a terminal UI, an embedded web GUI, an `ssh` shell launcher and an SFTP file-transfer engine.

- `README.md` is the user manual (commands, config fields, systemd, deploy).
- `JOURNAL.md` is the development history. Read its **"Findings from verification"** section before touching TUN, routing or the kill switch, and "Known gaps and deferred decisions" before proposing a design change.

## Hard constraints

- **Stdlib only, no third-party dependencies.** `go.mod` has no requirements, and that is deliberate. gVisor was rejected for this reason. Netlink, SFTP, the TCP stack, termios and the web UI are all hand-written. Do not add modules.
- **Static binary, Linux first.** Build with `CGO_ENABLED=0`. Linux gets everything; Windows gets proxy mode only (no TUN, kill switch, sysdns or TUI). TUN polling is split by architecture with build tags (`internal/tun/poll_linux_poll.go` and `poll_linux_ppoll.go`, the latter for arm64/riscv64/loong64, which lack `poll`). A new syscall path must build for both sets, and OS-specific code goes in `_linux.go` / `_windows.go` files (`proc`, `pool/child_*`, `tun/device_*` and `fingerprint_*`, `platform_*.go` and `background_*.go` in main, `tui/tui_windows.go`). Keep the Linux behaviour byte-for-byte unless a change is a real Linux improvement.
- **Version string.** Every feature or fix commit bumps `const version` in `main.go`, using a `X.Y.Z-tag` suffix (e.g. `0.10.1-arm64`), and puts the same string in the commit subject. (The version shown in the README's Commands table lags behind.)

## Commands

```bash
CGO_ENABLED=0 go build -o sshvpn .        # build (binary must be named exactly "sshvpn", see below)
GOARCH=arm64 CGO_ENABLED=0 go build -o /dev/null .   # check the ppoll build path
go vet ./... && gofmt -l .                 # what "clean" means in JOURNAL entries
go test -race ./...                        # full suite (the standard used in JOURNAL entries)
go test -race -run TestName ./internal/pool/   # one test
go test -tags netns -run TestNetNSRouteBatch ./internal/tun/   # real `ip -batch` in an unshare -rn netns; skips if unshare is unavailable
GOOS=windows go vet ./...                  # Windows build incl. tests (CI also runs them on windows-latest)
```

CI (`.github/workflows/ci.yml`) runs on every push: Linux (gofmt, vet incl. `livevps` and Windows, cross builds, `go test -race` with openssh-server installed) and Windows (`go vet`, `go test`, builds the `sshvpn-windows-amd64` artifact). The `windows-live` job runs `.github/scripts/windows-live.ps1` against a real VPS: only on workflow_dispatch or a pushed commit whose message contains `[live]`, never for pull requests. Releases: pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`, which calls the whole CI (live test included), checks the tag against `const version`, and publishes stripped static builds for linux amd64/arm64/riscv64 and windows amd64/arm64 with `SHA256SUMS`, taking the notes from the matching JOURNAL entry. The live test uses the `SSHVPN_CI_*` secrets and the chrooted, SFTP-only `sshvpnci` user on vultr-free (forwarding limited to 1.1.1.1/8.8.8.8 and 127.0.0.1:22, its own sshd, the jump-host test target; revoke by deleting that user and `/etc/ssh/sshd_config.d/60-sshvpn-ci.conf`).

There is no Go toolchain on PATH on this workspace machine, so building and testing happen on a box that has Go, such as tokyo-dev per JOURNAL, or in CI.

Test notes:
- SFTP integration tests (`internal/filetransfer`, `internal/gui/files_test.go`) need an OpenSSH `sftp-server` binary; set `SSHVPN_TEST_SFTP_SERVER=/path/to/sftp-server` if it isn't found automatically, otherwise they skip.
- `internal/sshnative` tests start a throwaway OpenSSH `sshd` as the current user on loopback (`SSHVPN_TEST_SSHD=/path/to/sshd` if not in /usr/sbin; otherwise they skip). Live checks against real servers are behind `-tags livevps`.
- Pool tests re-exec the test binary as a fake `ssh` (`GO_TEST_FAKE_SSH*` env vars, put on `PATH`; on Windows a copy named `ssh.exe` that an `init` func turns into the fake). Follow that pattern rather than mocking `exec`.
- This VM has about 1.5 CPUs and one-way-broken UDP loopback. Timing tests must use time budgets, never fixed success floors. Tests that need a UDP round trip must call handlers in-process.
- `proc.IsSSHVPNProcess` requires argv[0]'s basename to be `sshvpn` (`sshvpn.exe` on Windows, where only the image path is readable and an `ssh.exe` child never matches), so pidfile and liveness checks only work with a binary of that name.
- Never test TUN mode in the management session's own network namespace, because it replaces the default route. Live verification uses a `vpntest` netns (see JOURNAL). Start sshvpn there with `< /dev/null`.

## Architecture

Entry point: `main.go` dispatches subcommands. The legacy single-config commands (`up/down/status/cleanup`) are in `main.go` itself. Later features are in `cli_plan_a.go` (daemon, `ui`, `vps`, `connect`, `logs`), `cli_plan_b.go` (`gui`), `cli_plan_c.go` (`ssh`) and `cli_plan_c_files.go` (`put/get`). The "Plan A/B/C" names match the JOURNAL sections.

**Data path (shared by both run modes):**
- `pool` spawns and supervises `ssh -D 127.0.0.1:<ephemeral>` children (own process group + `Pdeathsig` on Linux, a kill-on-close job object on Windows, so nothing is orphaned), health-probes each tunnel and hands out the least-loaded healthy one. Failures are classified local/remote (`classify.go`). Only remote faults back off and mark a tunnel unhealthy. A per-tunnel generation counter discards stale probe results.
- `socks5`, `httpproxy` and `dns` are listeners that dial through the pool (`relay` does the half-close copy). `split` decides direct-vs-tunnel per destination.
- TUN mode: `tun` (raw-syscall `/dev/net/tun`, because Go's poller can't read it; routes via `ip -batch`; gateway state in `/run/sshvpn-tun-gateway`; network-change watcher) → `tunmode` (packet loop: TCP into `tcpip`'s userspace TCP stack, UDP/53 into DNS, other UDP into `udpgw`) → pool. `killswitch` owns the nft `inet sshvpn` table.
- TUN invariants from JOURNAL: the main default route points at the TUN device, with explicit exception routes (fwmark policy routing does not work here and was removed). `killswitch.Arm` is one atomic `nft -f` transaction and is verified after applying. The kill switch is armed before the normal route is restored, and any error after arming fails closed (`sshvpn cleanup` recovers).

**SSH engine (`ssh.engine`, per profile via `vps engine`).** `openssh` (the Linux default; `config.DefaultEngine()` is `native` on Windows, and the platform default is what an unset engine means and is stored as unset) is the `ssh -D` pool above. `native` makes each tunnel worker an `internal/sshnative` client connection (`pool/native.go`): launch = `sshnative.Dial`, dial and probe = a direct-tcpip channel instead of a SOCKS5 handshake, worker exit = the connection ending; supervision, backoff, generations and health are shared. `ClassifyDialError` maps the native error types (refused channel, auth, host key → remote). `sshnative` is a deliberately narrow stdlib SSH client (curve25519 + strict KEX, AES-GCM, publickey from unencrypted keys); its channel windows start at 2 MB, double when half a window drains within 2 RTTs, and share a per-connection budget (16 MB) because a small VPS runs out of kernel TCP memory otherwise (JOURNAL 0.17/0.18). File transfer follows the same setting: `internal/sftpconn.Connect` picks `ssh -s sftp` or `filetransfer.ConnectNative` (a "subsystem sftp" session channel, 512 chunks in flight instead of 64). `sshvpn ssh` always uses OpenSSH.

**Two ways to run, same ports (they can't coexist):**
- Legacy: `sshvpn up -c config.json`. `main.go` wires the services directly from `config`.
- Daemon: `control.Manager` holds at most one active session built from a `profiles` entry. `Connect` hot-switches by stopping the old session and starting a new one. `control.Server` exposes it as HTTP over a Unix socket (`/run/sshvpn/control.sock` as root). The CLI, `tui` and `gui` are all clients of that socket via `control/client.go`. A profile stores the whole loaded `config.Config` as `Base`, so non-default tunables survive `--import-config`.

**Side channels that do not touch the pool or the session:**
- `sshargs` builds the hardened `ssh` argv (`-F /dev/null`, explicit `-i`, `IdentitiesOnly`, the profile's host-key policy and keepalives). It is shared by `sshvpn ssh` and the SFTP launch.
- `filetransfer` paths: destination and source paths go through `pathOps` (`pathops.go`): remote SFTP paths always use `/`, local ones the OS's rules, so never use `filepath` on a remote path (it breaks on Windows; on Linux the two are identical).
- `filetransfer` is a stdlib SFTP v3 client over its own SSH connection (an `ssh -s sftp` process, or the native client per the profile's engine; always open through `sftpconn.Connect`), so it works with the VPN disconnected. It scans the whole tree before writing anything; skip is the default conflict answer; partials go to `.sshvpn-*.part` files and resume on reconnect. Writes are issued **in offset order** (async, 64 in flight; 512 over native) so partials stay contiguous, which resume depends on. The CLI, the GUI Files view (`gui/files.go`) and the TUI Files tab (`tui/files.go`) all drive this same engine. Each uses a separate browsing connection from its transfer connection.
- `profiles.Store` is opened separately by the daemon, the GUI and each CLI command on the same file, so every call re-reads the file when its mtime or size changed (`refreshLocked`). Don't cache profiles elsewhere in a long-running process.
- `gui` serves `gui/web/*` through `go:embed` and listens on loopback. `/api/status` carries `platform` and `tun_supported`; the page hides TUN controls when the latter is false (Windows). Mutating endpoints require a loopback `Origin` (CSRF guard). Paths cross the HTTP boundary as base64 so filenames that are not UTF-8 survive.
- **Profile export/import** (`internal/bundle`): one passphrase-encrypted file (AES-256-GCM, hand-written PBKDF2-SHA256) holding profiles, keys and `known_hosts` pins. Import rewrites `key_file` to `~/.ssh/sshvpn_<name>` of the running user and never overwrites a different key. The CLI (`cli_profiles_io.go`), GUI (`gui/profiles_io.go`) and TUI (`tui/profiles_io.go`, key `p`) are thin front ends over it and write profiles through the daemon when it runs.
- **Jump hosts** (`jump_host`/`jump_port`/`jump_user`/`jump_key_file`, defaults filled by `SSHConfig.Jump()`): every SSH path gets them from `internal/sshjump`: `OpenSSHArgs` (a hardened `ProxyCommand`, never `-J`, which drops the outer `-o` options) for the pool, `sshargs` and `vps test`, and `Native` (sets `sshnative.Config.Jump`, a direct-tcpip channel through the logged-in jump host) for the native pool and `sftpconn`. A new SSH path must go through it too. TUN exception routes and the kill switch use `SSHConfig.FirstHop()`, not `ssh.host`.
- **SSH-only profiles** (`Profile.SSHOnly`, "Use as VPN" off) are enforced in one place, `control.Manager.Connect`, which refuses them before tearing down the running session. `SetSSHOnly` and `UpsertProfile` refuse to flag the connected or connecting profile. Any new connect path must go through `Manager.Connect`.
- **System DNS in TUN mode** (`internal/sysdns`) only uses systemd-resolved per-link settings on tun0 (`resolvectl`), never rewrites /etc/resolv.conf. It is best effort and must never fail a connect.
- `tui` uses raw termios with a single stdin reader (`keyReader` in `tui/sshterm.go`) feeding `keyCh`. Everything, including the add-VPS wizard, must read keys from that channel. Anything that hands the terminal to another program (the `s` SSH terminal) must `pause()` the reader first and set `App.suspended` so `render()` stays quiet.

## Repo conventions

- Add a dated JOURNAL.md entry for each plan or feature (what changed, what review found, what was live-verified on which box). Update the README when user-facing commands or keys change. "Live-verified" means observed on a real box, not just in unit tests.
- `config.json`, `config-split.json` and `config-tun.json` are checked-in sample configs; `config.example.json` is the template the README tells users to copy.
- The paths in `systemd/*.service` assume the `/root/sshvpn/` install layout used on the reference machines.
