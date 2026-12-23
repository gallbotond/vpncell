# vpncell design

Status: **approved** at the design review on 2026-11-24 (see the "Design
review" section in [DECISIONS.md](DECISIONS.md)). This note follows [vpncell-build-prompt.md](vpncell-build-prompt.md) and
[DECISIONS.md](DECISIONS.md). Section 12 lists every place where this design
changes or interprets the prompt; please check those first.

## 1. Name

**`vpncell`** (chosen at the design review; the placeholder was "vpnns").

- Each profile is an isolated network *cell*: a namespace with only `lo` and
  one tunnel. The word says "separate compartments", which is the point of the
  tool, and it does not depend on the implementation detail "namespace".
- Commands: `vpncell shell work`, `vpncell up lab`, daemon `vpncelld`, group
  `vpncell`, package `vpncell`.

The binary, unit, group, path and extension-ID strings live in one Go package
(`internal/brand`) and one TypeScript constant.

## 2. Language: Go

- **Libraries.** `vishvananda/netlink` (links, addresses, routes, netns moves),
  `golang.zx2c4.com/wireguard/wgctrl` (the reference WireGuard API, maintained
  by the WireGuard author), `google/nftables` (nftables over netlink, no `nft`
  binary), `coreos/go-systemd` + `godbus/dbus` (sd_notify, file-descriptor
  store, transient scopes, logind sleep signals), `golang.org/x/sys/unix`
  (setns, mounts, prctl, SCM_RIGHTS, SO_PEERCRED/SO_PEERGROUPS), `miekg/dns`
  (DNS for SOCKS requests). No cgo.
- **Per-thread `setns`.** Go can pin a goroutine to an OS thread
  (`runtime.LockOSThread`). If a locked goroutine exits without unlocking, the
  runtime destroys the thread instead of reusing it. Section 6 builds the
  namespace safety rule on this.
- **Small, static binaries.** One statically linked binary per component, no
  runtime, no interpreter. Memory safety matters for a root daemon that parses
  input from local users and untrusted VPN configs.
- Go cannot `fork()` without `exec()`. Every place that needs work between fork
  and exec (namespace entry, mounts, privilege drop) re-executes a small helper
  mode of the daemon binary. This is the same pattern runc uses.
- Toolchain: `golang-1.26-go` from the Ubuntu 26.04 archive.

## 3. Components

| Binary | Runs as | Purpose |
|---|---|---|
| `/usr/sbin/vpncelld` | root, `vpncelld.service` | The only privileged long-running component. Profiles, namespaces, tunnels, supervision, control socket, SOCKS5 servers. |
| `vpncelld session-helper` (same binary, internal mode) | root, then the caller's uid | One per terminal session. Enters the profile namespace, sets up the private mount namespace, starts the user command with full privilege drop, then drops its own privileges and reports the exit status. |
| `vpncelld ovpn-hook` (same binary, internal mode) | root, started by `openvpn` | OpenVPN `--up`/`--down` hook. Moves the tun device into the namespace and applies pushed addresses, routes and DNS there. |
| `vpncelld oc-exec` / `vpncelld oc-hook` (same binary, internal modes; planned, §4.5) | root, in `vpncell-openconnect@<profile>` | `oc-exec` builds openconnect's arguments, gets the login cookie and hands it over on stdin, then execs `openconnect`. `oc-hook` is openconnect's `--script`: moves the tun into the namespace and applies addresses, routes and DNS there. |
| `vpncelld ik-hook` (same binary, internal mode; planned, §4.6) | root, started by vpncell's charon as its `updown` script | Applies the IKEv2 virtual IPs, routes and pushed DNS to the XFRM interface inside the namespace. |
| `/usr/bin/vpncell` | the user | CLI. Talks only to the control socket. For OpenConnect logins it also runs `openconnect --authenticate` as the user (planned, §4.5.8). |
| `/usr/lib/vpncell/vpncell-native` | the user, started by Firefox or the portal | Native messaging host. Relays between the extension and the control socket. |
| Firefox extension (TypeScript → JS) | Firefox | Container → profile mapping, `proxy.onRequest`, popup UI. |

Package layout (Go module `github.com/gallbotond/vpncell`):

```
cmd/vpncelld  cmd/vpncell  cmd/vpncell-native
internal/control     # protocol types, framing, SCM_RIGHTS
internal/profile     # TOML parsing, validation, access lists
internal/importer    # wg-quick and .ovpn sanitizers (pure functions, fuzzed)
internal/netns       # namespace create/adopt/delete, pinned-thread workers
internal/backend     # Backend interface; backend/wireguard, backend/openvpn
internal/dnsfiles    # resolv.conf and nsswitch.conf generation
internal/firewall    # in-namespace nftables ruleset
internal/session     # session-helper, pty handling, scopes
internal/socks       # SOCKS5 server (CONNECT only) and in-namespace dialer
internal/platform    # everything Ubuntu-specific (paths, NM, portal notes)
extension/           # Firefox WebExtension (TypeScript)
packaging/           # debian/, systemd units, manifests
test/                # integration tests, local lab, Firefox tests
```

Portable packages (#68). These build and pass `go vet` for Windows and
macOS, and CI (`cross-compile` in `.github/workflows/ci.yml`) keeps them so.
Platform code inside them sits in `_linux.go` files; other platforms get
stubs that report "unsupported" until the Windows and macOS design (#69)
says what replaces them. Linux behaviour does not change.

| Package | Linux-only part (other platforms) |
|---|---|
| `profile` | none on Unix: the file owner comes from `stat_unix.go`, so macOS runs the root-owner check too. Windows has no Unix owner (`stat_other.go`: owner unknown, so the root-owner check is skipped; the mode check still runs) |
| `control` | descriptor passing and peer credentials: the SCM_RIGHTS `Transport` and `Peer` (SO_PEERCRED, SO_PEERGROUPS) in `transport_linux.go` (frames only, no descriptors; `Peer` unsupported). The protocol and the framing are portable and run over any `Transport`. |
| `client` | `Exec` (sessions: pty, descriptor passing) in `exec_linux.go` (unsupported) |
| `socks` | the `Dialer` is injected through `Backend.Get` and `Resolver`; on Linux it is the profile namespace's `netns.Factory`, and the `netns.ErrClosed` check is in `socks_linux.go` (no namespaces) |
| `cmd/vpncell`, `cmd/vpncell-native` | none of their own (through `client`) |
| `importer`, `backend` (the interface), `brand`, `conflict`, `dnsfiles`, `nmimport`, `reach` | none |

Linux-only packages: `netns`, `firewall`, `backend/wireguard`,
`backend/openvpn`, `platform` (mounts, Ubuntu paths), `session` (the
session helper), `daemon`, `cmd/vpncelld`. No portable package imports
them.

Privileged code is `cmd/vpncelld` plus `internal/{netns,backend,session,socks,firewall,dnsfiles}`.
Nothing in the daemon calls a shell or `ip`/`wg`/`nft`. The only external
program it starts is `openvpn`, and only through systemd. The planned
OpenConnect backend (§4.5) adds `openconnect`, also only through systemd
(its own unit); the CLI runs `openconnect --authenticate` as the user. The
planned IKEv2 backend (§4.6) adds strongSwan's `charon-systemd`, also only
through systemd (`vpncell-charon.service`), driven over its vici socket.

## 4. Namespaces and tunnels

### 4.1 Namespace

- Name `vpncell-<profile>`, created like `ip netns add`: a pinned thread calls
  `unshare(CLONE_NEWNET)`, and `/proc/thread-self/ns/net` is bind-mounted to
  `/run/netns/vpncell-<profile>`. `ip netns exec` keeps working for debugging.
- Contents: `lo` (up, `127.0.0.1/8`, `::1/128`) and one tunnel interface.
  No veth, no bridge, no NAT.
- Routes: by default `0.0.0.0/0` via the tunnel, and `::/0` via the tunnel
  **only if the tunnel has an IPv6 address**. Otherwise there is no IPv6 route,
  so IPv6 connects fail at once with `ENETUNREACH` and applications fall back to
  IPv4 (DECISIONS: IPv6 fails closed, no sysctl).
- Profile names: `^[a-z][a-z0-9-]{0,30}$`.

### 4.2 Backend interface

```go
type Backend interface {
    Up(ctx context.Context, p *Profile, ns *netns.Handle) error   // create tunnel, move it into ns, configure
    Down(ctx context.Context, p *Profile, ns *netns.Handle) error
    Adopt(ctx context.Context, p *Profile, ns *netns.Handle) (bool, error) // after daemon restart
    Status(ctx context.Context, p *Profile, ns *netns.Handle) (Status, error) // state, handshake/connect time, bytes, pushed DNS
    OnHostNetworkChange(ctx context.Context, p *Profile)          // re-resolve endpoint, nudge reconnect
}
```

Backends do not touch DNS files, nftables or SOCKS. The daemon does that
around them, so a new backend (openconnect later) only has to produce "a
configured interface inside the namespace plus a status".

### 4.3 WireGuard

1. Create link `vpnwg<N>` (type `wireguard`) in the host namespace via netlink.
   `N` is a small per-profile index, so host-side names stay under 15 bytes.
2. Configure it with wgctrl in the host namespace: private key, peers, preshared
   keys, `AllowedIPs`, keepalive and endpoint. The endpoint hostname is resolved
   by the daemon through the host resolver. The encrypted UDP socket is created
   now and stays in the host namespace.
3. Move the link into the namespace (`LinkSetNsFd`). Then, on a pinned thread
   inside the namespace: addresses, MTU, link up, routes.
4. `AllowedIPs` from the imported config are kept as they are (cryptokey
   routing). The namespace default route points into the tunnel anyway, so
   destinations outside `AllowedIPs` are dropped by WireGuard: fail closed.
5. Health: `up` if the last handshake is less than 180 s old, `connecting`
   before the first handshake or when it is older, `failed: <reason>` on setup
   errors.
6. Network changes: the daemon listens for host netlink route/address events
   and logind's `PrepareForSleep(false)`. On either, it resolves the endpoint
   hostname again (with backoff) and updates the peer. WireGuard roams on its
   own for IP endpoints.

### 4.4 OpenVPN

`openvpn` (2.7.0 from the archive) runs as a templated systemd unit,
`vpncell-openvpn@<profile>.service`, which the daemon starts and stops over
D-Bus. It is not a child of the daemon, so it survives a daemon restart, and
its output goes to the journal.

The daemon writes `/run/vpncell/<profile>/openvpn.conf`: the sanitized stored
config, followed by options vpncell always forces:

```
dev vpntun<N>
dev-type tun
ifconfig-noexec
route-noexec
script-security 2
up      "/usr/sbin/vpncelld ovpn-hook <profile>"
down    "/usr/sbin/vpncelld ovpn-hook <profile>"
up-restart
persist-tun
disable-dco                    # see below
dns-updown disable             # see below
auth-retry nointeract
resolv-retry infinite
management /run/vpncell/<profile>/mgmt.sock unix
```

- **`dns-updown disable` is essential.** OpenVPN 2.7 runs a default
  `dns-updown` script when a server pushes DNS settings, and that script
  changes the *host's* systemd-resolved configuration. That would both leak the
  profile's DNS into the host and disturb the host (and Tailscale's DNS).
- **`disable-dco`.** The 7.0 kernel has the in-tree `ovpn` data-channel
  offload driver, and OpenVPN 2.7 uses it by default. Whether an `ovpn` device
  works after a netns move is untested, and DCO creates the device differently
  from tun. v1 forces classic tun; DCO can be evaluated later.
- **The hook** (`vpncelld ovpn-hook`) reads OpenVPN's environment (`dev`,
  `ifconfig_local`, `ifconfig_netmask` / `ifconfig_remote`,
  `ifconfig_ipv6_*`, `route_*`, `route_ipv6_*`, `tun_mtu`,
  `foreign_option_*` for `dhcp-option DNS/DOMAIN`, and the `dns_*` variables
  of the 2.6+ `dns` option). It moves the device into the namespace if it is
  still in the host namespace, then applies addresses, MTU and routes inside
  the namespace, and writes the pushed DNS to `/run/vpncell/<profile>/pushed.json`.
  It does this itself with netlink, so a reconnect works while the daemon is
  restarting. It then notifies the daemon on a best-effort basis.
- **Reconnects:** with `persist-tun` the tun device survives soft restarts
  (ping-restart, SIGUSR1) and stays in the namespace. `up-restart` reruns the
  hook, which reapplies addresses and routes (they may change). If `openvpn`
  itself dies, systemd restarts it (`Restart=on-failure`), a new tun is created
  in the host namespace, unconfigured and down, and the hook moves it again.
  In the window between creation and the move, the device has no address and
  no route, so nothing can use it.
- `user`/`group` in imported configs are stripped. A process that dropped to
  `nobody` could not run the hook on restarts. Instead the unit limits
  `openvpn` to `CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN` (setns
  needs `CAP_SYS_ADMIN`), plus `ProtectHome=yes`, `PrivateTmp=yes` and
  `ProtectSystem=full`.
- Status and byte counts come from the management socket (`state on`,
  `bytecount 5`). After a host network change the daemon sends
  `signal SIGUSR1` so that it reconnects at once, but only while OpenVPN's
  state is `CONNECTED` (§12 item 37); OpenVPN resolves the remote again by
  itself.
- **AppArmor:** Ubuntu 26.04 ships no AppArmor profile for `openvpn` (checked:
  nothing in `/etc/apparmor.d`), so nothing blocks the hook. If a profile
  appears later, the package will add a local override, documented in the README.

### 4.5 OpenConnect (design for #81; OC2, OC3 built 2026-11-30, OC4–OC6, OC8 2026-12)

Status: **approved** by the user on 2026-11-29 (OC0, #81; decisions in
4.5.11). Layers
OC1–OC9 (#82–#90) build it; the table at the end of this section says what
each one ships. Background: #58, #59, #72.

`openconnect` (9.12 from Ubuntu universe) speaks Cisco AnyConnect / Secure
Client first (`--protocol anyconnect`), and later GlobalProtect, Pulse,
F5, Fortinet and Array through the same backend (OC8). It runs like
OpenVPN (§4.4): a templated systemd unit in the host namespace, with a
vpncell hook that moves the tun device into the profile namespace and
configures it there. The new part is the login: OpenConnect separates the
login (which produces a session **cookie**) from the tunnel (which uses
the cookie), so an interactive login can run as the user while the
tunnel runs as root.

#### 4.5.1 Verified on this host

Checked on 2026-11-28 with openconnect 9.12-3.3 and ocserv 1.3.0-3, in
test namespaces only (a server namespace, one that stands in for the host
namespace, and a profile namespace, joined by a veth pair). The scripts are
in `test/spikes/oc0/`. The design below relies on these results, not on
the documentation alone.

| What | Result |
|---|---|
| `openconnect --authenticate` (as uid 1000) | exit 0; stdout has exactly five shell assignments: `COOKIE`, `HOST`, `CONNECT_URL`, `FINGERPRINT`, `RESOLVE`. With `--servercert`, `FINGERPRINT` is the `pin-sha256:` pin. The ocserv cookie was 238 bytes. Prompts and messages go to stderr / the terminal, never to stdout (checked through a pty with password + TOTP). |
| `--authenticate` failures | all exit 1; only stderr differs: unknown certificate (prints the `--servercert pin-sha256:…` to use), wrong pin (`None of the 1 fingerprint(s) specified via --servercert match`), wrong password (`Login failed.`, then `User input required in non-interactive mode`), wrong OTP (`401 Authentication failed`), unreachable (`Failed to open HTTPS connection`). |
| `--cookie-on-stdin` | reads one line from stdin. The cookie is not in `/proc/<pid>/cmdline` and not in the hook's environment. |
| `--script` | run through `/bin/sh -c`, so `vpncelld oc-hook <profile>` gets its arguments. The script inherits openconnect's whole environment (a terminal's `DISPLAY`, `SUDO_*` … appear), so the hook reads only the variables it knows. |
| Hook `reason` values | `pre-init` (no tun yet), `connect` (tun exists in openconnect's namespace, down, no address), `attempt-reconnect` (once per attempt), `reconnect` (same tun, wherever it is now), `disconnect` (every orderly exit). |
| Hook variables (ocserv) | `TUNDEV`, `VPNGATEWAY`, `VPNPID`, `INTERNAL_IP4_ADDRESS`/`_NETMASK`/`_NETMASKLEN`/`_NETADDR`/`_MTU`, `INTERNAL_IP4_DNS` (**holds the IPv6 DNS server too**: `10.99.0.53 fd99::53`), `INTERNAL_IP6_ADDRESS`, `INTERNAL_IP6_NETMASK` (`addr/len`), `CISCO_DEF_DOMAIN` (space-separated list), `CISCO_SPLIT_DNS`, `CISCO_SPLIT_INC`/`_EXC` with `_n_ADDR`/`_MASK`/`_MASKLEN`, `CISCO_IPV6_SPLIT_INC_n_ADDR`/`_MASKLEN`, and the raw `X-CSTP-*` headers, among them `X-CSTP-Session-Timeout-Remaining` (seconds until the login expires). **Correction (OC5, 2026-12-06):** the spike's script ran without a shell, so it saw variables named like the headers. `vpncelld oc-hook <profile>` has a space in it, so openconnect runs it through `/bin/sh -c`, and dash drops variables whose names contain `-`. The headers are also in `CISCO_CSTP_OPTIONS` (one `Name=value` per line; a valid name), which is what the hook reads. The variables are the same on `reconnect`. |
| Tun moved into the profile namespace | IPv4 and IPv6 traffic flows, also with openconnect's vhost-net acceleration (`Using vhost-net for tun acceleration`). Without `/dev/vhost-net` it logs `Failed to open /dev/vhost-net` and uses plain tun. |
| `SIGUSR2` | `attempt-reconnect`, then `reconnect`; same process, same cookie; the tun stays in the profile namespace with its addresses. |
| Outage (gateway rejects TCP) | one `attempt-reconnect` per try until `--reconnect-timeout`, then `CSTP reconnect failed`, `disconnect`, **exit 1**. With dropped packets one TCP connect can take longer than the timeout. During the outage the tun stays, so the namespace stays fail-closed. |
| `SIGHUP` | `disconnect`, exit 0, **cookie still valid** (a new openconnect connects with it). |
| `SIGTERM` (also `systemctl stop`) | sends BYE (`Aborted by caller`), `disconnect`, exit 0; the cookie is **logged off** (ocserv with `persistent-cookies = false`, its default; with `true` ocserv keeps it). |
| Cookie refused at start | `401 Cookie is not acceptable`, `Cookie was rejected by server; exiting.`, **exit 2**, no hook call at all. |
| Cookie refused on reconnect | `attempt-reconnect`, `disconnect`, **exit 2**; the tun is gone. |
| Server ends the session | `Session terminated by server`, `disconnect`, exit 1. |
| `SIGKILL` | no hook call; the tun disappears with the process; the cookie stays valid. |
| DTLS blocked (UDP 443 dropped) | TLS carries the traffic (`DTLS in progress`), but the `connect` call comes only after the DTLS attempt, about 8 s later. |
| Hook fails on `connect` (exit 1) | openconnect logs `Script … returned error 1` and **keeps running**, with the tun left in the host namespace, down and without an address. A `SIGHUP` to `VPNPID` from inside the hook makes it exit (0) cleanly, run `disconnect`, remove the tun and keep the cookie. |
| Hardened unit | openconnect plus the hook work as a transient service with the hardening listed in 4.5.3 (`CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN`, `NoNewPrivileges`, `ProtectSystem=strict`, `DevicePolicy=closed`, …). `systemctl stop` gives the SIGTERM behaviour above. |
| `X-CSTP-Session-Timeout` | with ocserv `session-timeout = 3600`, the hook sees `X-CSTP-Session-Timeout-Remaining=3600`, and openconnect logs `Session authentication will expire at …`. |
| `--external-browser` | present in 9.12 for AnyConnect `single-sign-on-v2`; openconnect listens on the **fixed local port 29786** for the browser's callback (`Accepted incoming external-browser connection on port 29786`). Not tried end to end: ocserv 1.3 has no SSO (OC6 builds ocserv ≥ 1.6). |

Not verified here: SSO end to end (OC6), client certificates (OC3), an IPv6
gateway address (OC4), other vendors (OC8), a real Cisco headend (OC9).

#### 4.5.2 Shape

```
user (host namespace)                       root (host namespace)                      profile namespace
vpncell login work                          vpncelld
  └ openconnect --authenticate  ── cookie ──▶ (memory only) ── on request ──┐
     (terminal prompts or the                                               │
      user's browser for SSO)               vpncell-openconnect@work.service│
                                              vpncelld oc-exec work ◀───────┘ pipe → stdin
                                                └ openconnect --cookie-on-stdin …  (child; stdout+stderr → oc-exec)
                                                     └ vpncelld oc-hook work ──── moves vpnoc<N> ──▶ vpnoc<N> + lo
```

- Interface `vpnoc<N>` (new prefix `brand.OcIfPrefix`; `N` is the
  profile index as for `vpnwg`/`vpntun`). openconnect creates it with
  `--interface vpnoc<N>`.
- **Login methods** (`[openconnect] login`, 10.1):
  - `password-file`: user name in the profile, password in a root-only file
    (OC2). No user interaction.
  - `certificate`: client certificate and key, root-only (OC3).
  - `interactive`: password + OTP typed by the user in a terminal
    (`vpncell login`, OC5).
  - `sso`: SAML/OIDC in the user's browser (`--external-browser`, OC6).
  A client certificate can be combined with any of them (some gateways ask
  for both).
- Two phases in every case: a login produces a cookie, then
  `openconnect --cookie-on-stdin` uses it. For `password-file` and
  `certificate` the unit does both phases itself; for `interactive` and
  `sso` the user does the first.

#### 4.5.3 The unit `vpncell-openconnect@<profile>.service`

```ini
[Unit]
Description=vpncell OpenConnect tunnel for profile %i
After=network-online.target
Wants=network-online.target
# Started and stopped by vpncelld; not part of vpncelld.service.
# No start limit: RestartSteps below slows retries down instead.
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/sbin/vpncelld oc-exec %i
Restart=on-failure
RestartSec=5s
RestartSteps=10             # 5 s, growing to 5 min between retries
RestartMaxDelaySec=5min
# 2: login needed (no cookie, or the gateway refused it)
# 3: login refused or not understood; 4: server certificate does not match;
# 5: profile error
RestartPreventExitStatus=2 3 4 5
KillMode=mixed              # SIGTERM to oc-exec only; it forwards it
KillSignal=SIGTERM          # logs the session off (see 4.5.7)
TimeoutStopSec=10s
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN
NoNewPrivileges=yes
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
DeviceAllow=/dev/vhost-net rw
ProtectSystem=strict
ReadWritePaths=/run/vpncell/profiles/%i
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UMask=0077
SyslogIdentifier=vpncell-openconnect@%i
```

- `CAP_SYS_ADMIN` is for `setns` in the hook (same as OpenVPN, §4.4).
- `Type=simple`: openconnect has no sd_notify; "connected" comes from the
  hook.
- `Restart=on-failure` covers a lost connection (exit 1) and a crash: the
  next start logs in again (`password-file`, `certificate`) or reuses the
  cookie the daemon holds (`interactive`, `sso`). Exit codes 2–5 are not
  retried: retrying a refused password could lock the user's account, and a
  certificate mismatch could be an impostor. Exit 1 is used **only** for
  failures classified as safe to retry (4.5.6); unknown output is never
  retried.
- `RestartSteps`/`RestartMaxDelaySec` (systemd ≥ 254; Ubuntu 26.04 has
  259) are a backstop: if a misclassified failure does loop, the retries
  slow down to one every 5 minutes instead of one every 5 s. There is no
  start limit, so a laptop that is offline for an hour still reconnects by
  itself.
- `/dev/vhost-net` is allowed because it works after the move (4.5.1).
  Dropping it costs only throughput.

**`vpncelld oc-exec <profile>`** (internal mode, the unit's main process
for the whole life of the tunnel; openconnect is its child):

1. Writes `oc-state.json` with phase `starting` (this clears a `failed`
   phase from an earlier run, 4.5.4). Reads and validates the profile file
   (exit 5 on error). Nothing from the
   import is passed through as a command line; the arguments are built from
   the validated fields:
   `--protocol P --servercert PIN… [--authgroup G] [--user U]
   [--certificate F --sslkey F] [--no-dtls] --reconnect-timeout S
   --interface vpnoc<N> --script "/usr/sbin/vpncelld oc-hook <profile>"
   --non-inter --cookie-on-stdin [--resolve H:IP] URL`.
2. Gets a cookie:
   - `password-file`, `certificate`: runs `openconnect --authenticate
     --non-inter --passwd-on-stdin …` as a child (the password goes in on a
     pipe), reads the five assignments from its stdout into memory and
     copies its stderr to the journal (with `--authenticate` all messages
     go to stderr, 4.5.1). `CONNECT_URL` and `RESOLVE` get the same checks
     as an interactive login (4.5.8 step 5): `https`, host is the
     gateway's host or in `allowed_hosts`, `RESOLVE` names that host and
     an IP literal; otherwise exit 3 with a message that names the host.
     On failure it exits with the code
     from the login classification in 4.5.6. The default is 3 (not
     retried): only a failure positively classified as a transport error
     before the server answered gives 1. `--authenticate` exits 1 for
     everything (4.5.1) and its stderr partly comes from the server's
     forms, so an unknown message must never lead to a retry with the
     password.
   - `interactive`, `sso`: asks the daemon over the control socket
     (`tunnel_secret`, §11). No cookie held → exit 2 (login needed).
3. Creates a pipe, writes `cookie + "\n"`, closes the write end and starts
   openconnect as a child with the read end as fd 0 and its stdout and
   stderr on two more pipes; then it clears its own copy of the cookie.
   Both streams matter: outside `--authenticate`, openconnect writes
   info-level messages to stdout and only errors to stderr (seen on this
   host: `POST …` and `Failed to connect to …: Connection refused` on
   stdout, `Failed to open HTTPS connection` on stderr). The cookie never
   appears in argv, the environment, the journal or a file (4.5.1: not in
   the cmdline or the hook's environment). The pipe buffer (64 KiB) holds
   it, so the write cannot block.
4. Supervises the child:
   - copies each stdout and stderr line to the journal and classifies it
     (4.5.6, tunnel phase);
   - forwards `SIGTERM`, `SIGHUP` and `SIGUSR2` to it (`KillMode=mixed`
     sends systemd's `SIGTERM` to oc-exec only, so openconnect gets exactly
     one, and `KillUnit` with `main` reaches it through oc-exec);
   - when it exits, exits with the mapped code: a server certificate
     mismatch → 4 (openconnect itself exits 1, which would be retried with
     the held cookie against a possible impostor); exit 2 → 2 for
     `interactive`/`sso`; for `password-file`/`certificate`, exit 2 after
     the tunnel was connected in this run (`connected_at` set in
     `oc-state.json` since `starting`; the session expired) → 1, so the next start
     logs in again, and exit 2 for a cookie the unit has just obtained → 3;
     killed by a signal (crash, `kill -9`) → 1; everything else →
     openconnect's own code (0 or 1, see 4.5.6).
   If oc-exec itself dies, systemd stops the rest of the unit (openconnect
   with it) and restarts it; the tun disappears with openconnect, as after
   a crash (4.5.7).

#### 4.5.4 The hook `vpncelld oc-hook <profile>`

Runs as root in the host namespace, called by openconnect with the
vpnc-script environment. Like `ovpn-hook` it does its work with netlink
itself, so reconnects work while the daemon restarts, and then notifies the
daemon on a best-effort basis. It never touches the host's routes, rules,
firewall or DNS, and it never runs vpnc-script.

| `reason` | What the hook does |
|---|---|
| `pre-init` | nothing (no tun yet) |
| `connect` | Check `TUNDEV` against `^vpnoc[0-9]{1,4}$`. Delete a stale link with that name in the profile namespace (left by a killed openconnect only if its fd is still open somewhere; normally none). Move the tun into the namespace, then inside it: addresses (`INTERNAL_IP4_ADDRESS/32`, `INTERNAL_IP6_NETMASK` or `INTERNAL_IP6_ADDRESS/128`), MTU (`INTERNAL_IP4_MTU`), link up, the profile's routes (`routing.routes`, as for OpenVPN; the server's split routes are only reported). Write `pushed.json` and `oc-state.json` (below), then the DNS files. |
| `attempt-reconnect` | record `reconnecting` in `oc-state.json` (status `connecting`); the tun stays. |
| `reconnect` | re-apply addresses, MTU and routes inside the namespace (idempotent; the tun is already there), record `connected`. |
| `disconnect` | record `disconnected`, **unless the phase is `failed`**: a failed phase and its `error` stay as they are. The tun goes away with the process. |

- **Failure:** if moving or configuring fails, the hook records phase
  `failed` with `error: "hook: <error>"`, then sends `SIGHUP` to `VPNPID`
  (openconnect itself, not oc-exec) and exits 1. openconnect ignores the
  script's exit status (4.5.1), so without the signal it would keep a
  session open with an unconfigured tun in the host namespace. `SIGHUP`
  keeps the cookie and makes openconnect exit 0, so systemd does not
  restart it. openconnect then calls the hook with `disconnect`, which
  leaves the failed phase alone (table above), so the unit is inactive
  with exit 0 *and* phase `failed`: the daemon shows `failed: hook: …`
  (4.5.5), not `down`, and does not retry by itself (a hook failure is a
  bug or a missing namespace). The failed phase is cleared only by the
  next start (`oc-exec` writes `starting`) or by `vpncell down`.
- **Input checks.** Every variable comes from the gateway, so the hook
  parses it as `ovpn-hook` does (`internal/backend/openvpn/hook.go`)
  before it changes anything:
  - addresses, netmasks, DNS servers and split routes with `netip`
    (`ParseAddr`, `ParsePrefix`); a prefix length must fit the family;
  - search and split-DNS domains with `profile.ValidDomain`;
  - MTU (`INTERNAL_IP4_MTU`) a number from 576 to 9000, and at least 1280
    when an IPv6 address is configured;
  - at most 1024 split routes (or split DNS domains) per list, 8 DNS
    servers and 8 search domains. The long limit is for the lists the
    hook only reports: gateways push hundreds of routes, and a connection
    must not fail for routes it never applies;
  - `X-CSTP-Session-Timeout-Remaining` a decimal number, `0` or `none`;
  - no newline or other control character in any value it uses.
  An invalid value fails the hook (phase `failed`, `error: "hook: <name>:
  invalid"`, `SIGHUP` as above). The hook never applies part of a
  configuration: it checks everything first, then moves and configures
  the tun. This matters most for the OC8 protocols, whose settings come
  from XML or JSON and can hold any character. Values are only written
  through netlink and JSON; nothing passes through a shell.
- **Full tunnel per family** (OC3 review): like vpnc-script, each family
  decides for itself. IPv4 is tunneled in full when the gateway pushed an
  IPv4 address and no IPv4 split include route (or one that is a /0);
  IPv6 likewise with `CISCO_IPV6_SPLIT_INC`. `pushed.json` records both
  (`redirect_gateway`, `redirect_gateway6`); status counts `0.0.0.0/0` and
  `::/0` only for a family with an address, and drops split routes of a
  family without one (vpncell installs none).
- **Pushed DNS:** `INTERNAL_IP4_DNS` (both families; 4.5.1) plus
  `INTERNAL_IP6_DNS` if present; search domains from `CISCO_DEF_DOMAIN`
  (split on spaces). `CISCO_SPLIT_DNS` lists domains the gateway wants
  resolved through the tunnel; vpncell sends all of the profile's DNS
  through the tunnel anyway, so it is only reported. `dns.use_pushed`
  defaults to true for OpenConnect, as for OpenVPN.
- **Routes for status** (#15): `CISCO_SPLIT_INC_*` and
  `CISCO_IPV6_SPLIT_INC_*` (none means the gateway tunnels everything),
  `CISCO_SPLIT_EXC_*` as "excluded". Advisory, like OpenVPN's pushed routes.
- **`oc-state.json`** (`/run/vpncell/profiles/<p>/`, mode 0600 from the
  unit's `UMask=0077`; the daemon reads it as root; no secrets): `{phase, error, at, connected_at, login_expires}`. `phase` is
  `starting` (written by oc-exec), `connected`, `reconnecting`,
  `disconnected` or `failed`; `error` is set only with `failed`;
  `login_expires` = now + `X-CSTP-Session-Timeout-Remaining` (absent when
  the gateway sends 0 or `none`).
- **Process context:** the hook is a child of openconnect inside the unit,
  so it has the unit's hardening. It may write only to
  `/run/vpncell/profiles/<p>/` (`ReadWritePaths`); connecting to the
  control socket works on a read-only mount.

#### 4.5.5 Status

- **State** from the unit (D-Bus `ActiveState`, `SubState`,
  `ExecMainStatus`) and `oc-state.json`, checked in this order:
  1. `ActiveState` `active` or `activating` (also `deactivating`):
     - `failed: hook: …`: phase `failed` (the hook has sent `SIGHUP` and
       the unit is stopping, 4.5.4);
     - `up`: phase `connected` and the tun present in the namespace. This
       holds whether or not the daemon holds a cookie: after a daemon
       restart the daemon's copy is gone (4.5.7) but openconnect still has
       its own, and the tunnel works;
     - `connecting`: anything else: phase `starting`, `reconnecting` or
       `disconnected`, or no `connect` yet (up to about 10 s with DTLS
       blocked, 4.5.1); also while an automatic login (`password-file`,
       `certificate`) logs in again, and while systemd waits to restart
       the unit after exit 1 (`activating` with `SubState` `auto-restart`;
       systemd reports that wait as `activating`, not as inactive);
  2. unit inactive or failed:
     - `failed: hook: …`: phase `failed` (this wins over the exit code,
       which is 0);
     - `login-needed` (new state, §11), only for `interactive`/`sso`:
       the unit exited with 2, or `vpncell up` found no cookie held
       (4.5.7). Checked before the next rule: exit 2 also leaves the unit
       in systemd's `failed` state (`RestartPreventExitStatus`);
     - `failed: <reason>`: exit 3, 4 or 5 (reason from 4.5.6), or any
       other exit that left the unit in systemd's `failed` state;
     - `down`: anything else, e.g. after `vpncell down`.
- **`login_expires`** does not change the state by itself (the unit is
  the authority while it runs; the gateway ends an expired session and
  openconnect exits). For `interactive`/`sso` the daemon forgets its
  cookie once `login_expires` has passed, so the next start goes straight
  to `login-needed` instead of trying a dead cookie. For
  `password-file`/`certificate` it is only shown; the unit logs in again
  by itself. `login_command` (§11) is set only for `interactive`/`sso`.
- **Bytes** from the tun's netlink statistics inside the namespace.
- **Reason** (#14 style): from the exit code and the last openconnect
  lines in the unit's journal, classified as in 4.5.6. (Since the review
  of OC2: oc-exec classifies the lines it copies, logs `oc-exec: result
  reason=R exit=N` and records the reason in `oc-state.json` (4.5.7);
  the daemon reads it from there.) `LogHint`:
  `journalctl -u vpncell-openconnect@<p>`.
- **Login expiry** in `vpncell status`: "login expires in 7 h 12 min" from
  `login_expires`.

#### 4.5.6 Failure reasons

openconnect has no management interface, so reasons come from exit codes
plus output lines (stderr with `--authenticate`; stdout and stderr in the
tunnel phase, 4.5.3), classified by oc-exec in both phases (it is the parent
of openconnect in each, 4.5.3). The lines are not a stable API: OC3 pins
them in tests against the lab server. Unknown output never makes a
failure retryable: in the login phase it gives `login-failed` (exit 3,
not retried); in the tunnel phase it keeps openconnect's exit code, which
uses a cookie and so cannot lock an account.

| Reason | Source (verified in 4.5.1) | Phase | Unit exit | Retried |
|---|---|---|---|---|
| `server-cert` | `None of the … fingerprint(s) specified via --servercert match` | both (also on a reconnect) | 4 | no |
| `auth-failure` | `Login failed.`, `401 Authentication failed`; Fortinet (OC8): `Invalid credentials; try again.` | login | 3 | no |
| `login-failed` | any other login failure, including `User input required in non-interactive mode` after a form vpncell did not expect (password change, extra OTP field, banner) | login | 3 | no |
| `login-needed` | `Cookie was rejected by server`, or no cookie (`interactive`/`sso`) | tunnel | 2 | no |
| `cookie-rejected` | a cookie the unit has just obtained is refused (`password-file`/`certificate`) | tunnel | 3 | no |
| `unreachable` | `Failed to open HTTPS connection`, connection refused, timeout, name not resolved, `SSL connection failure` — and **only if** no TLS session with the gateway was established in this attempt: `Connected to HTTPS on` (printed once the handshake is done) is the line that shows the server answered; `Server certificate verify failed` is not (openconnect prints it for every gateway without a system-trusted certificate, and the handshake can still fail after it) | login | 1 | yes |
| `unreachable` | the same lines | tunnel | 1 | yes |

A gateway that refuses the **client certificate** ends the TLS handshake,
and openconnect prints the same lines as for a dropped connection
(`SSL connection failure: The TLS connection was non-properly
terminated.`; measured against ocserv 1.3 with a certificate from another
CA). That is retried too: no password is sent while TLS fails, so the
retry cannot lock an account. For a profile with a client certificate,
status says "the gateway could not be reached, or it refused the client
certificate" (OC3 review, 2026-12-05).
| `server-ended` | `Session terminated by server` | tunnel | 1 | yes (password and certificate logins log in again; for `interactive`/`sso` a stale cookie then gives `login-needed`) |
| `expired` | `Cookie was rejected by server` after the tunnel was connected (`password-file`/`certificate`) | tunnel | 1 | yes (logs in again) |
| `lost` | `CSTP reconnect failed` after `--reconnect-timeout` | tunnel | 1 | yes |
| `hook` | phase `failed` in `oc-state.json` | tunnel | 0 | no |

#### 4.5.7 Lifecycle

- **Up:** write nothing secret; for `interactive`/`sso` without a cookie,
  go straight to `login-needed` without starting the unit. Otherwise
  reset-failed and start the unit, then wait (bounded, as for OpenVPN) for
  phase `connected`.
- **Down:** stop the unit and remove `oc-state.json` (this also clears a
  `failed` phase). `SIGTERM` logs the session off at the gateway
  (4.5.1), and the daemon forgets the cookie, so an `interactive`/`sso`
  profile needs a new login after `down`. This is deliberate: `down` means
  the session is over. (`SIGHUP` would keep the gateway session; a
  "pause" that uses it was considered and not chosen, 4.5.11.)
- **Failures that are not retried** (OC2, 2026-11-30): a hook failure,
  exit 2–5 and any other failure that left the unit in systemd's `failed`
  state are *terminal* (`backend.Status.Terminal`): the supervisor does
  not start the unit again, and `Adopt` adopts the stopped unit after a
  daemon restart instead of bringing the profile up again (that would
  send a refused password again). `vpncell up` starts it again; `vpncell
  down` clears it. An active, running unit whose hook reported
  `connected` but whose tun is gone (deleted) is not adopted: the
  supervisor restarts the unit (fail closed meanwhile: no tun, no route);
  while systemd waits to restart the unit (`auto-restart`) it is
  `connecting`, not restarted by the daemon.
- **Review of OC2** (2026-11-30): systemd's `failed` state alone is not
  enough to keep a refused login from being retried (`systemctl
  reset-failed` clears it). oc-exec therefore records how each run ended
  in `oc-state.json`: `reason` and `exit` (4.5.6), with phase `failed` for
  exit 2–5 (`reason` `hook` is the hook's failure) and `disconnected`
  otherwise; the daemon reads the reason from there, so status needs no
  journal. A stop (`SIGTERM`) is never recorded as a failure. If systemd
  cannot be asked, `Adopt` adopts and never starts the unit again. A pin
  mismatch stays `server-cert` even when reconnect failures follow it;
  unknown openconnect exit codes in the tunnel phase are retried (exit 1:
  only the cookie is used). `SSL negotiation with` alone does not show
  that the server answered: a connection dropped before TLS completes is
  `unreachable` and retried. The hook also checks that `TUNDEV` is the
  profile's own interface.
- **Daemon restart:** the unit is not part of `vpncelld.service`, so the
  tunnel keeps running; `Adopt` finds the active unit and reads
  `oc-state.json`, and the profile shows `up` (4.5.5: an active unit with
  phase `connected` is `up` with or without a held cookie). openconnect
  keeps the cookie in its own memory, so its
  reconnects keep working. The daemon's copy is lost, so if openconnect
  itself later exits with 1 (outage longer than `reconnect_timeout`) an
  `interactive`/`sso` profile goes to `login-needed` instead of
  reconnecting. Keeping the cookie across daemon restarts is an open
  question (a `memfd` in the daemon's fd store, never on disk).
- **openconnect crash or `kill -9`:** the tun disappears (4.5.1), oc-exec
  exits 1, systemd restarts the unit, and the hook moves the new tun. The
  cookie is still valid, so a held cookie works.
- **Host network change or resume:** `OnHostNetworkChange` sends `SIGUSR2`
  to the unit's main process (`KillUnit` with `main`), which is oc-exec; it
  forwards the signal to openconnect (4.5.3). Only while the phase is
  `connected` (same rule as OpenVPN, §12 item 37). Verified with
  openconnect signalled directly: same process, same tun, same addresses.
- **First start after boot / uninstall** (§13): also remove
  `vpncell-openconnect@*` units and host-namespace `vpnoc*` links. The
  NetworkManager drop-in adds `interface-name:vpnoc*` to
  `unmanaged-devices`.

#### 4.5.8 Interactive login (OC5, OC6)

*Built in OC5 (2026-12-05), `login = "interactive"`; `sso` is OC6. The daemon
side is `internal/daemon/oclogin.go`; `oc-exec` fetches the cookie with
`tunnel_secret` (`cmd/vpncelld/ochook.go`); the CLI side is
`cmd/vpncell/login.go` and `internal/ocauth/run.go`. A `cert` setting is
refused with these logins (the login runs as the user, the key is
root-only). The first version of `tunnel_secret` treats any request from
the unit's cgroup (`vpncell-openconnect@<profile>.service`, under
`/system.slice`, checked like `current`) as the unit. Review changes
(2026-12-06): a login may not ask the tunnel to connect to a URL with a
query or fragment, to another port on the gateway's own host, or to a host
name pointed at a loopback, link-local, multicast or unspecified address;
login requests that fit the profile are rate limited per user (20 a
minute: each reaches the gateway); `oc-exec` checks the held login against
the profile again (it may have been edited since) and treats a denied
`tunnel_secret` as a setup error (exit 5), not "login needed"; an expired
login only drops the daemon's cookie (a running unit keeps its tunnel; the
next start finds no cookie: `login-needed`, reason `expired`); a login
given right after the unit failed starts the unit instead of being adopted
away; `vpncell login` and `up` exit non-zero when the profile does not come
up.*

`vpncell login <profile>` (and `vpncell up`, or `vpncell shell` /
`vpncell run` on an `on-use` profile, when the state is `login-needed` and
stdin is a terminal):

1. The CLI sends `login {profile}`. The daemon checks that the caller may
   use the profile (the `exec` rule) and that no login is in use (below),
   and replies with the login parameters from the profile: gateway URL,
   protocol, server pins, user group, user name, method. The user never
   chooses the gateway.
2. The CLI refuses to run inside a profile namespace (`current` says so):
   the login must take the same network path as the tunnel, the host's.
3. The CLI runs, as the calling user in the host namespace,
   `openconnect --authenticate --protocol P --servercert PIN… [--authgroup
   G] [--user U] URL` with stdin and stderr on the terminal and stdout on
   a pipe (4.5.1: only the five assignments arrive there). For `sso` it
   adds `--external-browser /usr/bin/xdg-open`, so the login page opens in
   the user's default browser (a Firefox default tab connects directly, as
   the gateway's identity provider must be reached through the host
   network). Embedded-browser SSO is not supported.
4. The CLI parses `COOKIE`, `CONNECT_URL`, `FINGERPRINT`, `RESOLVE` and
   sends `login {profile, cookie, connect_url, fingerprint, resolve}`. It
   keeps the cookie only in memory and prints nothing of it.
5. The daemon checks: no login is in use (below, checked again here);
   `fingerprint` is one of the profile's pins; `connect_url` is `https`
   and its host is the gateway's host or one of the profile's
   `allowed_hosts` (any port); `resolve` is `<connect_url host>:<IP
   literal>`; the cookie is printable ASCII (0x20–0x7e: AnyConnect cookies
   contain spaces and `;`) without a newline or other control character, at
   most 4 KiB (changed 2026-11-30: the first version refused spaces, which
   refused every ocserv cookie). It keeps the cookie in memory only (in the redacting secret
   type of §13) together with the uid that logged in, forgets it on
   `down`, on exit 2, when `login_expires` has passed (4.5.5) and on
   `remove`, and starts the unit, which fetches it (4.5.3).
6. The profile is `up` when the hook reports `connected`; the CLI waits
   like `vpncell up`.

- **A login in use is never replaced.** Both `login` requests are refused
  with `already_up` while the daemon holds a cookie or the unit is active.
  The daemon forgets its cookie on `down`, exit 2, expiry and `remove`, so
  a login is accepted in `login-needed` and `down` (after a hook failure:
  after `vpncell down`). Otherwise any user
  allowed to use a shared profile could break the others' sessions, or
  move all of its traffic to their own gateway account. To log in as
  someone else, a user first runs `vpncell down` (which, as always, refuses
  while other sessions exist unless `--force`/`--kill` is given). Two users
  who log in at the same time from `login-needed`: the first `login
  {…cookie}` wins; the second gets `already_up` and the CLI drops its
  cookie, which expires at the gateway. `status` shows who logged in
  (`login_user`), so the users of a shared profile can see whose gateway
  account the traffic uses.
- **Redirected logins.** Cisco ASA/FTD load balancing sends the client to
  another cluster member, and GlobalProtect goes from a portal to a
  gateway; then `CONNECT_URL` and `RESOLVE` name a host other than the
  profile's gateway. Such hosts are accepted only if they are listed in
  the profile's `allowed_hosts` (`--allow-host`, 10.2), for every login
  method: the daemon checks them for `interactive`/`sso` (step 5),
  `oc-exec` for `password-file`/`certificate` (4.5.3 step 2). The
  certificate of every host openconnect connects to must match one of the
  profile's pins. **Not verified:** that openconnect checks the
  `--servercert` list again after a redirect to another host. ocserv does
  not redirect, so 4.5.1 could not test it. It is the real protection
  here: `allowed_hosts` is checked only after `--authenticate` has
  finished, so the password has already gone to the redirected host. OC5
  tests it with an HTTP 302 from the lab gateway to a second host (once
  with a pinned key, once with another key) before redirects are
  supported. A redirect to a host that is not listed fails the login
  with a message that names the host, so an admin can add it (and its pin,
  if it uses another key). Decided in 4.5.11 item 7; OC8 tests the
  GlobalProtect portal → gateway step and OC9 a load-balanced ASA.

- **SSO port 29786** (measured in OC6, openconnect 9.12): openconnect
  listens on this fixed local port for the browser's callback (4.5.1) on
  **`[::1]` only** (IPv6 loopback, backlog 1; nothing on `127.0.0.1`).
  Only one SSO login can run at a time on the host: a second one, or any
  local process that holds the port, makes it fail at once with `Failed to
  listen on local port 29786: Address already in use`. A login whose
  browser was closed keeps the port until it is interrupted (Ctrl-C).
  What a local process that listens on `127.0.0.1:29786` (a browser may try
  that address for `localhost`) could receive is not the session: ocserv
  encrypts the token to the client's own ephemeral key (its OIDC
  documentation), so it can only make a login fail.
- **The flow** (OC6, ocserv 1.6.0 `auth = "oidc[...,mode=browser]"`, Dex):
  the CLI runs `openconnect --authenticate --external-browser CMD`;
  openconnect asks ocserv for the login (the `single-sign-on-v2` form),
  runs `CMD <authorization URL>` as the user, and listens on the port;
  the browser logs in at the provider, which redirects to ocserv's
  `/sso/callback`; ocserv exchanges the code (PKCE) and validates the ID
  token; the browser is redirected to openconnect's port, which sends it on
  to ocserv's final page; openconnect gets the token and prints the five
  assignments of 4.5.1, the cookie among them. From there the daemon and
  the unit behave as for a typed login (4.5.8 steps 4–6). `CMD` is
  `$VPNCELL_BROWSER` or `/usr/bin/xdg-open`; the tests use a script that
  fills in Dex's form. openconnect runs it with `posix_spawn` (no shell, no
  `PATH` search, no word splitting), so the CLI resolves a bare name on
  `PATH` and makes a relative path absolute, and a value that is not an
  executable file falls back to `xdg-open` **with a warning** (a silent
  fallback would open a browser the user did not choose). The command runs
  as the calling user; it is never sent to the daemon. The login is bounded
  (`ocauth.LoginTimeout`, 10 minutes, ocserv's own limit) and ends openconnect
  when the CLI is cancelled, gets SIGTERM or SIGHUP, or dies (Linux
  `Pdeathsig`), so an abandoned login does not keep the callback port.
  **Known limit:** the URL comes from the (pinned) gateway and goes to the
  browser unfiltered; a gateway that sent an option-like string could pass
  an option to the browser. A wrapper that checks for `http(s)://` and ends
  option parsing before the URL is a possible hardening (not built).
  Embedded-browser flows (a client without `--external-browser`) are not
  supported. ocserv asks for scope `openid` only, so the claim it uses for
  the user name must be one that is always in the token (`sub` in the lab).
- **Lab note (OC6):** ocserv 1.6.0 refuses an ID token whose header has no
  `"typ": "JWT"`; Dex 2.45.1 signs without it, so the lab's Dex is built
  with that one line changed (`test/scripts/lab-setup.sh`). Keycloak, the
  provider of OC9, sends `typ: JWT`.
- Without a terminal (Firefox brings up an `on-use` profile), nothing can
  prompt: the profile stays `login-needed` and the popup shows
  `vpncell login <profile>` (OC7). A login button in the popup is a
  separate design question.

#### 4.5.9 Where the code lives

Portable packages (#68) stay portable; CI's `cross-compile` list gets the
new portable package.

| Package | What | Platform |
|---|---|---|
| `internal/profile` | `[openconnect]` section and its validation | portable |
| `internal/importer` | `openconnect.go`: URL, pin, user group and file checks; report (pure functions, fuzzed) | portable |
| `internal/control` | `login` request and reply, `tunnel_secret` (types only), `login-needed` state | portable |
| `internal/backend` | `StateLoginNeeded`, `Status.LoginExpires` | portable |
| `internal/ocauth` (new) | runs `openconnect --authenticate` as the user and parses its stdout; used by the CLI | portable (openconnect exists for macOS and Windows too; #69 decides whether it is used there) |
| `internal/client`, `cmd/vpncell` | `vpncell login`, `up` on `login-needed` | portable |
| `internal/backend/openconnect` (new) | backend, `oc-exec`, `oc-hook`, status, output classification | Linux only (netns, netlink, systemd D-Bus) |
| `internal/daemon` | cookie store, `login` and `tunnel_secret` handling, events | Linux only |
| `packaging/systemd/vpncell-openconnect@.service` | the unit | Linux only |
| `internal/brand` | `OpenConnectUnit`, `OcIfPrefix = "vpnoc"` | portable |

#### 4.5.10 Layers

| Layer | Ships | Tests |
|---|---|---|
| OC1 #82 | ocserv 1.3 lab server in a lab namespace (password file, IPv4, full tunnel, pushed DNS), certificate and pin generated at runtime | harness self-test: `--authenticate` succeeds with the test password and fails with a wrong one |
| OC2 #83 | `backend = "openconnect"`, `protocol = "anyconnect"`, `login = "password-file"`; import; the unit, `oc-exec`, `oc-hook` (`connect`, `disconnect`, failure SIGHUP); IPv4 address, default route, MTU, pushed DNS; status up/connecting/failed; `down` | shell and SOCKS reach the lab responder; a hook failure on `connect` (profile namespace missing) shows `failed: hook: …`, not `down`, and is not retried; DNS from the pushed server; fail closed when the tun is deleted; leak capture: only TCP/UDP 443 to the gateway; host routes, rules, nftables unchanged before, during, after; the password never in `ps`, the journal or `/run/vpncell` |
| OC3 #84 | IPv6 (`INTERNAL_IP6_*`), split include/exclude in `status`, search domains, `login = "certificate"` (PEM, PKCS#12; encrypted keys rejected), failure reasons of 4.5.6 with exit codes 3/4, byte counts | one lab variant per feature; each failure shows its reason; the output lines of 4.5.6 pinned, with the stream each one uses; a login form vpncell does not expect (ocserv asking for a second factor on a `password-file` profile) gives `login-failed` with exit 3 and exactly one login attempt in ocserv's log; only the transport failures (gateway down, dropped, unresolvable) are retried |
| OC4 #85 | `reconnect` and `attempt-reconnect`, DTLS and TLS-only fallback, `Adopt`, `SIGUSR2` forwarded by oc-exec, restart after a crash, the restart backoff; second ocserv; ocserv on `free-vm` | the gateway's key changes while connected: the reconnect fails with `server-cert`, exit 4, not retried; overlap with WireGuard and OpenVPN on `10.99.0.0/24`; `kill -9` of openconnect and of `vpncelld` during traffic; UDP 443 blocked; real IPv6 path to `free-vm`; leak capture on `ens18` |
| OC5 #86 | `login = "interactive"`, `vpncell login`, the `login` request, `tunnel_secret`, state `login-needed` and its event, `login_expires`, `login_user`, `allowed_hosts` (`--allow-host`); ocserv with password + TOTP | TOTP from `oathtool`; unit tests: a `connect_url` or `resolve` on a host that is neither the gateway nor in `allowed_hosts` is refused, by the daemon (`interactive`) and by `oc-exec` (`password-file`); redirect test: an HTTP 302 from the lab gateway to a second host makes `--authenticate` fail when that host's key is not pinned (proves the pins are checked after a redirect), and succeeds only when the host is pinned and in `allowed_hosts`; cookie never in `ps`, the journal or `/run/vpncell` (grep for it); short ocserv `session-timeout` and a refused cookie lead to `login-needed`; a user not allowed for the profile cannot log in; a second user's `login` while the first's is in use gets `already_up` and the first's sessions keep working; after a `vpncelld` restart the adopted tunnel shows `up`, not `login-needed`; a `password-file` profile past `login_expires` logs in again and never shows `login-needed`; `down` logs the session off |
| OC6 #87 | `login = "sso"` with `--external-browser`; ocserv ≥ 1.6 from a pinned tarball, Dex | a scripted browser fills in Dex's form; an expired session gives `login-needed`; the port-29786 check of 4.5.8 |
| OC7 #88 | popup and badge for `login-needed` with the command; `import --from-nm` for NetworkManager-openconnect | extension unit tests; golden test with a sanitized `vpn.data` |
| OC8 #89 | `protocol = gp, pulse, nc, f5, fortinet, array` (the importer, the profile, `oc-exec`, the login, the hook); `sso` stays AnyConnect-only; see 4.5.12 | login phase against OpenConnect's fake servers (GlobalProtect, F5, Fortinet, Juniper `nc`), including GlobalProtect's portal → gateway step with the gateway in `allowed_hosts` (and refused without it); README says which vendors are tested end to end (AnyConnect only), which only through the login phase and which not at all (Pulse, Array) |
| OC9 #90 | interop checks (Keycloak, ASAv if obtainable, a volunteer's real ASA/FTD, a load-balanced ASA/FTD that redirects the login), release notes | manual checklist |

Before OC7, clients that do not know `login-needed` show it like a failure:
the popup's state pill is red and the badge shows `!` (fail closed). Since
OC7 the extension knows it (9.2).

#### 4.5.11 Decisions (approved by the user, 2026-11-29)

1. **Server certificate trust: pins only**, with trust on first use at
   import. No "trust the system CAs" option. A gateway with a new key
   needs a new pin.
2. **`down` logs the session off** (`SIGTERM`). `interactive`/`sso`
   profiles need a new login after every `down`. There is no `pause`.
3. **Cookie across daemon restarts: memory only.** After a daemon
   restart a running tunnel keeps working; a later openconnect restart
   needs a new login. No `memfd` in the fd store.
4. **`vpncell up`, `vpncell shell` and `vpncell run` prompt for the
   login** when the profile needs one and stdin is a terminal (`shell`
   and `run` bring up `on-use` profiles, §8.1). Otherwise they fail with
   `login-needed`.
5. **vhost-net is allowed** in the unit.
6. **A hook failure stops the tunnel** and is not retried.
7. **Redirected logins** (load-balanced ASA/FTD, GlobalProtect portal →
   gateway): an explicit `allowed_hosts` list in the profile
   (`--allow-host`), checked for every login method (by the daemon for
   `interactive`/`sso`, by `oc-exec` for `password-file`/`certificate`),
   with every host's certificate checked against the pins. That
   openconnect checks the pins again after a redirect is not verified
   yet; OC5 tests it (4.5.8).
8. **Package:** vpncell has `Recommends: openconnect` (decided
   2026-11-29). apt installs it by default; WireGuard- and OpenVPN-only
   users can leave it out. openconnect ships no services, so it never
   starts anything on the host. When the binary is missing, import and
   `up` of an `openconnect` profile fail with a clear error that says to
   install it. OC2 (#83) adds the line.

#### 4.5.12 Other vendors (OC8, built 2026-12-06)

`protocol` takes openconnect's own names: `anyconnect` (default), `gp`,
`pulse`, `nc`, `f5`, `fortinet`, `array` (`profile.Protocols`). The command
lines, the unit, `oc-exec`, the cookie handoff and the checks of 4.5.3 and
4.5.8 are the same for every protocol; the name goes to `--protocol=` only
after validation. What the protocols change, and how each case is handled:

- **Logins.** `--user`, `--authgroup` (`usergroup`: gateway name for
  GlobalProtect, realm for Juniper, Pulse and Fortinet, domain for F5) and
  `--passwd-on-stdin` work the same; GlobalProtect's two steps (portal,
  then gateway) reuse the one password. The five assignments are the same;
  the cookie has another shape (GlobalProtect: `authcookie=…&portal=…&user=…`,
  F5: `MRHSession=…; F5_ST=…`, Fortinet `SVPNCOOKIE=…`, Juniper `DSID=…`),
  all printable ASCII well under 4 KiB, so the checks of 4.5.8 step 5 need no
  change.
- **Portal → gateway.** GlobalProtect's portal names the gateway as
  `host:port`; after the login `CONNECT_URL` and `RESOLVE` name that host.
  It is accepted only if it is the profile's gateway host or in
  `allowed_hosts` (any port for a listed host), and its certificate must
  match a pin: openconnect checks the `--servercert` list on every
  connection (tested in OC5 with a redirect; in OC8 the portal and the
  gateway of the fake server use one key, and the daemon's own check of
  `FINGERPRINT` against the pins is a unit test). Without `allowed_hosts` the login fails with the message that names
  the host (exit 3, the cookie never used).
- **`login = "sso"` is AnyConnect only.** vpncell's SSO is openconnect's
  `--external-browser`, which only AnyConnect's single-sign-on-v2 uses.
  openconnect 9.12's GlobalProtect SAML ignores it (it prints the SAML URL
  and expects the cookie back as a form field; verified against the fake
  GlobalProtect server). `import` and the profile parser refuse `sso` with
  the other protocols, saying to use `interactive`. Lifting this needs a
  design for those flows.
- **Failure reasons (4.5.6).** The login lines are mostly shared:
  `fingerprint(s) specified via --servercert match`, `Failed to open HTTPS
  connection`, `Cookie was rejected by server`. A refused password is
  `Invalid credentials; try again.` for Fortinet (seen against the fake) and
  is now `auth-failure`; GlobalProtect answers HTTP 512 and prompts again,
  which is not known to mean "refused", so it stays `login-failed`; every
  unknown output stays a never-retried `login-failed`. A second factor on
  a `password-file` profile is `login-failed` with one attempt for GlobalProtect
  and Fortinet (tested).
- **The hook environment (4.5.4).** openconnect sets the same vpnc-script
  variables for every protocol, but the gateways differ: no X-CSTP headers
  (so no `login_expires`), `INTERNAL_IP4_MTU` often unset, a netmask without
  a length, split DNS domains separated by commas (accepted), IPv6 DNS in
  `INTERNAL_IP6_DNS`, an IPv6 address with its prefix, split excludes, and
  full tunnels pushed as two halves (`0.0.0.0/1` + `128.0.0.0/1`, `::/1` +
  `8000::/1` from F5). The hook treats two /1 halves like a /0 for
  `redirect_gateway`/`redirect_gateway6` (reporting only: vpncell applies
  its own routes, 4.5.4). The input checks are unchanged: they do not depend
  on the protocol, and the OC8 gateways' XML and JSON can carry any
  character. Unit tests use environments from the fake F5 and Fortinet servers'
  configuration; those of the other protocols are made up from the variables'
  documentation (the GlobalProtect fake pushes only an address, the Juniper one
  nothing, Pulse and Array have no fake).
- **Transport.** Some of these protocols carry traffic as ESP in UDP on
  ports other than 443 (e.g. GlobalProtect, Pulse, Juniper). The unit's
  hardening allows UDP sockets already; the namespace is fail-closed whatever
  the transport. The leak captures of OC2–OC4 ("only TCP/UDP 443 to the
  gateway") are for AnyConnect only. `dtls = false` (`--no-dtls`) disables
  the UDP transports too.
- **What is tested.** OpenConnect 9.12's fake servers (lab-setup.sh):
  GlobalProtect, F5, Fortinet and Juniper (protocol `nc`) serve the login and
  the gateway's configuration and end the session at the tunnel request, so
  they test the login phase and the hand-over of the cookie only
  (`failed: cookie-rejected`); there is no fake for Pulse (the Juniper stub
  answers its IF-T/TLS request with 501) or Array, so those two are
  accepted but untested. The F5, Fortinet and Juniper stubs crash on the
  Werkzeug 3 of Ubuntu 26.04 (`set_cookie` with bytes), so the lab runs them
  through a four-line shim written at runtime (`test/lab/fake.go`) that
  decodes the bytes; the pinned scripts are not edited. README states all of
  this.

### 4.6 IPsec IKEv2 (design for #60 and #91; IK2–IK6 built)

Status: **approved** by the user on 2026-11-29 (IK0, #91), including
the host XFRM state in 4.6.5; decisions in 4.6.10. Layers IK1–IK6 (#92–#97) build it; the
table in 4.6.9 says what each one ships. Background: #60, #72.

strongSwan's IKE daemon `charon` (6.0.4, `charon-systemd` from Ubuntu
universe) negotiates the IKEv2 and ESP keys; the kernel does ESP. vpncell
uses **route-based IPsec with one XFRM interface per profile**: the
interface is created in the host namespace with a profile-specific
`if_id` and moved into the profile namespace, the same model as WireGuard
(§4.3). The SAs and policies stay in the host namespace, where the
interface was created, so processes in the profile cannot see them.

#### 4.6.1 Spike results (verified on this host)

`test/ikspike` (run with `make spike-ikev2`, root, test namespaces only)
was run on 2026-11-28 with strongSwan 6.0.4 (`charon-systemd`) and the
7.0 kernel, three times, all passing, and once more on 2026-11-29 after
the review of #101 (CA pin and `xfrm_acq_expires` added): passed. A lab
responder namespace and a "host stand-in" namespace are joined by a veth
pair; the stand-in plays the host namespace, so the real host namespace
is only read (its `ip
rule`, `ip -6 rule`, `ip route`/`ip -6 route show table all`, `nft list
ruleset`, `ip xfrm state` and `ip xfrm policy` are compared before and
after: unchanged). Two profile namespaces connect at the same time.

| What | Result |
|---|---|
| XFRM interface moved | `xfrm-ik1` created in the stand-in with `if_id 0x2a`, moved into the profile namespace before any SA exists: it keeps the `if_id` and shows `link-netns vcspike-ikhost`. |
| Traffic | IPv4 and IPv6 from both profile namespaces reach the responder's services through their own interfaces, each from its own virtual IP. While they do, only ESP and IKE are on the wire. |
| Inside the profile namespace | `ip xfrm state` and `ip xfrm policy` are empty; no key material is visible. |
| Host stand-in XFRM tables | 4 SAs and 12 SPD policies (in, out, fwd × IPv4, IPv6 × 2 profiles), **every one with its profile's `if_id`**, plus 8 per-socket policies (`socket in/out`, no `if_id`) that charon attaches to its own 4 IKE sockets, so that IKE bypasses IPsec; they apply only to those sockets. |
| Host stand-in's own traffic | with a plain route to the same services, the stand-in's own request left **in plaintext from its own address**: the `if_id` policies do not match traffic that does not go through the XFRM interface. |
| Routes, rules, addresses | none added in the stand-in with `install_routes = no`, `install_virtual_ip = no` and `routing_table = 0` (charon logs "installing new virtual IP", but installs nothing). **With only `install_routes = no`, charon still adds `ip rule 220: from all lookup 220` (IPv4 and IPv6) at start**; with `routing_table = 0` it adds neither (`TestRoutingTableRule`, each family checked on its own, each case in a new namespace). |
| IKE ports | with `port = 0` and `port_nat_t = 0` charon binds random UDP ports (none on 500/4500) and connects to a responder on 500. |
| Configuration payload | virtual IPs reach the `updown` script (`PLUTO_MY_SOURCEIP4_1`, `PLUTO_MY_SOURCEIP6_1`). DNS servers reach it (`PLUTO_DNS4_1`, `PLUTO_DNS6_1`) **only with `charon.plugins.updown.dns_handler = yes`**; without it charon logs `handling INTERNAL_IP4_DNS attribute failed` and drops them. |
| `updown` environment | `PLUTO_VERB` `up-client` / `up-client-v6` (one call per traffic-selector pair) and `down-client(-v6)`, `PLUTO_CONNECTION`, `PLUTO_IF_ID_IN`/`_OUT`, `PLUTO_MY_CLIENT`, `PLUTO_PEER_CLIENT` (remote selector), `PLUTO_PEER`, `PLUTO_ME`, `PLUTO_UNIQUEID`, `PLUTO_REQID`. The script string may carry arguments (it runs through `/bin/sh`). |
| vici `list-sas` | IKE state, `local-vips`, per CHILD_SA state, `if-id-in`, `bytes-in`, `bytes-out`: enough for `status`. |
| Rekey | CHILD_SA and IKE_SA rekeys keep the `if_id` on every policy and the traffic flowing. |
| Terminate | the profile's policies go away; IPv4 and IPv6 requests from its namespace fail and nothing from it reaches the wire; the other profile keeps working. The interface, its addresses and default routes stay in the namespace (fail closed). |
| charon killed (`SIGKILL`) | its SAs and SPD policies **stay in the kernel**, and the remaining profile still reaches the responder, without IKE (no DPD, no rekey) until the SAs expire. A newly started charon neither knows nor removes them. |
| Plugins | an explicit `load` list (`load_modular = no`) loads exactly those plugins. Both charons ran with exactly the §4.6.3 list (the responder's pools come over vici, so it needs no `attr`); the spike's conf differs from §4.6.3 only in logging (a file instead of the journal) and the vici socket path. `resolve` must never load: `/sbin/resolvconf` is `resolvectl` on Ubuntu 26.04, so it would change the host's DNS through systemd-resolved over D-Bus, even from a test namespace. |
| AppArmor | Ubuntu's `/usr/sbin/charon-systemd` profile is in **complain** mode; charon's own config, log and vici socket outside `/etc` were logged as ALLOWED. `/usr/sbin/swanctl` is **enforced** (only `/etc/swanctl`, `/run/charon.vici`), so vpncell drives charon over vici from Go (`govici`, MIT) instead of `swanctl`. |
| Two charons | the responder's and the client's, in different namespaces, ran side by side. |
| CA pin | the client loads no global CA: each connection carries its CA in `remote.cacerts` and its certificate in `local.certs`, inline over vici. A third connection that pins another CA is refused by the same charon (`constraint check failed: peer not authenticated by CA 'CN=vcspike other CA'`), although the gateway's CA is in charon's memory from the other two; the responder drops its half again. |
| `xfrm_acq_expires` | the real host's value is part of the compared host state: unchanged. |

Added later: PSK and EAP (IK3, `TestLogins`, 4.6.7); NAT-T through a NAT,
MOBIKE and host network changes, a dead gateway, and a vpncell charon next
to a system strongSwan in the **same** namespace (IK4, `TestRobustness`,
4.6.5 and 4.6.6). libreswan as the gateway: 4.6.11 (IK5).

#### 4.6.2 Shape

```
host namespace                                                   profile namespace
vpncelld ── vici (/run/vpncell/charon.vici) ──▶ vpncell-charon.service
   │  creates vpnik<N> (if_id), moves it ───────────────────────────────▶ vpnik<N> + lo
   │                                             charon: IKE on random UDP ports,
   │                                             SAs + if_id policies in the host's XFRM tables
   └◀── notify ── vpncelld ik-hook <profile> ◀── updown (up-client: VIPs, DNS)
```

- **One charon for vpncell**, `vpncell-charon.service`, separate from any
  system strongSwan: its own `strongswan.conf` (4.6.3), its own vici socket
  `/run/vpncell/charon.vici` (0600 root), random IKE ports so it never
  competes for 500/4500. One connection per profile, named
  `vpncell-<profile>`. One charon serving several profiles is what the
  spike verified.
- **Interface** `vpnik<N>` (new prefix `brand.IkIfPrefix`), `if_id =
  0x76630000 + N` ("vc" in the upper half; `N` is the profile index), so
  vpncell's SAs and policies are recognisable and never use `if_id 0`.
  The daemon creates it in the host namespace with netlink and moves it
  into the profile namespace **before** it initiates the connection, as in
  the spike. It is never in the host namespace while an SA exists.
- **Connection** loaded with vici `load-conn`: `remote_addrs` = server,
  `vips = 0.0.0.0[, ::]`, `local`/`remote` auth from the profile,
  `children.vpncell-<profile>`: `remote_ts` (default `0.0.0.0/0, ::/0`),
  `if_id_in`/`if_id_out`, `updown = "/usr/sbin/vpncelld ik-hook
  <profile>"`, `start_action = none`, `dpd_action = clear`,
  `close_action = none`, `over_time = 90s` (IK4, 4.6.6). Then `initiate`.
- **Credentials** go to charon over vici, read by the daemon from the
  root-only files under `secrets/<name>/`. charon never reads key files
  itself, and nothing is written for it.
  - **CA:** each `load-conn` pins the profile's own CA with
    `remote.cacerts`, the PEM data inline (vici parses it as data, not
    as a file name). charon then accepts only gateway certificates that
    chain to that CA for this connection. vpncell never loads a CA with
    `load-cert` and the `CA` flag: that would make it a trust anchor for
    every connection in the shared charon (review of #101).
  - **Client certificate and key:** `local.certs` inline in `load-conn`;
    the key with `load-key`, which returns its `id`.
  - **PSK and EAP secrets:** `load-shared` with an `id`
    (`vpncell-<profile>-…`) and `owners` set to that profile's
    identities, so a secret never matches another profile's connection.
  - **On down:** `unload-conn`, `unload-key` and `unload-shared` by `id`.
    vici has no `unload-cert`: the inline certificates (the CA too) stay
    in charon's memory until it restarts. That is harmless, because every
    vpncell connection pins its own CA.
- **Hook** `vpncelld ik-hook <profile>`, the `updown` script (root, host
  namespace, child of charon). It checks `PLUTO_CONNECTION` and
  `PLUTO_IF_ID_OUT` against the profile.
  - `up-client`/`up-client-v6`: addresses `PLUTO_MY_SOURCEIP4_n/32` and
    `PLUTO_MY_SOURCEIP6_n/128` on `vpnik<N>` inside the namespace, MTU (the
    path MTU, taken as 1420 at most, minus ESP overhead, 4.6.6), link
    up, the profile's `routing.routes`. Then `pushed.json` (DNS from
    `PLUTO_DNS4_n`/`PLUTO_DNS6_n`; the remote selectors as reported
    routes, #15) and the DNS files.
  - `down-client(-v6)`: record it. The interface stays. Without a policy,
    the kernel drops its packets (verified), so the profile stays
    fail-closed until the next `up-client`.
  Like `ovpn-hook`, it works without the daemon and notifies it on a
  best-effort basis.
- **DNS**: the daemon's DNS files (§5) as for the other backends;
  `dns.use_pushed` defaults to true for IKEv2.

#### 4.6.3 vpncell's `strongswan.conf`

Shipped read-only as `/usr/lib/vpncell/strongswan.conf` and given to
charon with `STRONGSWAN_CONF`. It does not include `/etc/strongswan.d`,
so the system's strongSwan settings never apply to it, and vpncell never
changes them.

```
charon-systemd {
  journal {
    default = 1
  }
}
charon {
  load_modular = no
  load = random nonce openssl pem pkcs1 pkcs8 x509 revocation constraints pubkey socket-default kernel-netlink vici updown eap-identity eap-mschapv2 eap-tls eap-gtc
  port = 0                  # random IKE ports (verified)
  port_nat_t = 0
  receive_delay = 50        # ms, IKE_AUTH responses only (IK3, 4.6.7)
  receive_delay_type = 35
  receive_delay_request = no
  retransmit_tries = 3      # a dead gateway is given up after 47 s (IK4, 4.6.6)
  install_routes = no       # no routes in the host namespace
  install_virtual_ip = no   # no virtual IPs in the host namespace
  routing_table = 0         # no "ip rule … lookup 220" (needed, verified)
  plugins {
    vici {
      socket = unix:///run/vpncell/charon.vici
    }
    updown {
      dns_handler = yes     # pushed DNS to the hook (needed, verified)
    }
  }
}
```

Never loaded: `resolve` (host DNS through resolvectl), `bypass-lan`
(installs pass-through policies for the host's networks), `connmark`,
`forecast` (firewall marks), `farp`, `dhcp`, `ha`, `kernel-libipsec`,
`unity`, `attr`, and the HTTP fetchers (`curl`): CRLs
and OCSP are not fetched by charon in the host namespace. A unit test
keeps this list.

#### 4.6.4 The unit `vpncell-charon.service`

```ini
[Unit]
Description=vpncell IKEv2 daemon (strongSwan charon)
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
Environment=STRONGSWAN_CONF=/usr/lib/vpncell/strongswan.conf
ExecStart=/usr/sbin/charon-systemd
Restart=on-failure
RestartSec=2s
# ik-hook needs CAP_SYS_ADMIN for setns (no NoNewPrivileges: see below)
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_IPC_LOCK CAP_SYS_ADMIN
ProtectSystem=strict
ReadWritePaths=/run/vpncell
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
# kernel-netlink writes /proc/sys/net/core/xfrm_acq_expires at start (4.6.5)
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UMask=0077
```

- **No `NoNewPrivileges=yes`** (changed in IK2, #93, approved by the user
  on 2026-12-06; the first version of this unit had it). charon drops its
  own capabilities to `CAP_NET_ADMIN` right after start (`CapPrm`/`CapEff`/
  `CapInh` 0x1000, measured), and with `NoNewPrivs` an `execve` cannot
  regain what the parent dropped. The hook, charon's updown child, would
  then lack `CAP_SYS_ADMIN` and could not `setns` into the profile
  namespace ("vpnik3 is not in vpncell-…"). Without it, the hook runs as
  root and gets the unit's bounding set back at exec. The bounding set
  (four capabilities) stays the limit. The spike did not see this: its
  charon ran without systemd.
- The daemon starts it on demand (the first IKEv2 profile up) over D-Bus,
  as it does the OpenVPN units, and stops it when no IKEv2 profile is up.
  It is not part of `vpncelld.service`, so tunnels survive daemon
  restarts.
- **Package:** vpncell has `Suggests: charon-systemd`, not `Depends` or
  `Recommends` (apt installs Recommends by default). charon-systemd's
  postinst enables and starts the system `strongswan.service`, which reads
  `/etc/strongswan.conf`: it adds `ip rule … lookup 220` on the host,
  binds UDP 500/4500 and loads `resolve` (checked on this host, review of
  #101). IKEv2 works once the admin installs charon-systemd. The README
  tells them to run `sudo systemctl mask strongswan.service` first.
- **No system strongSwan:** the daemon refuses to bring up an IKEv2
  profile while `strongswan.service`, `strongswan-starter.service` or
  `ipsec.service` is active, with an error that names the unit and says
  to stop and mask it. IK4 showed that both can work side by side, but
  not without a system-wide `ip rule` from the other one (4.6.5), so the
  refusal stays.
- **AppArmor:** the `charon-systemd` profile attaches by path, so it
  confines vpncell's charon too. Today it is in complain mode. So that an
  enforcing profile does not break vpncell later, vpncell adds rules for
  its own paths: read access to `/usr/lib/vpncell/strongswan.conf` and
  read/write access to `/run/vpncell/charon.vici`. The hook already runs
  through `/bin/sh`, which the profile allows (`rmPUx`). This never
  weakens the profile.
  - The rules ship in vpncell's own file,
    `/usr/share/vpncell/apparmor/charon-systemd`. vpncell does **not** ship
    `/etc/apparmor.d/local/usr.sbin.charon-systemd`: no package owns that
    file, charon-systemd's postinst creates it empty for the admin, and its
    postrm deletes it on purge (checked on this host). Shipping it would
    overwrite the admin's rules or raise a conffile prompt.
  - vpncell's postinst appends one line,
    `#include "/usr/share/vpncell/apparmor/charon-systemd"`, to that local
    file if the line is not there yet, then reloads the profile
    (`apparmor_parser -r`) if AppArmor is enabled. postrm `remove` and
    `purge` delete only that line and reload. Other lines in the file stay
    as the admin wrote them.
  - charon-systemd is only suggested, so it may be installed after
    vpncell, upgraded, or purged and installed again (its postrm deletes
    the local file on purge). vpncell has a dpkg file trigger,
    `interest-noawait /etc/apparmor.d/usr.sbin.charon-systemd`: when that
    package installs or upgrades the profile, vpncell's postinst runs
    (`triggered`), creates the local file if it is missing (as
    charon-systemd's postinst would) and re-adds the line. postinst also
    checks the line on every configure.
  - Before every IKEv2 up, the daemon checks that the local file has the
    line. If not, it refuses with "run `sudo dpkg-reconfigure vpncell`".
  - Checked on this host: a copy of the profile whose local file includes
    an absolute-path snippet compiles (`apparmor_parser -QK -S`, nothing
    loaded).
- Hardening: to be checked in IK2 the same way as for openconnect
  (§4.5.1). The spike ran charon without systemd.

#### 4.6.5 Host XFRM state (decided: accept)

charon's SAs and `if_id` policies live in the **host namespace's XFRM
tables**. The spike shows that:

- they match only packets that go through the profile's XFRM interface:
  the host's own traffic to the same destinations was not encrypted;
- processes in the profile namespace see neither the SAs nor the policies,
  and no key material;
- charon also attaches per-socket bypass policies to its own IKE sockets,
  which apply only to those sockets;
- no routes, rules or addresses are added (with `routing_table = 0`).

But they are host state:

- `ip xfrm state` and `ip xfrm policy` on the host list vpncell's entries,
  keys included (root only).
- They outlive a crashed charon and keep carrying traffic until they
  expire; a new charon does not clean them up. vpncell must do it: on every
  charon start and on `down`, the daemon deletes SAs and policies whose
  `if_id` is in vpncell's range (netlink, filtered by `if_id`; never a
  flush), then initiates again.
- They share the kernel's tables with any other IPsec software on the
  host. **Tested in IK4** (`TestRobustness`, in a test namespace) with a
  strongSwan that has Ubuntu's defaults (routes, ports 500/4500): both
  tunnels work side by side, and starting and stopping the other charon
  leaves vpncell's entries alone. Two limits: it adds `ip rule … lookup
  220` for the whole host while it runs, and with the *same* identity at
  the same gateway the second login replaces the first
  (`INITIAL_CONTACT`). The daemon therefore still refuses IKEv2 while a
  system strongSwan unit is active (4.6.4). libreswan was not tested.
- If something flushes all XFRM state (`ip xfrm state flush`), charon does
  **not** notice: IKE goes on, and the CHILD_SA counts as `INSTALLED`. (The
  first version of this section expected the CHILD_SA to go down.) So the
  daemon compares charon's view with the kernel's: a tunnel whose entries
  (SAs or policies with the profile's `if_id`) are gone is brought up
  again. The profile stays fail closed meanwhile.
- One more host write, not XFRM state: charon's `kernel-netlink` plugin
  writes `/proc/sys/net/core/xfrm_acq_expires` (per network namespace;
  165 by default, the kernel's is 30) when it starts; the AppArmor
  profile allows it. `vpncell-charon.service` has
  `ProtectKernelTunables=yes`, so the write fails and the host value
  stays. vpncell installs no trap policies (`start_action = none`), so the
  acquire lifetime does not matter to it. The spike reads the host's
  value with the rest of the host state (review of #101).

Options:

1. **Accept** (chosen, 2026-11-29): kernel IPsec as verified, with the cleanup above
   and the coexistence test in IK4.
2. **Userspace ESP** (`kernel-libipsec`): the SAs stay in charon's memory,
   not in the kernel. But it forces UDP encapsulation, is slower, creates
   one tun device for all connections and installs routes for it;
   moving that into a profile namespace was not tried. It would need its
   own spike.
3. **No IKEv2 backend.**

#### 4.6.6 Status and lifecycle

- **State** from vici: `list-sas` on demand and the `ike-updown` /
  `child-updown` events over a vici subscription: `up` when the CHILD_SA is
  `INSTALLED` and the hook configured the interface; `connecting` while
  the IKE_SA is `CONNECTING`; `failed: <reason>` from charon's log lines for
  the connection. Reasons (IK3, as #14 did for OpenVPN): `unreachable`,
  `name-not-found`, `server-cert`, `auth-failure`, `no-proposal`,
  `no-selectors`, `no-address`, `bad-answer` (IK5, 4.6.11),
  `password-withheld`, `identity-conflict`, `eap-method` and `second-prompt`
  (IK6), `hook`, `charon`, `failed`. A wrong PSK, a refused certificate and an unknown gateway
  identity look the same to the client (AUTHENTICATION_FAILED), so the hint
  names all of them. Bytes from `list-sas`.
- **IPv6 and split tunnels (IK3):** with `ipv6 = true` vpncell asks for both
  address families. charon calls the hook once per selector pair
  (`up-client`, `up-client-v6`), each time with every address and DNS
  server, so every call configures the same. The gateway's narrowed
  selectors are the profile's reach in `status`. Selectors of a family for
  which the gateway assigned no address are left out: a gateway may agree to
  `::/0` and give no IPv6 address.
- **Search domains (IK3):** charon 6.0.4 receives `INTERNAL_DNS_DOMAIN` but
  drops it ("handling INTERNAL_DNS_DOMAIN attribute failed") and exports
  nothing to the hook. The `unity` plugin stays off (4.6.3). So the
  gateway's search domains cannot be used; the import file has
  `dns_search`, which fills `[dns] search`.
- **Up:** start `vpncell-charon.service` if needed, delete stale entries
  with the profile's `if_id`, create and move `vpnik<N>`, load
  credentials and the connection, `initiate`, wait (bounded) for `up`.
- **Down:** `terminate`, `unload-conn`, unload the profile's credentials,
  delete stale SAs and policies with its `if_id`, delete the interface.
- **Daemon restart:** charon keeps running; `Adopt` reconnects to vici and
  finds `vpncell-<profile>` in `list-sas` and `vpnik<N>` in the namespace.
- **charon restart or crash:** systemd restarts it with no connections.
  The daemon notices (the vici connection drops), deletes the stale
  entries of 4.6.5, and loads and initiates every IKEv2 profile that
  should be up. Until then the profile may keep working on the stale SAs,
  then fails closed when they expire.
- **charon's start-up probe (found in IK2):** when charon starts, its
  `kernel-netlink` plugin creates a transient `xfrmi-test-<pid>` link in
  the host namespace to see whether XFRM interfaces work, brings it up and
  deletes it. The link gets an `fe80::` address and route for a moment.
  The daemon's host network watcher (§4.1) took that for a network change
  and reconnected the OpenVPN and OpenConnect profiles at every IKEv2
  start. The watcher now ignores IPv6 link-local addresses and `fe80::/64`
  routes, which say nothing about how the host reaches a gateway
  (`isLinkLocal6`).
- **Host network change or resume** (IK4, measured with `TestRobustness`):
  - MOBIKE (on by default) moves the tunnel to the new address in under a
    second, also after some time without any address, and needs no login.
  - Without MOBIKE at the gateway, charon logs in again (about 1 s). With
    a password it cannot (4.6.7), and then it gets stuck: the IKE_SA
    works from the new address, so DPD is content, but the ESP SAs keep
    the old address and no traffic flows, for good.
  - So after a network change or a resume the daemon checks each
    connected profile (`checkPath`): it makes charon send a request (an
    IKE_SA rekey, the only one vici offers; it needs no login) and waits
    up to 13 s for any answer. No answer, or ESP SAs with an address that
    the host no longer has after 5 s: it terminates that IKE_SA and the
    supervisor brings the profile up. Without a route to the gateway it
    does nothing: charon keeps the tunnel until the network is back.
  - A profile that waits for its next attempt (backoff up to 2 min) tries
    at once after a network change. This holds for every backend.
- **Dead gateway** (IK4): DPD asks after 30 s without traffic from the
  gateway, and `retransmit_tries = 3` gives up after 47 s (strongSwan's
  default: 165 s), so a dead gateway is noticed within 80 s.
  `dpd_action = clear` for every login: charon drops the IKE_SA and the
  daemon connects again, with a reason and its backoff. `restart` would
  try exactly once more, silently.
- **MTU** (IK4): the host knows only its own link's MTU (1500) until a router
  on the way complains, and full-size packets *from* the gateway may be lost
  without anyone telling the client. On the path to `free-vm` (1460) the
  first connections hung. So the hook assumes 1420 at most for the path, or
  less if the host already learned less.
- **NAT** (IK4): ESP in UDP. When the NAT forgets its mapping and gives
  new ports, traffic is back in about 4 s with the same IKE_SA.
- **Reauthentication** (RFC 4478, the gateway limits the lifetime of a
  login): charon logs in again before the end, make-before-break, maybe
  with another virtual IP (the hook replaces the address). The gateway's
  packets of about 50 ms are lost: it switches to the new SAs when it
  answers, and charon takes that answer only after `receive_delay`
  (measured: 5 of 1250 pings, one every 10 ms). With a password
  it cannot; the tunnel lives until the gateway ends it, then the daemon
  logs in. `over_time = 90s` is how long before the end charon starts.
  With the default (10% of `rekey_time`, 24 min) and a lifetime below that,
  charon logs in again without a pause (27 logins in 2 s in the spike).
- **First start after boot / uninstall** (§13): delete `vpnik*` links in
  the host namespace and XFRM entries in vpncell's `if_id` range; stop
  `vpncell-charon.service`.

#### 4.6.7 Logins

Certificates (IK2), PSK, EAP-MSCHAPv2 with a password file and EAP-TLS
(IK3) are non-interactive: the daemon loads the secrets over vici. As
built in IK3, with charon 6.0.4 (`test/ikspike`, `TestLogins`):

- **The gateway proves itself with its certificate** against the pinned CA
  for every login but PSK. EAP-TLS needs no global CA either: decision 5
  of 4.6.10 holds.
- **Plugins:** `eap-identity` and `eap-tls` are in Ubuntu's
  `libcharon-extra-plugins`, `eap-mschapv2` in `libcharon-extauth-plugins`.
  The package suggests both. Up refuses an EAP login with the `apt install`
  line when a plugin file is missing, and restarts a charon that was
  started before they were installed (only if no other profile uses it).
- **The password is loaded late.** A gateway may leave its certificate out
  and start EAP at once (EAP-only, RFC 5998). charon goes along, and only
  checks after the exchange whether the method was mutual; MSCHAPv2 is not,
  so the connection fails, but the gateway has an MSCHAPv2 response, which
  can be attacked offline. So the daemon follows charon's log of the
  attempt and loads the password only after the line that says that the
  gateway's certificate login succeeded, for the profile's `remote_id`
  (`gatewayProved`; the whole line must match, because the gateway chooses
  parts of other lines). It unloads it when the attempt ends. Without it
  charon answers nothing. `receive_delay` holds IKE_AUTH responses back for
  50 ms to leave time; if the password still comes too late, the attempt
  fails, nothing was sent, and the daemon tries again.
  **Limit:** a gateway that sends no EAP identity request puts its
  certificate and the MSCHAPv2 challenge in one message. charon handles
  both in one go and offers no hook in between, so the password can never
  be there in time. vpncell does not connect to such a gateway and says why
  (`password-withheld`).
- **Because the password is not in charon while the profile is up**, charon
  cannot log in again by itself: only the daemon does (dead gateway,
  network change without MOBIKE, reauthentication; 4.6.6). Since IK4
  `dpd_action = clear` holds for every login.
- **A refused password is final** until the next `vpncell up`, as for
  OpenConnect (§4.5.3), so that no account is locked. Every other failure
  is retried with backoff.
- **charon chooses credentials by identity, not by connection.** It takes a
  secret when *either* its own or the gateway's identity matches (best match
  first), and for EAP-TLS any loaded certificate with the identity's name,
  not the connection's `certs`. Therefore: every secret has both identities
  as owners; password logins that share an identity run one after the
  other; up refuses a profile whose credentials charon could confuse with
  those of another profile that is up (`identity-conflict`).
- **PSK:** the client proves itself first, so whoever answers in the
  gateway's place can test guesses offline. This is how IKEv2 PSK works.
  The import warns about a PSK under 20 bytes.

##### Interactive logins (IK6, #97)

`login = "interactive"` in `[ikev2]`, with `auth = "eap-mschapv2"` or
`"eap-gtc"`: the user types the password or the one-time code in `vpncell
login`. It reuses the `login` request and the `login-needed` state of
OpenConnect (§4.5.8, §11). The CLI runs no VPN program here: it asks for
the secret without echo and sends it to the daemon, which gives it to
charon when the gateway has proved itself. It is in no file, argument,
environment variable, event, reply or log line.

- **EAP methods** (strongSwan 6.0.4, read in its source and measured with
  `TestInteractive` in `test/ikspike`):
  - *EAP-MSCHAPv2* sends a response made from the password. A one-time code
    works only at gateways that know the code in advance (or a RADIUS
    server that does).
  - *EAP-GTC* (new in IK6, also with a password file) sends the password or
    code itself, readable for the gateway, so that it can ask any
    backend: this is what most gateways with one-time codes use. The plugin
    is in `libcharon-extra-plugins`, which the package suggests already.
    Everything of IK3 applies, and matters more: the secret is loaded only
    after `gatewayProved`, so a gateway without the right certificate gets
    nothing. The same limit holds too: no EAP identity request, no login
    (`password-withheld`).
  - The profile names one method. If the gateway asks for the other one,
    charon refuses, nothing is sent, and the reason `eap-method` says which
    one the gateway wants. vpncell never changes by itself from a method
    that hides the password to one that shows it.
  - Not supported: EAP-MD5 (weak), EAP-TTLS and PEAP (a TLS tunnel inside
    IKEv2, with a second certificate to check that charon takes from global
    CAs), EAP-OTP (strongSwan has no implementation).
- **One prompt per login.** charon's EAP-GTC client does not show the
  gateway's text, and answers every request of a login with the same loaded
  secret; vici has no way to ask back. A gateway that asks for the password
  first and for the code in a second round would get the password twice,
  which is a wrong code. So the daemon takes the secret out of charon as
  soon as charon has written the message with it (the log line `generating
  IKE_AUTH request … EAP/RES/GTC`); `receive_delay` leaves 50 ms before the
  next request is handled. charon then finds nothing to answer with and the
  login ends: `second-prompt`, not retried. This holds for password files
  too. Gateways that take password and code in one line work.
- **What was typed is good for one login attempt.** The daemon cannot tell a
  one-time code from a password, so it treats everything as a code: the
  secret is forgotten when it was sent, and also when the attempt ends
  before that (an unreachable gateway: a code that is minutes old is a wrong
  code). Then:

  | What happens | State |
  |---|---|
  | refused | `login-needed`, `login-refused` |
  | failed before or after sending, for another reason | `login-needed`, `login-failed`; `status` has the reason |
  | connected, later the tunnel ends (dead gateway, end of the login's lifetime, network change without MOBIKE, charon crash) | `login-needed`, `login-used` |
  | network change with MOBIKE, rekey, daemon restart | stays up: no login involved |
  | `down` | `down` |

  The daemon never starts an attempt without a secret, so a drop causes no
  login at the gateway. charon does by itself in two cases (reauthentication
  and an address change without MOBIKE, 4.6.6), but it has no secret: the
  gateway sees an attempt that stops at the challenge, not a wrong code
  (`TestIKEv2InteractiveLifetime`).
- **`reuse_password = true`** is for a password that stays valid: the daemon
  keeps it in memory and logs in again after a drop, with the backoff of
  every profile, until `down`, a daemon restart (the tunnel is adopted, the
  password is gone) or a refusal. A refused one is forgotten:
  `login-needed`. It is off by default, because a wrong "on" sends a used
  code again, and a wrong "off" only asks once more.
- **A login in use is never replaced** (§4.5.8): `already_up` while the
  daemon holds a secret or charon has an IKE_SA of the profile. The first
  `login` request also checks what would stop the connection anyway
  (charon, plugins, a system strongSwan), so nobody types a code for
  nothing.
- **Identities.** `eap_identity` is required: the user types the secret, not
  the name. A typed secret does not count for `identity-conflict`: it is
  in charon only during its own login, and logins that share an identity
  run one after the other.
- `login = "password-file"` is the default, so older profiles keep their
  meaning.

#### 4.6.8 Where the code lives

| Package | What | Platform |
|---|---|---|
| `internal/profile` | `[ikev2]` section and its validation | portable |
| `internal/importer` | `ikev2.go`: the TOML import file (4.6.10), proposals, identities, files (pure functions, fuzzed) | portable |
| `internal/backend/ikev2` (new) | XFRM interface, vici client (`github.com/strongswan/govici`), `ik-hook`, status, stale-entry cleanup | Linux only |
| `internal/daemon` | wiring, charon unit start/stop, vici events | Linux only |
| `packaging/` | `vpncell-charon.service`, `/usr/lib/vpncell/strongswan.conf`, `Suggests: charon-systemd` and the two EAP plugin packages, the AppArmor include and its dpkg file trigger, the NetworkManager drop-in gets `interface-name:vpnik*` | Linux only |
| `internal/brand` | `IkIfPrefix = "vpnik"`, `CharonUnit`, `CharonVici`, the `if_id` base | portable |

`govici` is pure Go; only the Linux-only backend imports it.

#### 4.6.9 Layers

| Layer | Ships | Tests |
|---|---|---|
| IK0 #91 | this design; `test/ikspike` | the spike (4.6.1), repeatable with `make spike-ikev2` |
| IK1 #92 | strongSwan responder in `test/lab` (certificates, virtual IP pools, DNS through the configuration payload), from the spike's responder | harness self-test: a lab-namespace client connects |
| IK2 #93 | `backend = "ikev2"`, certificate login (CA pinned per connection), IPv4, full tunnel; `vpncell-charon.service`, strongswan.conf, `ik-hook`, status from vici, stale-entry cleanup; `Suggests: charon-systemd` and the README's mask step; the AppArmor include (postinst, dpkg file trigger) and the daemon's checks for it and for an active system strongSwan (4.6.4) | isolation; fail closed; leak capture: only UDP 500/4500 (or ESP) to the gateway; host routes, rules, nftables and `xfrm_acq_expires` unchanged; host SPD policies only with vpncell `if_id`s (plus charon's socket policies); a gateway certificate from another profile's CA is refused; up refused while `strongswan.service` is active or the include is missing |
| IK3 #94 | PSK, EAP-MSCHAPv2 (password file), EAP-TLS; IPv6 inside and outside; split routes from narrowed selectors; search domains from the import file (charon does not pass on the gateway's, 4.6.6); failure reasons | one lab variant each |
| IK4 #95 | rekey, DPD, NAT-T through a lab NAT, MOBIKE and host network changes, `Adopt`, charon restart; strongSwan on `free-vm`; coexistence with a system strongSwan in a test namespace (4.6.5) | overlap, real IPv6 path, leak capture on `ens18`, restarts during traffic |
| IK5 #96 | libreswan responder; Windows RRAS (manual) | libreswan in `make itest`; Windows checklist |
| IK6 #97 | interactive EAP (MSCHAPv2 and the new GTC) through `login`, `login-needed`, `import --from-nm` for NetworkManager-strongswan | secrets never in `ps`, the journal or `/run/vpncell`; refused login gives `login-needed`; NM golden test |

#### 4.6.10 Decisions (approved by the user, 2026-11-29)

1. **Host XFRM state** (4.6.5): accepted. Kernel IPsec with XFRM
   interfaces, the filtered cleanup of vpncell's own `if_id` range, and
   the coexistence test in IK4.
2. **One vpncell charon** for all profiles (as verified in the spike).
3. **The package ships the AppArmor local override** for
   `charon-systemd` now (4.6.4). Changed in the review of #101: vpncell
   only suggests charon-systemd, so the include no longer relies on a
   dependency; a dpkg file trigger re-adds it and the daemon checks it
   before IKEv2 up.
4. **Import format:** a small TOML file (§10.2).
5. **Server certificate:** a CA file per profile only. The system CAs
   are never trusted for a gateway. Each connection pins its CA with
   `remote.cacerts` (4.6.2), never a global `load-cert` with the `CA`
   flag.
6. **IK2 lab reachability** (decided 2026-11-29): vpncell's charon runs
   in the host namespace, and the lab has no veth into it (that would add
   host routes). The test harness relays UDP 500 and 4500 from host
   loopback to the strongSwan lab responder, like ocserv's forwarder in
   OC1. The relay changes the source address, so charon detects NAT and
   uses ESP in UDP; the IK2 test asserts `encap espinudp` on the SAs.
   Raw ESP is covered by the `free-vm` tests (IK4): the strongSwan there
   has a public IPv6 address of its own, without NAT. As built
   (IK2): the relay listens on UDP 500 and 4500 of `127.0.99.<index>` (one
   address per responder, like the ocserv gateways) and sends from the
   responder's "host side" namespace.

#### 4.6.11 Other gateways (IK5)

The lab's second responder is libreswan 5.2 (`AddLibreswan`, `pluto` in a
lab namespace). vpncell's connection (4.6.2) needed no change for it. What
differs from strongSwan:

- **Certificates and PSK work**, RSA and ECDSA, with IPv6 inside and outside
  and with split routes. libreswan narrows the selectors like strongSwan.
- **An IPv6 DNS server breaks the login.** libreswan sends
  `INTERNAL_IP6_DNS` with 17 bytes (address and prefix length); RFC 7296
  §3.15.1 says 0 or 16. charon refuses the whole IKE_AUTH response
  (`invalid attribute length 17 for INTERNAL_IP6_DNS`), asks again and times
  out, while the gateway counts the tunnel as up. `ipv6 = false` does not
  help: libreswan sends every `modecfgdns` entry. Fixed upstream for 5.5
  (libreswan #3134, unreleased on 2026-12-23). vpncell cannot repair the
  answer, so it says what happened: the reason `bad-answer` (it was
  `unreachable`, "the gateway did not answer").
- **A network it does not carry.** If the profile asks for networks that the
  gateway has none of (`remote_ts`), libreswan does not refuse
  (`TS_UNACCEPTABLE`), but answers with its own networks. charon refuses
  those (`no acceptable traffic selectors found`). The reason is
  `no-selectors` as with strongSwan (it was `failed`).
- **No EAP.** libreswan knows only EAP-TLS, and 5.2's responder gives up on
  every first EAP message: the shared code wants an AUTH payload there.
- **No MOBIKE** here: pluto needs a kernel with `CONFIG_XFRM_MIGRATE`, and
  Ubuntu's 7.0 kernel has none. So this gateway also stands for those
  without MOBIKE.
- **A NAT that loses its mapping** (new client port) costs more than with
  strongSwan, which follows within seconds: here nothing arrives until DPD
  gives the tunnel up and the daemon logs in again, 80 s in
  `TestIKEv2LibreswanRobust`. The same as for a gateway that crashed. A
  gateway that says goodbye (restart, `--terminate`) is back in 5 s.

Windows Server (RRAS) is a manual check:
[test/lab/win-ikev2.md](../test/lab/win-ikev2.md). Not done yet: the VM does
not exist (#63).

## 5. DNS per profile

The resolver configuration a process in a profile sees:

- **`resolv.conf`**: generated by the daemon at
  `/run/vpncell/<profile>/resolv.conf` from the profile's `dns.servers` and
  `dns.search`, or from servers OpenVPN pushes (when `dns.use_pushed = true`,
  the default for OpenVPN). With no servers, the file has no `nameserver`
  line. glibc then uses `127.0.0.1`, which is the namespace's own loopback, so
  lookups fail at once instead of leaking.
- **`/etc/resolv.conf` on Ubuntu is a symlink** to
  `/run/systemd/resolve/stub-resolv.conf`. A bind mount over the symlink path
  would land on the target. So the session helper mounts an empty `tmpfs` over
  `/run/systemd/resolve` and writes `stub-resolv.conf` and `resolv.conf`
  there; the symlink then resolves to the profile's file. When
  `/etc/resolv.conf` is a regular file (other distributions), it is
  bind-mounted over instead.
- **`nsswitch.conf`**: the host file is copied with only the `hosts:` line
  rewritten to `files myhostname dns`. On this host the line is
  `files mdns4_minimal [NOTFOUND=return] mymachines dns`. `mdns4_minimal`
  reaches the host's avahi through the *path* socket
  `/run/avahi-daemon/socket`, so it would work from inside the namespace and
  leak names to the LAN. Other lines (`passwd`, `group`, …) stay unchanged, so
  LDAP/SSSD users keep working.
- **Masked sockets** (empty read-only `tmpfs` in the session's mount
  namespace): `/run/systemd/resolve` (resolved's varlink socket),
  `/run/avahi-daemon`, `/run/nscd`. They are path sockets, so a network
  namespace does not isolate them.
- **Remaining path (documented limitation):** the system D-Bus socket stays
  reachable, because masking it breaks too much (`systemctl`, polkit). A
  program that *explicitly* calls `org.freedesktop.resolve1` over D-Bus
  (for example `resolvectl query`) resolves through the host. glibc, Go,
  curl, Python and Firefox do not do this.
- **SOCKS remote DNS** (section 7) uses the same servers and search domains,
  queried with `miekg/dns` from sockets created in the namespace. It never
  reads the host's `/etc/hosts` or `resolv.conf`.

## 6. Namespace safety rule for threads

Every thread that enters a profile namespace is pinned there for its whole
life and is never returned to the Go scheduler:

- **Per-profile socket factory.** For each active profile the daemon starts a
  small pool of goroutines. Each one calls `LockOSThread`, `setns`es into the
  profile namespace and **never unlocks and never leaves**. Its only job is to
  call `socket(2)` on request and hand back the fd. A socket belongs to the
  namespace it was created in, so `connect`, DNS I/O and everything else then
  happen on ordinary goroutines with the normal netpoller. When the profile
  goes down, the workers return, and because they are still locked the Go
  runtime destroys their threads.
- **Verification per socket:** before handing back an fd, the worker checks the
  socket's namespace with `ioctl(SIOCGSKNS)` and compares the inode with the
  profile namespace. On a mismatch the fd is closed and the dial fails. This
  is the "no connection ever comes from the wrong namespace" guarantee, and the
  stress test reads the same check through a test-only counter.
- **Configuration work** inside a namespace (addresses, routes, nftables,
  wgctrl queries) runs on a throwaway goroutine that locks, `setns`es, works
  and exits without unlocking. Its thread is destroyed too.
- Outside `internal/netns`, only the session helper and the OpenVPN hook call
  `setns`. Both are short-lived processes that never return to the host
  namespace. A lint test greps for `unix.Setns` / `netns.Set` anywhere else.

## 7. SOCKS5 proxy

- One listener per profile on `127.0.0.1:<port>`, RFC 1928 CONNECT only, RFC
  1929 username/password. No UDP ASSOCIATE (Firefox does not need it for
  HTTP(S); WebRTC is handled in section 9.6).
- **Ports are privileged (below 1024) by default**, allocated once from
  `socks_port_range` (default `700-799`) and saved in
  `/var/lib/vpncell/state.json`, or fixed with `socks.port` in the profile.
  Reason: if a profile's port were above 1024, any local user could bind it
  while the daemon is stopped and receive a container's traffic, hostnames
  included. Only root can bind below 1024 on Ubuntu
  (`net.ipv4.ip_unprivileged_port_start = 1024`, checked at start; the daemon
  warns if it is lower).
- **The listening sockets go into systemd's file-descriptor store**
  (`FileDescriptorStoreMax=`, `FileDescriptorStorePreserve=yes`, systemd 259
  here). During a daemon restart the port stays bound, and new connections
  wait in the backlog until the new daemon accepts them; they are not refused.
  On SIGTERM the old daemon stops accepting before it closes anything and
  lets requests in progress finish (§12 item 48). Established proxied
  connections are closed when the old process exits.
- Listeners exist for every configured profile while the daemon runs. When
  the profile is down, a request is answered with SOCKS reply `0x01`
  (general failure). The port stays reserved and the extension's view stays
  stable.
- **Credentials:** a random 128-bit username and password per profile, kept in
  `/run/vpncell/state/` (root-only, `tmpfs`). They survive daemon restarts and
  change at reboot. Compared in constant time.
- Outbound: hostname → profile DNS (section 5) → socket from the profile's
  factory (section 6) → non-blocking connect on the host goroutine → splice.
  IP literals skip DNS. If the profile has no DNS servers, hostname requests
  fail with reply `0x04`.
- Limits: 4096 logged-in connections per profile, and separately 2048 that
  have not logged in, which get 5 s to do so (§12 item 49); no logging of
  destinations by default (debug logging can enable it, never credentials).

## 8. Terminal sessions

### 8.1 Flow

0. `vpncell shell <profile>` runs the caller's `$SHELL` (from the client's
   environment) as an interactive, non-login shell. If `$SHELL` is unset, the
   shell from the caller's passwd entry is used (review decision).
1. `vpncell shell work` (or `vpncell run work -- cmd …`) connects to
   `/run/vpncell/control.sock` and sends `exec` with argv, environment, cwd,
   `TERM`, the window size and whether stdin is a TTY. For non-TTY runs it
   attaches stdin, stdout and stderr with `SCM_RIGHTS`.
2. The daemon checks the caller (`SO_PEERCRED` for uid/gid/pid,
   `SO_PEERGROUPS` for supplementary groups) against the profile's access list
   and brings the profile up if `autostart = "on-use"`; otherwise it fails with
   `profile "work" is down; run: vpncell up work`.
3. The daemon starts `vpncelld session-helper` and hands it the client
   connection fd and the client's stdio fds. It moves the helper into a
   transient scope `vpncell-s-<profile>-<uid>-<id>.scope` under
   `vpncell-sessions.slice` (systemd D-Bus `StartTransientUnit`), and only then
   lets the helper continue. The scope keeps the session alive when the daemon
   restarts, and gives `down --kill` and `status` a clean handle.
4. The helper, still root, on one locked thread: `setns` into the profile
   namespace; `unshare(CLONE_NEWNS)`; makes `/` a recursive slave (host mounts
   such as USB drives still appear); sets up DNS files and masks (section 5);
   for TTY sessions opens a new pty pair; sets `PR_SET_NO_NEW_PRIVS`, drops
   the whole capability bounding set and the ambient and inheritable sets; then
   starts the command with `uid`, `gid` and supplementary groups of the
   caller, `setsid`, and the pty slave as controlling TTY. The child gets
   `VPNCELL_PROFILE=<name>`. It `chdir`s to the caller's cwd *after* dropping
   privileges, so permissions are checked as the user.
5. The helper then drops its own privileges to the caller (setresuid, empty
   capability sets, no_new_privs) and stays as the parent of the command to
   relay its exit status.

### 8.2 TTY handling (a change from the prompt; see section 12)

The prompt suggests passing the client's own controlling TTY to the child. A
TTY can be the controlling terminal of only one session, and that is the
user's outer shell, so the child could not get job control without stealing
it. Like `ssh`, `sudo` (`use_pty`) and `machinectl shell`, the helper creates
a **new pty** for the session and sends the **master fd to the client** over
`SCM_RIGHTS`. The client puts its own terminal in raw mode and copies bytes
between its terminal and the master. Data never flows through the daemon.

- Window size: the client handles `SIGWINCH` and sets `TIOCSWINSZ` on the
  master itself. The kernel then signals the session's foreground process
  group.
- Ctrl-C, Ctrl-Z and similar arrive as bytes, and the pty line discipline
  turns them into signals.
- Signals sent to the client process (`SIGTERM`, `SIGHUP`, …) are forwarded
  as messages to the helper, which signals the child's process group. When
  the client dies, the master closes and the session gets `SIGHUP`, as with
  ssh.
- Exit status: the helper sends `{exit_code}` or `{signal}`; the client exits
  with the code, or 128+signal.
- On start, `vpncell shell` prints a one-line warning that commands which hand
  work to an already-running instance (`firefox <url>`, `code`, `xdg-open`)
  escape the profile.

### 8.3 Effects users see (README)

- `sudo` and other setuid programs do not work inside a profile (no_new_privs,
  as required).
- `localhost` is the namespace's own loopback.
- Abstract Unix sockets belong to the network namespace. Listeners on this
  host: `@/tmp/.X11-unix/X0` (Xwayland), `@/tmp/.X11-unix/X1`
  (gnome-shell), multipathd, iscsiadm. X11 clients fall back to the path
  socket `/tmp/.X11-unix/X0`, so they still work. Wayland, the D-Bus session
  bus (`/run/user/<uid>/bus`), ssh-agent and gpg-agent use path sockets and
  work. Step 2 tests a list of common desktop programs and records the results
  in the README.
- Sessions are not part of the user's logind session (no PAM session).

## 9. Firefox extension

### 9.1 Manifest version: MV2 (persistent background page)

`proxy.onRequest` and native messaging exist in Firefox MV3, but there the
background is a non-persistent event page. When it is suspended, the in-memory
mapping cache is lost and the native messaging port is closed, so (a) a
request that wakes the page must wait for storage and a native round trip, and
(b) change notifications from the daemon are missed while it sleeps. That
breaks the "answer from an in-memory cache, never a round trip per request"
rule. MV2 with `"persistent": true` is fully supported in Firefox, and Mozilla
has announced no end date for MV2. If a spike at the start of step 4 shows
that MV3 keeps the page alive while a native port is open, I will switch and
say so.

**Spike result (2026-11-24, step 4; code in `test/spikes/mv3`).** A minimal
MV3 extension (event page, `proxy.onRequest` for `<all_urls>`, a native port
to a logging host, a 5 s timer that posts on the port) ran headless in the
tarball Firefox 161 with `extensions.background.idle.timeout = 30`:

- Run 1 (100 s): the page stayed alive; ticks continued without a gap and
  there was one page instance.
- Run 2 (70 s): ticks stopped about 30 s after start; the page was
  suspended although the native port was open. The next proxied navigation
  woke a **new** page instance (in-memory state gone, new native port), and
  that request had to wait for the page to start.

`proxy.onRequest` and native messaging work in MV3, but an open native port
does not reliably keep the event page alive, so the in-memory cache and the
daemon event stream can be lost at any time. **Decision: MV2 with a
persistent background page**, as designed.

### 9.2 Behaviour

- Mapping `cookieStoreId → profile` in `storage.local`. Only
  `firefox-container-*` IDs that exist in `contextualIdentities.query()` can
  be mapped. `firefox-default` and `firefox-private` are always direct, and the
  UI offers no mapping for them. `contextualIdentities.onRemoved` deletes the
  mapping; renames keep it. Containers from other extensions (Temporary
  Containers) get new IDs each time, so they are unmapped and direct
  (documented).
- `proxy.onRequest` for `<all_urls>`. The listener reads only the in-memory
  cache, never awaits I/O except once at startup, and is wrapped in
  `try/catch` whose fallback is the fail-closed proxy, because an exception in
  the listener would otherwise let the request through unproxied.
  - mapped and usable → `{type:"socks", host:"127.0.0.1", port, username,
    password, proxyDNS:true, failoverTimeout:1}`
  - mapped and not usable (profile down, daemon unreachable past the grace
    period, unknown profile) → **fail-closed proxy**
    `{type:"socks", host:"127.0.0.1", port:1, username:"-", password:"-", proxyDNS:true}`.
    Port 1 is privileged, so no local user can listen there, and connections
    are refused at once. Toolbar badge `!` and one notification per profile.
  - mapped, profile in `login-needed` (OpenConnect `interactive`/`sso`,
    OC7) → the same fail-closed proxy, with its own reason `login-needed`:
    the namespace has no tunnel until a user runs `vpncell login`, so a
    request through the profile's SOCKS port could only fail. The badge is
    a blue `!` (a login is needed, not a fault) whose tooltip has the
    daemon's `login_command` (`vpncell login <profile>`); the popup's card
    shows a "login needed" state, why (`reason` of the `profile_changed`
    event: `no-login`, `cookie-rejected`, `expired`; `status` has none), and
    the command with a Copy button. The extension never runs it (a login
    button is a separate design question). The notification names the
    command too.
  - unmapped, default container, private window → `{type:"direct"}`
- **Daemon restart grace:** if the native host loses the daemon, the
  extension keeps using the cached SOCKS details for up to 30 s (the
  listening socket is held in systemd's fd store, so connections wait instead
  of failing), then switches to the fail-closed proxy.
- Cache refresh: on daemon events (profile up/down, credentials changed) pushed
  through the native host, and every 60 s as a fallback.
- Popup: a Profiles section (one card per profile: state
  up/connecting/down/failed/blocked, exit IP if known, why it is not
  connected, what it reaches, Up/Down, the containers that use it; §12
  items 41, 43) and a Containers section (a profile selector per container).

### 9.3 Native messaging

- Host name `vpncell`, manifest `allowed_extensions: ["<extension-id>"]` only.
  The extension ID will be `vpncell@gallbotond.github.io` (follows the final
  name).
- The `.deb` installs the manifest system-wide at
  `/usr/lib/mozilla/native-messaging-hosts/vpncell.json`. That path works for
  the tarball/deb Firefox *and* for the snap through the portal (the
  portal's search list, read from `/usr/libexec/xdg-desktop-portal`, contains
  `/usr/lib/mozilla/native-messaging-hosts`, `/usr/lib64/…`,
  `/usr/lib/x86_64-linux-gnu/mozilla/…` and `~/.mozilla/native-messaging-hosts`).
- `vpncell firefox-setup --user` writes a per-user copy to
  `~/.mozilla/native-messaging-hosts/`, as the prompt asks. Note: this host's
  user has neither `~/.mozilla` nor `~/.config/mozilla` (the snap keeps its
  profile under `~/snap/firefox/common/.mozilla`, which the portal does **not**
  read), so the system-wide manifest is the primary path.
- `vpncell-native` speaks Firefox's length-prefixed JSON on stdio and keeps one
  control-socket connection with a `subscribe` stream, so it can push changes.
  The daemon identifies the user by `SO_PEERCRED` of `vpncell-native`, which
  runs as that user.

### 9.4 Snap Firefox and the portal (main risk, see section 13)

Snap Firefox starts native hosts through `org.freedesktop.portal.WebExtensions`
(Ubuntu's xdg-desktop-portal 1.21.1 carries it; confirmed in the binary). The
portal (not the snap) starts `vpncell-native` on the host, unconfined, so the
control socket is reachable. On first use it asks the user through the GNOME
Access dialog and remembers the answer in the permission store table
`webextensions`. The automated tests pre-grant that entry over D-Bus
(`org.freedesktop.impl.portal.PermissionStore.SetPermission`) so they need no
click; the README tells users to expect the one-time dialog.

### 9.5 Non-snap Firefox for tests

Mozilla's official tarball, unpacked under `test/firefox/` (not committed),
driven by Mozilla's standalone `geckodriver` release. The snap's
`/snap/bin/geckodriver` is confined and can only drive the snap. Ubuntu
restricts unprivileged user namespaces through AppArmor
(`kernel.apparmor_restrict_unprivileged_userns = 1`), which degrades the
tarball Firefox's sandbox. The tests add a **test-only** AppArmor profile,
`vpncell-test-firefox`, that allows `userns` for that one path. It is
documented, not shipped in the `.deb`, and removed by the test teardown.

### 9.6 Traffic that can bypass the proxy

| Path | Handling |
|---|---|
| Extension not running (disabled, crashed, during an update) | Firefox has no listener and connects directly. **Cannot be prevented from an extension.** Documented as the main limitation. |
| Exception in the listener | `try/catch` → fail-closed proxy. |
| Startup race (container tabs restored before the cache is loaded) | The listener awaits the one-time load from `storage.local` (returns a Promise); requests before that are not answered direct. Covered by a test that restarts Firefox with restored container tabs. |
| `network.proxy.failover_direct` (default true) | Per Mozilla bug 1720221 it applies only (to be verified) to system-principal requests (updates and similar), which never carry a container. A test proves that a mapped container with a failing proxy shows an error page and produces no direct packets. |
| DNS for proxied requests | `proxyDNS: true` → names are resolved by the SOCKS server in the namespace. A capture test checks that no query for the test hostnames reaches the host resolver or the physical interface. |
| DNS-over-HTTPS (TRR) | Not used for proxied requests with remote DNS. Default tabs keep the user's TRR settings. Checked by the same capture test. |
| DNS prefetch, link prefetch, speculative connections, predictor | The extension sets `browser.privacy.network.networkPredictionEnabled = false`. This is **global** (it also affects default tabs); documented. |
| HTTP/3 / QUIC | Firefox does not use HTTP/3 through a SOCKS proxy. A capture test checks that no UDP/443 leaves the host for container requests. |
| WebRTC | `browser.privacy.network.webRTCIPHandlingPolicy = "disable_non_proxied_udp"` (global): WebRTC in a proxied tab uses only the proxy (TCP TURN), and default tabs keep working. A test with a STUN request in a container checks for leaks; if it leaks, fall back to `"proxy_only"`, which breaks WebRTC in default tabs, and document it. |
| Connection, cache and DNS sharing between containers | Firefox keys connections and cache by origin attributes (container) and proxy; the "same hostname, two containers" test proves no reuse. |

## 10. Profiles and import

### 10.1 Files

- `/etc/vpncell/profiles.d/<name>.toml`, mode `0600 root`.
- Secrets: `/etc/vpncell/secrets/<name>/` (`0700 root`): sanitized `wg.conf`
  or `client.ovpn`, key and certificate files, `auth.txt`.
- Daemon state: `/var/lib/vpncell/state.json` (SOCKS port allocations, profile
  indexes). Runtime: `/run/vpncell/` (control socket, per-profile generated files,
  credentials, OpenVPN management sockets), kept across daemon restarts
  (`RuntimeDirectoryPreserve=yes`).

```toml
backend   = "wireguard"        # "wireguard" | "openvpn"
autostart = "on-use"           # "boot" | "on-use" | "manual"
                               # on-use: `vpncell shell` and the extension bring it up
                               # manual: fail with "profile is down" instead

[wireguard]
config = "/etc/vpncell/secrets/work/wg.conf"     # sanitized at import

# [openvpn]
# config    = "/etc/vpncell/secrets/lab/client.ovpn"
# auth_file = "/etc/vpncell/secrets/lab/auth.txt" # optional, user/pass only

# [openconnect]                 # §4.5 (OC2: password-file), backend = "openconnect"
# gateway       = "https://vpn.example.com/engineering"
# protocol      = "anyconnect"  # or gp, pulse, nc, f5, fortinet, array (OC8)
# server_cert   = ["pin-sha256:…"]
# allowed_hosts = []            # hosts the login may redirect to (§4.5.8)
# login         = "password-file"  # "certificate" | "interactive" | "sso"
# user          = "alice"
# usergroup     = ""
# password_file = "/etc/vpncell/secrets/corp/password"
# cert          = ""            # client certificate (PEM or PKCS#12), any login
# key           = ""
# dtls          = true
# reconnect_timeout = 300

# [ikev2]                       # §4.6, backend = "ikev2"
# server     = "vpn.example.com"
# remote_id  = "vpn.example.com"
# auth       = "pubkey"         # "psk" | "eap-mschapv2" | "eap-gtc" | "eap-tls"
# ca         = "/etc/vpncell/secrets/corp/ca.pem"    # not for psk
# cert       = "/etc/vpncell/secrets/corp/cert.pem"  # pubkey, eap-tls
# key        = "/etc/vpncell/secrets/corp/key.pem"
# psk_file      = "/etc/vpncell/secrets/corp/psk"      # psk
# eap_identity  = "alice"                              # eap-mschapv2, eap-gtc
# password_file = "/etc/vpncell/secrets/corp/password" # eap-mschapv2, eap-gtc
# login         = "password-file"  # or "interactive": typed (§4.6.7), no password_file
# reuse_password = false        # interactive: keep it in memory for reconnects
# local_id   = ""               # default: the certificate's subject
# remote_ts  = ["0.0.0.0/0", "::/0"]
# ipv6       = true             # also ask for an IPv6 virtual IP. The import
#                               # writes it; a profile without the key: false

[dns]
servers    = ["10.99.0.53"]    # from wg DNS= or set by hand
search     = ["corp.example"]
use_pushed = true              # OpenVPN: also use pushed servers/domains

[access]
users  = ["alice"]             # root always allowed; caller must also be in group vpncell
groups = []

[routing]
routes = ["0.0.0.0/0", "::/0"] # default; a shorter list limits what the profile can reach
                               # ("::/0" applies only if the tunnel has IPv6)

[socks]
port = 0                       # 0 = allocate once from socks_port_range and keep

[status]
exit_ip_url = ""               # e.g. "https://ifconfig.me/ip"; empty = no exit-IP probe

[security]
nftables = true                # second layer; only for tests should this be false
```

Global settings: `/etc/vpncell/vpncell.toml` (`socks_port_range`, log level).

### 10.2 Import

`sudo vpncell import <name> <file> [--auth-file f]`. The CLI runs as root,
reads the file and any files it references, and sends everything inline to the
daemon (admin only, uid 0), which sanitizes, stores and prints a report. The
sanitizers are pure functions in `internal/importer`, unit-tested and fuzzed.

**WireGuard (`wg-quick` format)** — allowlist:

- Kept: `[Interface] PrivateKey, Address, DNS, MTU`; `[Peer] PublicKey,
  PresharedKey, AllowedIPs, Endpoint, PersistentKeepalive`.
- Stripped and reported: `PreUp, PostUp, PreDown, PostDown, SaveConfig,
  Table`, `ListenPort` (random port instead), `FwMark` (would interact with
  Tailscale's fwmark-based rules on the host).
- `DNS =` IP entries become `dns.servers`, name entries become `dns.search`.
- Rejected: unknown keys, AmneziaWG keys (`Jc, Jmin, Jmax, S1–S4, H1–H4,
  I1–I5`), since a plain WireGuard client cannot talk to an AmneziaWG server.
  (The test wg-easy has AmneziaWG settings stored but runs plain WireGuard, and
  its client configs do not contain those keys.)

**OpenVPN (`.ovpn`)** — an **allowlist**, not a denylist, so new or obscure
directives are rejected instead of slipping through:

- Kept: `client, dev tun (tap is rejected), dev-type tun, proto, remote,
  remote-random, nobind, persist-key, remote-cert-tls, verify-x509-name,
  cipher, data-ciphers, data-ciphers-fallback, auth, auth-nocache,
  tls-client, tls-version-min/max, tls-cipher, tls-ciphersuites, tls-groups,
  key-direction, ca, cert, key, tls-auth, tls-crypt, tls-crypt-v2, pkcs12,
  crl-verify, compress/comp-lzo (with a warning), allow-compression, verb,
  mute, mute-replay-warnings, explicit-exit-notify, keepalive, ping,
  ping-restart, ping-timer-rem, connect-retry, connect-retry-max,
  server-poll-timeout, hand-window, reneg-sec, mssfix, tun-mtu, fragment,
  sndbuf, rcvbuf, float, pull, pull-filter, route, route-ipv6, dhcp-option,
  dns, redirect-gateway (no effect; the namespace routes everything anyway),
  auth-user-pass (only with a file or --auth-file), ns-cert-type`.
- Stripped and reported (vpncell sets its own value or the option has no effect
  here): `user, group, persist-tun, resolv-retry, auth-retry nointeract,
  block-outside-dns, ignore-unknown-option, setenv, route-delay, verb >= 7`.
- **Rejected with a clear error:** everything that runs programs or loads code
  (`up, down, route-up, route-pre-down, ipchange, client-connect,
  client-disconnect, learn-address, tls-verify, auth-user-pass-verify, plugin,
  script-security, up-delay, down-pre, up-restart, dns-updown, providers,
  engine, pkcs11-providers, config`), everything that changes the host side
  (`dev-node, iproute, ifconfig-noexec, route-noexec, lladdr, mktun, rmtun,
  management*, daemon, log*, writepid, status, cd, chroot, tmp-dir,
  http-proxy, socks-proxy`), and everything that needs interaction
  (`auth-user-pass` without a file, `askpass` without a file,
  `static-challenge`, `auth-retry interact`, `management-query-passwords`,
  encrypted private keys).
- Inline blocks (`<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`,
  `<tls-crypt-v2>`, `<auth-user-pass>`, `<pkcs12>`) are written as root-only
  files and referenced by path.
- Nothing from an imported config is ever executed. The only commands
  `openvpn` runs are vpncell's own hook, set after the imported options.

**OpenConnect** (planned, §4.5; OC2 first, the rest by layer) — there is
no vendor file to import: Cisco's AnyConnect XML profiles configure Cisco's
client, not a connection. The import takes flags, and every field has a
fixed meaning; there is no command-line passthrough:

```
sudo vpncell import NAME --openconnect URL [--protocol anyconnect|gp|pulse|nc|f5|fortinet|array]
     [--servercert pin-sha256:…]... [--allow-host H]... [--usergroup G] [--login-user U]
     [--password-file F | --cert F [--key F] | --login interactive | --login sso]
     [--no-dtls] [--reconnect-timeout S]
```

- `URL`: `https://host[:port][/path]` only; the path stays (some ASAs pick
  the group from it). No user info, query or fragment.
- **Server certificate pin.** Without `--servercert`, the CLI (as root, in
  the host namespace) opens a TLS connection to the gateway, shows the
  certificate (subject, issuer, validity, SANs) and its `pin-sha256:`, and
  asks for confirmation (trust on first use). Non-interactive imports must
  pass `--servercert`. Pins must be complete (openconnect also accepts a
  4-character prefix; vpncell does not). There is no "trust the system
  CAs" option (no pin; 4.5.11 item 1).
- `--allow-host H`: a host name (no scheme, port or path) the login may
  be redirected to (load balancing, portal → gateway; §4.5.8). Its
  certificate must match one of the pins too: if it uses another key, add
  its pin with another `--servercert` (trust on first use covers only the
  gateway in `URL`).
- `--login-user U`: the user name for the gateway. (The first version
  of this design said `--user`, which `import` already uses for the
  local users allowed to use the profile, `[access]`; renamed on
  2026-11-30, decided by the user.) Options may come after `NAME`.
- `--password-file`: the file's first line, stored as
  `secrets/<name>/password` (0600 root). With `--login-user`.
- `--cert`/`--key`: PEM or PKCS#12, copied to `secrets/<name>/`.
  Encrypted keys and PKCS#12 with a passphrase are rejected (nothing could
  type the passphrase), as for OpenVPN. PKCS#11 and TPM keys: later.
  (OC3: both are stored as `cert.pem` and `key.pem`; a PKCS#12 file is
  converted at import, after the key is checked against the certificate,
  so openconnect never meets a passphrase prompt.)
- `--login interactive|sso` stores no secret at all.
- **`import --from-nm`** (OC7) for NetworkManager-openconnect connections
  (`vpn.service-type` `org.freedesktop.NetworkManager.openconnect`; the
  plugin need not be installed). Mapped from `vpn.data` (keys from the
  plugin's `shared/nm-service-defines.h`): `gateway` (a host, `host:port`,
  `host/path` or an `https://` URL; the path stays) → `--openconnect`;
  `protocol` → `--protocol` (passed on; the importer applies its rules, §4.5.12); `disable_udp` → `--no-dtls`;
  `usercert` and `userkey` (PEM or PKCS#12; a `file://` prefix is dropped)
  → `--cert`/`--key` (read as whoever could choose the paths, DECISIONS.md
  "Files an import reads": the CLI prints each path, resolves symlinks and
  refuses anything inside `/etc/vpncell`), and then `login = "certificate"`; without a
  `usercert`, `login = "interactive"` (nothing secret is stored; `--login
  sso` or `--password-file` override it). The login form's remembered
  answers `form:<id>:username` and `form:<id>:group_list` → `--login-user`
  and `--usergroup` (`main` first; else the only other form that has one).
  These are in the connection's *secrets*, so the importer calls
  `GetSecrets` and keeps only keys that match that pattern; the cookie,
  the resolved gateway, `gwcert` and `stoken_string` are dropped on arrival
  and never printed, stored or sent to the daemon. The password stays in
  the user's keyring: **no secret is ever copied out of NetworkManager**.
  The server pin is not in NetworkManager (`gwcert` is "not saved": it
  differs for every login), so it comes from `--servercert` or trust on
  first use, as for `--openconnect`. Command-line OpenConnect options win
  over the connection's values. **Refused, with the reason**: Cisco Secure
  Desktop (`enable_csd_trojan`, `csd_wrapper`), `proxy`, a software token
  (`stoken_source` other than `disabled`, `stoken_string`), a machine
  certificate (`mcacert`, `mcakey`, `mca_key_pass`), a `pkcs11:` cert or
  key, `authtype cert` without a `usercert`, and any other key not listed
  here. **Not carried over, listed**: `cacert` (pins only), `mtu`,
  `prevent_invalid_cert`, `useragent`, `reported_os`, `key_pass`,
  `pem_passphrase_fsid` (an encrypted key is refused by the certificate
  check) and the plugin's cached login state (`xmlconfig`, `lasthost`,
  `autoconnect`, `certsigs`). The golden tests use sanitized `vpn.data`
  (`internal/nmimport/testdata/`).
- **Never accepted** (no flag exists for them; `--from-nm` in OC7 rejects
  them with the reason): `--script`, `--script-tun`, `--csd-wrapper` and
  `--csd-user` (Cisco Secure Desktop / HostScan would run code downloaded
  from the gateway; gateways that require it are not supported),
  `--setuid`, `--pid-file`, `--background`, `--syslog`, `--interface`,
  `--proxy`, `--resolve`, `--sni`, `--no-system-trust`/`--cafile` mixes,
  `--allow-insecure-crypto`, `--http-auth Basic`, `--token-mode` and
  `--token-secret` (an OTP seed stored on disk would turn MFA into a
  password), `--printcookie`, `--cookieonly`, `-v` and
  `--dump-http-traffic` (they can print the cookie), `--external-browser`
  (vpncell chooses it).

**IKEv2** (§4.6) — vendors have no common client file
(Windows uses PowerShell or phonebook entries, macOS `.mobileconfig`,
strongSwan `swanctl.conf` with scripts), so vpncell takes its own small
TOML file, with an allowlist like the others:
`sudo vpncell import NAME --ikev2 FILE`.

```toml
server    = "vpn.example.com"      # host name or address; port 500 (4500 with NAT-T)
remote_id = "vpn.example.com"      # default: server
local_id  = ""                     # default: the certificate's subject / the EAP identity
auth      = "pubkey"               # or psk, eap-mschapv2, eap-gtc, eap-tls
ca        = "ca.pem"               # CA for the gateway's certificate (pubkey, eap-*)
cert      = "client.pem"           # pubkey, eap-tls
key       = "client.key"           # unencrypted PEM; encrypted keys are rejected
psk_file  = "psk.txt"              # psk: the first line
eap_identity  = "alice"            # eap-mschapv2, eap-gtc: the user name, or DOMAIN\\user
password_file = "password.txt"     # eap-mschapv2, eap-gtc: the first line
login     = "password-file"        # or "interactive": typed at login, no password_file
reuse_password = false             # interactive: a password that stays valid (§4.6.7)
remote_ts = ["0.0.0.0/0", "::/0"]  # what to send into the tunnel; narrower = split tunnel
ipv6      = true                   # ask for an IPv6 virtual IP too (default, unless
                                   # remote_ts lists IPv4 networks only)
dns_search = []                    # search domains (the gateway's do not arrive)
ike_proposals = []                 # optional strongSwan proposal strings; default: charon's
esp_proposals = []
mobike    = true
```

- Referenced files are read by the CLI, only from the import file's own
  folder (issue #134), and stored under
  `secrets/<name>/` (0600 root); the profile's `[ikev2]` section points at
  them. The daemon gives them to charon over vici; charon never reads them.
- Rejected: unknown keys; a credential key that the chosen `auth` does not
  use; anything that runs a program (`updown`);
  anything vpncell sets itself (`if_id_*`, `mark_*`, `vips`,
  `local_addrs`, `local_port`, `start_action`, `install_policy`,
  `policies`); IKEv1 (`version = 1`, aggressive mode, XAuth); encrypted
  keys; weak proposals (`modp768`, `modp1024`, `des`, `3des`, `md5`;
  `sha1` with a warning); PSKs under 20 bytes (warning: offline guessable).
- **`import --from-nm`** (IK6) for NetworkManager-strongswan connections
  (`vpn.service-type` `org.freedesktop.NetworkManager.strongswan`; the plugin
  need not be installed). The `vpn.data` keys are from the plugin 1.6.4
  (`properties/nm-strongswan.c`) and charon-nm 6.0.4 (`nm_service.c`). They
  become an import file as above, so the same checks and report apply:
  `address` → `server`; `remote-identity` → `remote_id`; `local-identity` →
  `local_id`; `certificate` → `ca`; `usercert`, `userkey` → `cert`, `key`
  (read as whoever could choose the paths, never from `/etc/vpncell`);
  `user` → `eap_identity`; `remote-ts` → `remote_ts`; `ike`, `esp` → the
  proposals, if `proposal = yes` (else charon-nm ignores them);
  `method`: `cert` (and the old `key`) → `pubkey`, `eap-tls`, `psk`,
  `eap` → `eap-mschapv2` with `login = "interactive"`.
  - NetworkManager's `eap` takes any method the gateway wants; vpncell names
    one. `--auth eap-gtc` chooses the other, and the reason `eap-method`
    says when that is needed.
  - **No secret is read from NetworkManager.** A password is typed at `vpncell
    login`, or given with `--password-file`; a pre-shared key with
    `--psk-file`. `password-flags` says whether NetworkManager keeps the
    password: then it is no one-time code, and the profile gets
    `reuse_password = true`. "Always ask" (2) leaves it off.
  - **`certificate` is missing** in many connections: NetworkManager then
    trusts the system's CAs, vpncell never does (4.6.10 item 5). The import
    refuses and asks for `--ca FILE`. It also refuses a gateway's own
    certificate there: vpncell pins CAs.
  - **Refused, with the reason:** a `server-port` other than 500, keys on a
    smart card or in an SSH agent (`cert-source`, or the old `method`),
    `local-ts` without `virtual`, an unknown `method`, any other key not
    listed here.
  - **Not carried over, listed:** `encap` (vpncell uses UDP where there is a
    NAT), `ipcomp`, `virtual = no` (vpncell always asks for an address),
    `local-ts` with `virtual`, unused proposals, and the loose check of the
    gateway's identity: without `remote-identity` NetworkManager takes any
    identity if the certificate also has the address, vpncell expects the
    address itself.

## 11. Control socket protocol

- `/run/vpncell/control.sock`, `SOCK_STREAM`, mode `0660 root:vpncell`.
- Frames: 4-byte big-endian length + JSON (max 1 MiB). File descriptors travel
  as `SCM_RIGHTS` on the `sendmsg` that carries the frame's first byte.
- Every connection starts with `hello {version: 1}` → `{server_version, uid,
  admin}`. Unknown fields are ignored; unknown types get an error.

| Request | Who | Reply |
|---|---|---|
| `list` | any | profiles the caller may use: name, backend, state |
| `status {profile?}` | allowed users | state, exit IP, last handshake/connect, rx/tx bytes, SOCKS port, sessions (id, uid, pid, command, start time) |
| `up {profile}` / `down {profile, force, kill}` | allowed users | ok, or for `down` without flags: error listing the sessions |
| `exec {profile, argv, env, cwd, tty, term, winsize}` + fds | allowed users | the connection is handed to the session helper: `started {session_id}` (+ pty master fd), then `exit {code}` or `exit {signal}`; client → helper: `signal {sig}` |
| `socks {profile}` | allowed users | `{host:"127.0.0.1", port, username, password}` |
| `subscribe` | any | stream of `profile_changed {profile, state}` and `credentials_changed {profile}` events (only profiles the caller may use) |
| `import {name, files, options}` | root | report of kept/stripped/rejected items |
| `remove {profile, force, kill}` | root | take the profile down, delete its profile file and `secrets/<name>/`, free its index and SOCKS port (#17); without flags, error while it is up or has sessions |
| `reload` | root | re-read profile files |
| `login {profile}` (planned, §4.5.8) | allowed users | OpenConnect `interactive`/`sso` profiles: the login parameters from the profile (gateway URL, protocol, server pins, user group, user name, method), so the CLI can run `openconnect --authenticate` as the user; `already_up` while a login is in use (a cookie held or the unit active) |
| `login {profile, cookie, connect_url, fingerprint, resolve}` (planned) | allowed users | `already_up` while a login is in use (never replaces one); checks them against the profile (pin, `connect_url` host is the gateway or in `allowed_hosts`, `resolve` names that host), keeps the cookie and the caller's uid in memory only, brings the profile up; reply as for `up` |
| `login {profile}` for IKEv2 `interactive` profiles (§4.6.7) | allowed users | server, `eap_identity`, whether the password is reused; an error if the connection could not start anyway |
| `login {profile, secret}` | allowed users | as above for the cookie: `already_up` while a login is in use; the secret in memory only, one attempt; reply as for `up`, also when the profile is `login-needed` again |
| `tunnel_secret {profile}` (planned, internal) | root, only from the cgroup of `vpncell-openconnect@<profile>.service` (checked like `current`) | the cookie, `connect_url` and `resolve` for `oc-exec`; `not_found` when none is held (the unit then exits 2: login needed) |

**Login needed (planned, §4.5).** A new state `login-needed` (in
`list`, `status` and `profile_changed {profile, state: "login-needed"}`
on `subscribe`) means the profile cannot come up until a user logs in: no
cookie, the gateway refused it, or the login expired. The profile stays
fail-closed (no tun, so no route). Only `interactive`/`sso` profiles
enter this state; automatic logins log in again and show `connecting`.
An active tunnel is never `login-needed` (§4.5.5). `status` adds
`login_expires` (unix seconds) and, for `interactive`/`sso`, `login_user`
(who logged in) while a login is held, and `login_command` (`vpncell
login <profile>`, `interactive`/`sso` only) while one is needed; the
event carries `reason`
(`no-login`, `cookie-rejected`, `expired`; for IKEv2 `login-refused`,
`login-failed`, `login-used`, §4.6.7). Clients that do not know the
state treat it as a failure (the extension already does).

**The cookie** is a secret like the SOCKS password: it travels only in
`login` (client → daemon) and `tunnel_secret` (daemon → `oc-exec`, root),
never in a reply to any other request, an event, a log line, argv, the
environment or a file. `oc-exec` hands it to openconnect on a pipe as
stdin (`--cookie-on-stdin`).

`vpncell status --json` prints the `status` reply. Errors are
`{error: {code, message}}`. Limits: request size, per-uid exec rate,
256 open connections per uid (not for root; §12 item 49), idle timeouts. The SOCKS credentials are the only secret ever sent to a client
(the planned OpenConnect cookie goes the other way: from the client to the
daemon, and from the daemon only to its own unit).

## 12. Changes to and interpretations of the prompt

1. **Session TTY** (§8.2): new pty per session with the master sent to the
   client, instead of passing the client's controlling TTY to the child.
   Same user experience; job control works and the outer shell is untouched.
2. **Session helper process** (§8.1): the command's parent is a per-session
   helper in its own systemd scope, not the daemon. Without it a daemon restart
   would lose exit codes and systemd would kill the sessions with the service.
3. **OpenVPN as a systemd template unit** (§4.4), so it survives daemon
   restarts. The daemon still controls it; it is not "shelling out".
4. **Forced `dns-updown disable` and `disable-dco`** (§4.4): new in OpenVPN 2.7
   / kernel 7.0; not in the prompt.
5. **Split tunnel** (§10.1): there is no path to the host network from a
   namespace, so "split tunnel" can only *limit* what a profile reaches
   (`routing.routes`). Traffic outside the list is unreachable; it never
   goes direct.
6. **Privileged SOCKS ports and the fd store** (§7): not in the prompt;
   closes a port-squatting hole while the daemon is down and keeps the
   proxy reachable across restarts.
7. **SOCKS credentials stable across daemon restarts**, new at reboot (§7).
   The prompt allows them to change; keeping them avoids failed requests.
8. **Exit-IP probe is opt-in per profile** (`exit_ip_url`), because it
   contacts a third party through the tunnel.
9. **`down --force`** keeps the namespace (with only `lo`) while sessions live,
   so a later `up` gives those sessions network again. `--kill` stops their
   scopes.
10. **MV2** for the extension (§9.1).
11. **No `ProtectSystem`-style sandboxing for `vpncelld`**: a private mount
    namespace would hide `/run/netns` bind mounts from the host. The
    capability bounding set is still restricted.


### Changes made during the build

12. **Leak capture without a host firewall table** (§15.3). The build must
    not change this host's firewall chains, so no `inet vpncell_test` table
    is added. Captures run with `tcpdump` on the physical interface with the
    BPF filter `not (udp port <p> …)` for the UDP ports that `tailscaled`
    owns (read from `ss -ulpn`). Nothing else is filtered; leaks are found by
    test destinations, marker strings and non-VPN packets to the endpoint.
13. **Local lab over loopback** (§15.1). Lab servers use the same trick as
    the WireGuard backend: the server's tunnel device is created in the host
    namespace with its UDP socket on `127.0.0.1:<port>` and moved into the lab
    server namespace. No veth, address or route is added to the host.
14. **Daemon capabilities** (§13): the bounding set also needs
    `CAP_SETPCAP` (the session helper drops the bounding set),
    `CAP_CHOWN` (session pty owned by the user), `CAP_FOWNER` and
    `CAP_DAC_OVERRIDE` (root-only files under `/etc/vpncell` and `/run`).
15. **WireGuard keepalive** (§4.3): a peer without `PersistentKeepalive`
    gets 25 s, so that "time since last handshake" reflects tunnel health.
16. **`vpncell run` uses a pty** when stdin and stdout are terminals
    (`-t`/`-T` force it on or off); pipes and files are passed directly.
17. **Main thread pinned** (§6): `vpncelld` locks its main goroutine to the
    main thread, so a namespace worker can never wedge the main thread in a
    profile namespace.
18. **SIGHUP reloads profiles; no ignored signals** (§13). Ignored signal
    dispositions are inherited across `exec`, so the daemon must never
    `signal.Ignore` anything: a session would start with SIGHUP ignored and
    could not trap it. `ExecReload` sends SIGHUP.
19. **AppArmor and the session mount namespace** (§5, §8.3). Confined
    programs cannot connect to host path sockets from a session (AppArmor
    reports a "disconnected path"). The private mount namespace is required
    for per-profile DNS, so this is documented as a limitation instead.
20. **SOCKS serving starts after adoption** (§7, §13): listeners taken
    from the fd store are served only after the daemon has re-adopted the
    profiles, so a connection waiting in the backlog never sees a
    half-adopted profile (found by the restart test).
21. **SOCKS brings `on-use` profiles up** (§7): the first SOCKS request to
    a down profile with `autostart = "on-use"` brings it up, which is how
    the extension "uses" a profile. `manual` profiles fail the request.
22. **Leak rule for ICMP errors** (§15.3): ICMPv6 destination-unreachable
    errors that quote a UDP packet *from* the VPN port (the host's reply to
    server keepalives aimed at a closed client port) are not counted as
    leaks.
23. **Capture inside the test binary** (§15.3): `tcpdump`'s AppArmor
    profile on Ubuntu 26.04 refuses signals from other confined processes,
    so a capture started by the tests could not be stopped. The tests now
    capture with an `AF_PACKET` socket and write pcap themselves; the
    Tailscale exclusion (tailscaled's UDP ports) is applied in Go.
24. **Snap portal permission needs the user** (§9.4): pre-granting the
    WebExtensions portal permission over D-Bus from the build session was
    refused by the session's safety policy (it answers a consent dialog on
    the user's behalf). The user grants it once (README, "Snap Firefox");
    until then the snap browser tests fail with a clear "known failure"
    message.
25. **SOCKS answers "general failure" for every failed named request**
    (§7). With reply 0x04 (host unreachable) after a failed in-profile DNS
    lookup, Firefox treats the request as a DNS failure and then resolves
    the name itself through the host resolver (A/AAAA queries seen on the
    physical interface). With 0x01 it does not.
26. **Firefox's HTTPS-First looks names up outside the proxy** (§9.6).
    Firefox 161, default settings: every `http://` navigation in a mapped
    container makes Firefox query the host's HTTPS (type 65) record through
    the host resolver, for public and private names alike, although the tab
    uses SOCKS with `proxyDNS`. `https://` URLs do not. Turning off
    `network.dns.native_https_query` stops it (HTTPS-First stays on); with
    DNS-over-HTTPS enabled, HTTPS-First itself (`dom.security.https_first`)
    must also be off. No WebExtension API reaches these prefs, so vpncell
    provides `vpncell firefox-policy install [--strict]`, which adds locked
    prefs to `/etc/firefox/policies/policies.json` (read by the deb, tarball
    and snap Firefox). Installing it is a system-wide change to the user's
    Firefox, so the build session left it to the user, who decided
    (2026-11-24) that the package installs it by default: `postinst`
    installs it once (a marker in `/var/lib/vpncell` keeps an admin's
    later `firefox-policy remove` across upgrades), and `prerm` on removal
    takes vpncell's entries out again. `TestBrowserHTTPNameNoHostDNS`
    checks the real system configuration; the other browser tests set the
    same pref in their test profile.
27. **OpenVPN status through a cached management query** (§4.4): each
    management connection is logged by openvpn, so `state` and
    `load-stats` go over one connection and are cached for 10 s (the cache
    is bypassed while `up` waits for the first connection).
28. **OpenVPN unit capabilities** (§4.4): `CAP_NET_ADMIN CAP_SYS_ADMIN
    CAP_DAC_OVERRIDE`, `ProtectSystem=full`, `ProtectHome=yes`,
    `PrivateTmp=yes`, `Type=notify`. The hook also rewrites the profile's
    resolver files itself, so pushed DNS is right even while the daemon
    restarts.
29. **A connected OpenVPN profile without its tun device is broken** (§4.4):
    openvpn keeps running when its device is deleted, so status reports
    the tunnel missing when the management state is CONNECTED but the
    device is gone from the namespace, and the supervisor restarts the unit
    (found by the fail-closed tests; recovery takes about 5 s).
30. **Packaging with `dpkg-deb`** (§13, step 6): `packaging/build-deb.sh`
    builds the `.deb` from the Go binaries and the extension directly
    (no debhelper; Go modules are not packaged for offline builds). The
    maintainer scripts do what `dh_installsystemd --restart-after-upgrade`
    would: `prerm` does nothing on upgrade, `postinst` restarts the daemon,
    which adopts everything. On removal, `prerm` stops `vpncell.slice`
    (the implicit parent of `vpncell-sessions.slice`), the OpenVPN units
    and the daemon, then runs `vpncelld teardown` (namespaces, links,
    runtime files, per-user manifests). The NetworkManager drop-in lives
    in `/usr/lib/NetworkManager/conf.d/` (not a conffile). The package
    installs the Firefox policy of item 26.

### Changes after the build (issue run, 2026-11-26)

31. **Hello deadline in the client** (#8): systemd's fd store keeps the
    control socket listening while the daemon is stopped, so `client.Dial`
    waits for the hello reply with a deadline and checks the unit state
    (README "When the daemon is not running").
32. **OpenVPN state and log history** (#14): status reads `state all`
    (and, after a TLS error with a server reply, `log 500`) instead of
    `state`, to report why a tunnel does not connect.
33. **ping in sessions** (#10): `ping_group_range` copied from the host
    into each namespace; `/usr/bin/ping` bind-mounted `nosuid` in the
    session mount namespace (DECISIONS.md, "ping in profile sessions").
34. **Session identity** (#12): sessions get `VPNCELL_SESSION`; the daemon
    records each session's parent (the caller's session at `exec`) for
    nesting chains. It finds a caller's session from the systemd scope in
    `/proc/<pid>/cgroup` and its network from `/proc/<pid>/ns/net`. The
    latter needs ptrace read access, which the daemon lacks (no
    `CAP_SYS_PTRACE` in its bounding set, and none is added): the `stat`
    runs on a throwaway thread with fsuid/fsgid set to the caller's
    (`PTRACE_MODE_READ_FSCREDS` then sees the same user). The scope's name
    alone proves nothing: a user's own systemd manager starts scopes with
    any name. So the session must also belong to the caller's user, or the
    caller must be root (#137; DECISIONS.md "Whose session a caller is
    in").
35. **`remove` and vanished profiles** (#17). `remove` refuses while the
    profile is up or has sessions; `--force` takes it down (sessions keep
    running without network), `--kill` ends the sessions. It deletes only
    `profiles.d/<name>.toml` and `secrets/<name>/`; config files a
    hand-written profile keeps elsewhere are named in the reply, not
    deleted. `reload` no longer orphans a profile whose file is gone while
    it is in use: it takes it down like `remove --force`. A file that is
    still there but no longer loads (a typo while editing) keeps the
    running version, with an error in the journal, so an edit cannot cut a
    live tunnel. The namespace of a removed profile stays while its
    sessions run and is deleted after the last one exits. At daemon start,
    a namespace without a profile has its OpenVPN unit stopped and its
    links deleted. While sessions of a removed profile run, `import`
    refuses its name (#137): they would get the new profile's network
    (DECISIONS.md "Importing the name of a removed profile").
36. **`import --replace` keeps settings** (#16). The daemon parses the old
    profile and carries over `autostart`, `[access]`, `[dns]` (same
    backend only), `[routing]`, `[socks]`, `[status]` and `[security]`
    unless the request sets them; the CLI sends `$SUDO_USER` as a default
    for new profiles only. Secrets are written to
    `secrets/.<name>.new`, the profile is validated, the old folder is
    renamed to `secrets/.<name>.old`, the new one into place, and the
    profile file written; if that fails, the old folder is put back.
    Imports are serialized. If the old profile file does not load or
    cannot be read, `--replace` refuses before it writes anything (#137):
    a new file without the old `[access]`, `[routing]` or `[socks]` could
    let more users in or reach more.
37. **Reconnect signal only when connected** (#31). After a host network
    change the OpenVPN backend asks the management socket for `state` and
    sends `SIGUSR1` only when it is `CONNECTED`. A connecting or waiting
    openvpn resolves the remote on its next attempt anyway, and a signal
    during its restart pause started the pause again, so steady host
    network churn kept it from ever connecting.
38. **Host network watcher stays subscribed** (#30). The netlink library
    closes an address or route subscription when a receive fails (for
    example `ENOBUFS` after a burst of events); the watcher then ended
    silently. Now each subscription logs the library's errors
    (`address watch error` / `route watch error`), and when it ends or
    cannot be made the daemon logs it and subscribes again after 2 s
    (doubling up to 1 min while it keeps failing). After a new
    subscription the address set is seeded again and one change is
    reported, since changes may have been missed. Errors caused by closing
    the subscription on shutdown are not logged. The addresses are listed
    before and after subscribing (#137): a difference is reported as a
    change, because the update of an address that is already in the seed
    looks like a lifetime refresh. If a list fails, the watcher subscribes
    again as above instead of going on with an empty seed, which hid the
    loss of an address. IPv6 link-local addresses are left out of both
    lists.
39. **Identity conflicts with NetworkManager** (#19). `internal/conflict`
    reads NetworkManager's `ActiveConnections` over the system bus
    (`GetSettings` of each active VPN connection; read-only, 3 s timeout,
    cached 15 s) and the host namespace's WireGuard devices (wgctrl,
    vpncell's own `vpnwg*` excluded). It compares the SHA-256 of the
    profile's client certificate (DER) with each active NM OpenVPN
    connection's `cert` file (same subject CN: weaker warning), and the
    profile's WireGuard public key with the host devices' keys. Warnings
    are in `status` (`warnings`, not while down), in `up`'s reply and in
    the import report. Paths from NetworkManager are opened non-blocking
    and read only if they are regular files of at most 1 MiB, since any
    local user can create connections; key files are never read.
40. **`import --from-nm`** (#18). The CLI (root) reads the connection over
    the system bus (`ListConnections`, `GetSettings`; `GetSecrets` only
    for a secret stored in the connection: the OpenVPN password, the
    WireGuard private key and preshared keys) and builds what a file
    import would send: OpenVPN `vpn.data` is mapped key by key to
    directives (`internal/nmimport`; unknown keys fail the import), with
    fixed file names (`ca.pem`, …) whose contents come from NetworkManager's
    paths, read as whoever could choose them (#134, DECISIONS.md "Files an
    import reads"); WireGuard settings become a wg-quick file. The daemon's import
    is unchanged, so the allowlist and report are the same as for files.
41. **Popup exit IP** (#36). The exit IP column is gone: the IP shows under
    the state pill when the daemon probed one (`[status] exit_ip_url`);
    a connected profile without it has a tooltip naming the setting.
42. **Toolbar badge per tab** (#37). The badge is set per tab from the
    tab's container (`badgeFor` in `view.ts`, built on the proxy
    decision): none when direct, the profile initial in green/amber/grey
    for up/connecting/down, red `!` when blocked or failed. It is updated
    on `tabs.onActivated`, `onUpdated` (Firefox resets it on navigation),
    `onCreated` and every state change (coalesced to one pass over all
    tabs per 100 ms). The global badge `!` is gone; the default title
    still lists blocked profiles, and notifications are unchanged.
43. **Popup sections** (#34). Up/Down acts on a profile, so it moved from
    the container rows to one card per profile (profiles that containers
    use first), with the tunnel details shown once per profile and a
    "Used by" line. Container rows keep only the dropdown; a container
    mapped to a profile without a card (unknown, not allowed) says it is
    blocked there.
44. **Current tab first** (#35). The popup asks `tabs.query({active,
    currentWindow})` for the tab it was opened for and shows a "This
    tab" line first (container → profile and state, or "connects
    directly" for default tabs and private windows); in the container
    list that container comes first, highlighted.
45. **Popup dark mode** (#38). All popup colours are CSS variables on
    `:root`, redefined under `@media (prefers-color-scheme: dark)`;
    `color-scheme: light dark` makes form controls follow, and `body`
    sets its own background and text colour. A unit test keeps colours
    out of the rules.
46. **Container icons** (#39). The popup shows each container's icon
    (`ContextualIdentity.iconUrl`, `resource://usercontext-content/…`,
    which extension pages can load) tinted with `colorCode`. The icons use
    `context-fill`, which an `<img>` in an extension page does not get
    (it renders black), so the SVG is a CSS mask over the colour. Only
    Firefox's own icon URLs are used; otherwise a colour dot.
47. **Popup header** (#40). The daemon state is a header bar with a status
    dot (red bar with "not reachable — mapped containers are blocked"
    when it is down). The "Only Multi-Account Containers can be mapped"
    footer moved to an ⓘ tooltip in the header; it stays visible only in
    the empty state (no containers).
48. **SOCKS drain on stop** (#145, §7, §13). On SIGTERM the daemon first
    stops accepting on every SOCKS listener (it closes only its own handle;
    the descriptor stays in the fd store), then waits up to 5 s for the
    requests in progress: handshakes, and relays that started less than 2 s
    ago. Only then does it close the namespace factories. Before this, a
    connection accepted between SIGTERM and exit got reply `0x01` (factory
    closed) or was reset. Firefox showed `proxyConnectFailure`. A restart
    with no requests in progress waits about 10 ms. `SIGKILL` and crashes
    still drop the connections the old process had accepted.
    The extension had a second gap: on `daemon_up` it cleared every
    profile's cached SOCKS credentials before fetching them again, so a
    request made during those round trips failed closed ("no
    credentials"). It now keeps the old credentials until the new ones
    arrive. The proxy refuses stale credentials, so this still fails
    closed.
49. **One client cannot take the daemon from the others** (#136, §7, §11).
    - A panic while serving a control or SOCKS connection is logged with
      its stack and ends only that connection (`status` shows the profile
      as `failed: internal error` instead). Locks that such code holds are
      released with `defer`, since a daemon that hangs on a lock is worse
      than one systemd restarts. The daemon's own loops (supervision, host
      network watcher) have no recover: a panic there still restarts it.
    - A user can have 256 control connections open; root is not limited. A
      frame's buffer grows with the bytes that arrive, not with the length
      its header declares.
    - User and group lookups for the access check run without the
      daemon's lock, so a slow LDAP or sssd server delays only the client
      that asked.
    - SOCKS connections that have not logged in have their own budget. When
      it is full, the oldest is reset to make room, but not in its first
      50 ms: until then the accept loop waits, so a burst of real clients
      is slowed down and not cut. Measured with 512 places and 100 ms, a
      flood of 4600 connections per second made real clients wait behind it
      (up to 4.7 s per request); with 2048 places and 50 ms the flood
      reached 24 000 per second and the slowest request took 0.1 s. There is
      no per-source limit: every local client has the source 127.0.0.1. Every connection that ends without a
      login is reset rather than closed, because a client that keeps its end
      open would otherwise keep a local port, and those run out too.

## 13. Lifecycle

- **Unit** `vpncelld.service`: `Type=notify`, `Restart=on-failure`,
  `FileDescriptorStoreMax=256`, `FileDescriptorStorePreserve=yes`,
  `RuntimeDirectory=vpncell`, `RuntimeDirectoryPreserve=yes`,
  `CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SETUID CAP_SETGID
  CAP_NET_BIND_SERVICE CAP_KILL`.
- **Start:** if `/run/vpncell/booted` is missing (first start since boot),
  remove leftovers: `/run/netns/vpncell-*` without a profile, host-namespace
  `vpnwg*`/`vpntun*` links, `vpncell-openvpn@*` units (planned: also
  `vpnoc*` links and `vpncell-openconnect@*` units, §4.5.7; `vpnik*` links
  and XFRM entries in vpncell's `if_id` range, §4.6.6), then create the marker
  and start `autostart = "boot"` profiles. Otherwise **adopt**: for each
  `vpncell-*` namespace with a valid profile, find its tunnel (wgctrl inside
  the namespace, or the OpenVPN unit and management socket), take back the
  SOCKS listeners from the fd store, read the credentials, list session
  scopes. Anything that cannot be adopted is torn down. Running shells are
  never touched; they hold their own namespace references.
- **Upgrade:** `dh_installsystemd --restart-after-upgrade` restarts the
  daemon without stopping it first, so profiles and sessions stay up (adopt
  path).
- **Uninstall** (`prerm remove`): stop `vpncell-sessions.slice`, all
  `vpncell-openvpn@*` units and the daemon (with `down --kill` semantics),
  delete namespaces and links, remove the system native messaging manifest.
  `/etc/vpncell` is removed only on purge.
- **NetworkManager:** the package installs
  `/etc/NetworkManager/conf.d/vpncell.conf` with
  `unmanaged-devices=interface-name:vpnwg*;interface-name:vpntun*`, so NM never
  touches tunnel devices during the short time they exist in the host
  namespace. (Ubuntu-specific; lives in `internal/platform` and `packaging/`.)
- **Logging:** journal with sd-daemon priority prefixes. Secrets are wrapped
  in a type whose `String()`/`MarshalJSON()` return `<redacted>`; a test
  greps the journal for the test secrets.

## 14. In-namespace nftables (second layer)

```
table inet vpncell {
  chain output  { type filter hook output  priority 0; policy drop;
                  oifname "lo" accept; oifname "<tun>" accept; }
  chain input   { type filter hook input   priority 0; policy drop;
                  iifname "lo" accept; iifname "<tun>" accept; }
  chain forward { type filter hook forward priority 0; policy drop; }
}
```

Matched by interface *name*, so a recreated tun with the same name stays
covered. Installed with `google/nftables` inside the namespace before the
tunnel comes up. `security.nftables = false` exists only so the tests can show
that fail closed holds without it.

## 15. Tests

### 15.1 Test environment (from the inspection on 2026-11-24)

**Test VM `free-vm`** (Debian 12, Docker, `/opt/vpn-lab/docker-compose.yml`):

- wg-easy 15 (plain kernel WireGuard), `[<VM IPv6>]:51820`,
  clients `10.8.0.0/24` + `fdcc:ad94:bacf:61a4::cafe:0/112`, client
  `AllowedIPs = 172.30.0.0/16`, no DNS pushed. Two clients exist.
- OpenVPN 2.x server (d3vilh image), UDP6 1194, `10.0.70.0/24`, topology
  subnet, pushes `route 172.30.0.0/16`, **no DNS and no IPv6**. One client
  exists.
- Services: `whoami` at `172.30.1.10` (via WG) and `172.30.2.10` (via OVPN);
  iperf3 at `.11`; nginx at `.20`. **The overlap case already exists:**
  `172.30.0.80` is DNATed by each VPN server to its own page ("vpn-lab:
  WireGuard" vs "vpn-lab: OpenVPN"), and both VPNs route `172.30.0.0/16`.
  This is the VM's equivalent of the prompt's `10.99.0.0/24`.
- Internet egress: **IPv6 only**. The VM has no public IPv4 and no Cloud NAT;
  `curl -4 ifconfig.me` times out on the VM. Docker NAT66s the service
  networks, and wg-easy NAT66s its clients.
  **Update (2026-11-28):** the VM now has IPv4 egress too (`curl -4
  ifconfig.me` on the VM answers). Firefox and SOCKS clients may exit over
  IPv4; the tests accept the VM's IPv4 exit address, learned through
  `vm-wg`'s tunnel and checked to differ from the host's.
- Admin UIs work from this host over the tailnet (`http://free-vm:51821`,
  `http://free-vm:18080`); the wg-easy API accepts HTTP basic auth and the
  openvpn-ui login works. Tests read the credentials from `.env` at runtime.

**Local lab on this host (proposed, test-only):** a Go test harness creates
extra namespaces that act as VPN *servers*, each with its own service
behind `10.99.0.0/24` (a responder at `10.99.0.10` that reports which server
it is, and a DNS responder at `10.99.0.53` that gives different answers for
the same name). Two WireGuard servers and two OpenVPN servers, reached over a
test-only veth into the host namespace. The profile namespaces still contain
only `lo` and the tunnel. This gives exact `10.99.0.0/24` overlap for
WG+WG, OVPN+OVPN and WG+OVPN, DNS tests, and the thread-safety stress test,
fast and repeatable, without changing the VM. The VM covers the real-world
part: IPv6-only endpoints, internet exit IP, and the packet-capture leak
tests on `ens18`.

### 15.2 What the VM is missing (review decision: items 1, 2 and 4 approved, item 3 not)

1. **No DNS server behind either VPN, and neither pushes DNS.** Needed for
   the DNS tests and the "same hostname, different server" browser test
   against real tunnels. Proposal: one small DNS container per service network
   (for example `172.30.1.53` and `172.30.2.53`) that answers
   `web.vpn-lab.test → 172.30.0.80` on both and `whoami.vpn-lab.test` with
   different addresses on each side; wg-easy client DNS and OpenVPN
   `push "dhcp-option DNS …"` pointing to them.
2. **The OpenVPN tunnel has no IPv6, and the VM has no IPv4 egress**, so an
   OpenVPN profile cannot reach the internet at all; the exit-IP check
   (`curl https://ifconfig.me`) works only for WireGuard (exit
   the VM's IPv6 address). Proposal: enable `server-ipv6` plus NAT66 in the
   OpenVPN container (or add Cloud NAT for IPv4). Without it, OpenVPN exit
   checks use `whoami`'s `RemoteAddr` instead.
3. **One server per VPN type.** Two WireGuard profiles against the same
   wg-easy reach the *same* servers, so the overlap test for WG+WG and
   OVPN+OVPN cannot run against the VM. The local lab covers it; a second
   wg-easy and OpenVPN on the VM would be needed only if you want that case
   on real internet paths too.
4. New VPN clients (one more per type) will be created through the admin UIs,
   which DECISIONS allows.

### 15.3 Leak capture and Tailscale

Captures on the physical interface (`ens18`) must ignore Tailscale's own
traffic without hiding real leaks:

- tailscaled marks all its sockets with fwmark `0x80000/0xff0000` (that is
  what the host's `ip rule 5210` matches). A **test-only nftables table**
  (`inet vpncell_test`, separate from Tailscale's chains, removed afterwards)
  copies to `nflog` every outgoing packet on `ens18` whose mark is *not*
  `0x80000`, and the test captures `nflog:<group>`. Tailscale's packets
  never reach the capture; nothing else is filtered out. No vpncell code sets
  `SO_MARK` (checked by the lint test).
- Background host traffic (apt, snapd, the user's own Firefox) still
  appears. The tests therefore look for **markers**: random hostnames
  (`leak-<random>.vpn-lab.test`) and dedicated destinations used only by the
  test. A leak is any packet that carries a marker or goes to a test
  destination outside the tunnel. Additionally, every packet to the VPN
  endpoint must be UDP to 51820/1194.
- The host's routing tables, `ip rule`s and Tailscale chains are never
  modified. The VM's tailnet address is never used as an endpoint.

### 15.4 Test list (mapped to the required tests)

Every scenario runs with WG, OVPN and WG+OVPN profile sets. Root integration
tests are Go tests behind a build tag (`-tags=integration`), run with `sudo`.

| Required test | How |
|---|---|
| Isolation | Two profiles, each with its own shell and container, fetch `10.99.0.10` (local lab) and `172.30.0.80` (VM) at the same time; each sees its own server. |
| Fail closed | Delete or down the tunnel interface; shell and container requests fail; capture on `ens18` shows only encrypted packets to the endpoint. Run with nftables on and off. |
| DNS | Queries from shells and SOCKS reach only the profile's DNS (lab DNS logs + capture); nothing to `127.0.0.53`, avahi or `ens18` in plaintext. |
| Privileges | In a session: uid/gid/groups match the caller, `CapEff/CapPrm/CapBnd/CapAmb` = 0, `NoNewPrivs: 1`, `setns` into the host namespace fails with `EPERM`. |
| Access control | A second test user, in group `vpncell` but not in the profile's list: `exec` and `socks` are refused; a user outside `vpncell` cannot connect at all. |
| Thread safety | Thousands of concurrent SOCKS connections across 4 profiles to the overlapping `10.99.0.10`; every response must name the right server; the `SIOCGSKNS` mismatch counter must stay 0. Also run with `GOMAXPROCS=1` and with forced GC. |
| Browser | Go WebDriver client → geckodriver, snap and tarball Firefox, headless. Containers are created through Marionette's chrome context; the mapping is set through the real popup page. Exit/identity per container; daemon stopped → error page, no direct packets. |
| No sharing between containers | Two containers, same hostname (`web.vpn-lab.test`), different profiles, loaded at the same time and repeatedly; each sees its own page. |
| Default tabs and private windows | Direct (they see the host's normal path), regardless of mappings. |
| No host or LAN access | From a shell and a container: host `127.0.0.1` dev server, `127.0.0.53`, the host's LAN address, LAN gateway are unreachable; nftables on and off. |
| Import safety | Fixture configs with every rejected directive; a canary hook (`up /tmp/canary`) must never run; reports must list what was stripped. |
| Daemon restart | `systemctl restart vpncelld` during a running shell (with `ping`/`curl` loop) and a container page load loop; both keep working; capture shows no leak. Also `kill -9` the daemon. |
| `down` with sessions | refuse (lists sessions), `--force` (sessions alive, no network; `up` restores it), `--kill` (sessions gone). |

Plus unit tests and fuzzing for the importers, protocol framing and SOCKS
parsing, and an extension unit test for the decision function
(mapped/unmapped/default/private/daemon down/exception).

### 15.5 Test lab for the next backends (planned 2026-11-28)

The next backends are OpenConnect, Cisco AnyConnect first (#58, with
interactive logins in #59), then IPsec IKEv2 with strongSwan (#60). See
DECISIONS.md "Next backends". This section plans how to test them against
real servers, not against assumptions.

**Principle.** The part vpncell owns is the same for every vendor: moving
the tun or XFRM interface into the namespace, the hook's environment,
addresses, routes and DNS, the login and cookie handoff, reconnects, daemon
restarts and leaks. Free, self-hosted servers test all of that: **ocserv**
(AnyConnect-compatible) and **strongSwan**/**libreswan** (IKEv2). Vendor
differences (login forms, GlobalProtect's portal and gateway steps) live
inside `openconnect` and `charon`. Vendor appliances only check interop,
so they are optional.

**Where each piece runs:**

| Place | What runs there | Limits |
|---|---|---|
| Local lab (this host, namespaces, §15.1) | 2 × ocserv 1.3, ocserv 1.6 + Dex for SSO, 2 × strongSwan, 1 × libreswan, optional FreeRADIUS | No Docker or libvirt networks and no nested VMs on this host; only the lab's test veths. Host routing, `ip rule`s and firewall stay unchanged. Lab SAs and policies live in lab namespaces. |
| Test VM `free-vm` (gcloud e2-micro, Docker) | 1 × ocserv (built 2026-12-06 from Debian 12's ocserv 1.1.6, `test/lab/vm-ocserv/`), 1 × strongSwan, next to wg-easy and OpenVPN | 1 GB RAM, about 440 MB free on 2026-11-28, no `/dev/kvm`: small containers only (limit about 64 MB each). Gives the real IPv6 internet path, exit IP and leak captures. Changes follow the VM rules (backups, README note). |
| Homelab (Proxmox), created by the user | Keycloak, Cisco ASAv, Windows Server RRAS (#63) | Reached over the LAN from this host. Interop only; nothing in `make itest` depends on them. |
| Larger gcloud VM, on demand (#64) | Pay-as-you-go FortiGate or Palo Alto VM-Series | Only for checks the homelab cannot do, because the vendor's free option does not allow them. The user decides each time; create, test and delete the same day. |

**Shopping list: software.** Versions are what Ubuntu 26.04 has on
2026-11-28, unless the row says otherwise. `test/scripts/lab-setup.sh`
installs the local lab's part on this host (2026-11-29, the "Installed by"
column); `lab-setup.sh --check` changes nothing and verifies the versions,
the masked units, and that no lab server runs or listens in the host
namespace. Everything it builds or unpacks goes under `/opt/vpncell-lab/`:
no files in `/usr` or `/usr/local`, no systemd units, no file capabilities.
apt packages are installed with `--no-install-recommends`, and the script
refuses an install that would remove a package.

| Software | Where | Source | Installed by | License | Why |
|---|---|---|---|---|---|
| openconnect 9.12 | this host (client) | Ubuntu universe | present; `lab-setup.sh` checks it | LGPL-2.1 | The client: `--authenticate`, `--cookie-on-stdin`, `--external-browser`, `--script`. Debian has 9.21; move only if 9.12 lacks something. |
| ocserv 1.3.0 | local lab, `free-vm` | Ubuntu universe; Debian 12 container on the VM | present; `ocserv.service` and `ocserv.socket` masked | GPL-2.0 | AnyConnect server: password, certificate, TOTP, RADIUS, DTLS, IPv6. |
| ocserv 1.6.0 | local lab: `/opt/vpncell-lab/ocserv-1.6.0/sbin/ocserv` | Source tarball from infradead.org, sha256 pinned, PGP signature checked (key `1F42 4189 05D8 206A A754 CCDC 29EE 58B9 9686 5171`, as in Debian's `signing-key.asc`); built with meson, `-Doidc-auth=enabled`, no systemd, PAM or RADIUS | `lab-setup.sh` | GPL-2.0 | OIDC browser mode (`auth = "oidc[config=…,mode=browser]"`) for SSO tests (OC6, #87); added in 1.6.0 (2026-10-16), needs GnuTLS ≥ 3.8.2 (Ubuntu: 3.8.12). `ocserv -t` accepts that config. Built against GNU readline: `occtl` 1.6.0 does not compile against libedit. |
| Dex v2.45.1 | local lab: `/opt/vpncell-lab/bin/dex` | Built from the tag (commit pinned) with the host Go 1.26 | `lab-setup.sh` | Apache-2.0 | Small OIDC provider with static test users for automated SSO tests (OC6). `go install` does not work (the module path has no `/v2`). **Open:** v2.46.x, the newest release, needs Go 1.27, which Ubuntu 26.04 does not have; move when it does. |
| openconnect 9.12 `tests/fake-*-server.py` (Cisco multi-certificate, F5, Fortinet, GlobalProtect, Juniper, Juniper SSO) | local lab: `/opt/vpncell-lab/openconnect-tests/` | Signed upstream tarball (sha256 pinned, key `BE07 D9FD 5480 9AB2 C4B0 FF5F 6376 2CDA 67E2 F359`); each script's sha256 pinned. Dependencies from apt: `python3-flask`, `python3-openssl`, `python3-xmltodict` | `lab-setup.sh` (also a start and stop test on 127.0.0.1) | LGPL-2.1 | Protocol stubs for OC8 (#89). They import no local helper modules. The Cisco stub only runs with `--enable-multicert --cafile`. Several run Flask with `debug=True` (Werkzeug debugger and reloader): bind them to loopback or a test namespace only; stop the reloader's child too. |
| oathtool 2.6.14 | test harness | Ubuntu | present | GPL-3.0 | TOTP codes for OTP tests. |
| strongSwan 6.0.4: `charon-systemd`, `strongswan-swanctl`, `libcharon-extra-plugins` | this host (client), local lab | Ubuntu universe | present; `strongswan*.service` and `ipsec.service` masked | GPL-2.0+ | IKEv2 client and responders, EAP methods, XFRM interfaces. Ubuntu's `/etc/strongswan.d/charon/resolve.conf` has `load = yes`: lab and backend configs must not load the resolve plugin (it would edit the host's DNS). |
| strongSwan | `free-vm` | Debian 12 container | – | GPL-2.0+ | IKEv2 responder on the real internet path. |
| libreswan 5.2 | local lab: `/opt/vpncell-lab/libreswan-5.2/usr/libexec/ipsec/pluto` | Ubuntu's `.deb` (5.2-2.2ubuntu2, sha256 pinned) from `apt-get download`, unpacked with `dpkg-deb -x`: no maintainer scripts; its unit, tmpfiles, logrotate and PAM files are dropped. Libraries from apt: `libldns3t64`, `libevent-pthreads-2.1-7t64`, `libnss3-tools` | `lab-setup.sh` | GPL-2.0 | Second IKEv2 implementation for interop (IK5, #96). The package conflicts with `strongswan-libcharon`, so apt cannot install it. Never run `pluto` in the host namespace; it needs explicit `--rundir`, `--nssdir`, `--secretsfile` and `--ctlsocket` in lab paths (the defaults are `/run/pluto` and `/etc/ipsec.d`). `libnss3-tools` (`certutil`, `pk12util`) makes pluto's NSS database (IK5). pluto runs its helpers from `/usr/libexec/ipsec`, which does not exist here: the lab lays the unpacked ones over `/usr/libexec` in pluto's own mount namespace. |
| nftables 1.1.6, tcpdump 4.99.6, iproute2 6.19.0, python3 3.14 | this host, inside lab namespaces | Ubuntu | present; `lab-setup.sh` installs them if missing | various | NAT inside lab namespaces (IK4), captures, namespaces. |
| FreeRADIUS 3.2.8 (optional) | local lab | Ubuntu | not installed | GPL-2.0 | RADIUS behind ocserv and EAP-RADIUS behind strongSwan. |
| Keycloak (optional) | homelab VM | Upstream release | – (the user) | Apache-2.0 | Realistic SSO with TOTP MFA, SAML for the ASAv. |

The scripted Dex login (OC6) uses the existing webdriver and Firefox setup
or a Go HTTP client; nothing more is installed for it.

**Shopping list: VMs.**

| VM | Where | Size | For | Needed? |
|---|---|---|---|---|
| `free-vm` (existing) | gcloud | e2-micro, unchanged | ocserv + strongSwan containers (#61, #62) | yes |
| `lab-idp` | homelab | 2 vCPU, 2–4 GB RAM, 10 GB, Debian 13 | Keycloak: SSO + MFA, SAML for the ASAv | recommended; created 2026-11-29, setup notes in [test/lab/README.md](../test/lab/README.md#lab-idp-keycloak) |
| `cisco-asav` | homelab | 1 vCPU, 2 GB RAM, 8 GB (qcow2) | Real AnyConnect headend: Cisco login forms, DTLS, SAML | optional; needs a Cisco account with download rights; 100 kbps without a license, AnyConnect sessions without a license uncertain |
| `win-ikev2` | homelab | 2 vCPU, 4 GB RAM, 40 GB | Windows Server 2025 evaluation (180 days, free) with RRAS: IKEv2 interop | optional |
| FortiGate pay-as-you-go | gcloud, on demand | about 2 vCPU / 4 GB | Fortinet IKEv2 dial-up interop | only if a user asks |
| Palo Alto VM-Series pay-as-you-go | gcloud, on demand | at least 2 vCPU / 6.5 GB | GlobalProtect interop | only if a user asks |

**Homelab VMs as built:** [test/lab/README.md](../test/lab/README.md)
records each homelab VM (versions, contents, checks). Addresses and test
accounts stay in env files outside the repository.

**Not on the list:** FortiGate-VM's free trial (low encryption only:
neither SSL VPN nor AES IPsec works, so it tests nothing useful); Ivanti
Connect Secure and F5 BIG-IP (trial only through sales, for existing
customers, or a paid lab license); Cisco's own Linux client (cannot run
per namespace, see #58).

**Real-world check.** Before an OpenConnect release, one run against a real
Cisco ASA or FTD gateway of a volunteer user.

### 15.6 Tests for the next backends

| Backend | Test | How |
|---|---|---|
| Both | Isolation and overlap | New profiles together with WireGuard and OpenVPN profiles on `10.99.0.0/24`; each sees its own server. |
| Both | Host unchanged | `ip rule`, `ip route show table all` and `nft list ruleset` in the host namespace are the same before, during and after; for IKEv2 also `/proc/sys/net/core/xfrm_acq_expires`, with charon-systemd installed and `strongswan.service` masked (4.6.4), and every SPD policy in `ip xfrm policy` has a vpncell `if_id`, apart from charon's per-socket policies on its own IKE sockets (`socket in/out`; §4.6.1). |
| Both | Leaks | Capture as in §15.3: to the gateway only TCP/UDP 443 (OpenConnect) or UDP 500/4500 or ESP (IKEv2); test markers never outside the tunnel. |
| Both | Daemon restart | Restart and `kill -9` of `vpncelld` during traffic; the tunnel stays, the daemon adopts it. |
| OpenConnect | Hook | The tun is moved into the namespace and stays there across reconnects; IPv4 and IPv6 addresses, the profile's routes, pushed DNS and search domain; split include and exclude routes are reported in `status`, not applied (§4.5.4). |
| OpenConnect | Transport | DTLS; with UDP 443 blocked in the lab, fallback to TLS only. |
| OpenConnect | Logins | Certificate; password file; password + TOTP (`oathtool`); SSO against ocserv 1.6 + Dex with a scripted browser. The cookie never appears in `ps`, the journal or `/run/vpncell`. |
| OpenConnect | Login needed | Expired or refused cookie: the profile goes to "login needed", stays fail-closed, and `vpncell status` and the popup show it. |
| IKEv2 | XFRM interface | The interface is in the profile namespace; from inside it, `ip xfrm state` shows nothing and no key material is readable. |
| IKEv2 | Configuration payload | Virtual IP, DNS and routes applied in the namespace by vpncell; charon installs no routes, rules or virtual IPs on the host. |
| IKEv2 | Auth | Certificates, PSK, EAP-MSCHAPv2, EAP-TLS. |
| IKEv2 | Network | NAT-T through a lab NAT; rekey; DPD; host network change. |
| IKEv2 | Interop | libreswan responder; optionally Windows RRAS on the homelab. |

## 16. Open risks

1. **Snap Firefox native messaging.** Depends on Ubuntu's WebExtensions
   portal patch, the pref `widget.use-xdg-desktop-portal.native-messaging`
   (needs checking in the snap's defaults; Mozilla bug 1930119 shows it has
   broken before), and a one-time permission dialog. If the portal path fails
   on 26.04, the fallback is a documented manual step; there is no way around
   the portal for a confined snap.
2. **Fail-closed proxy in Firefox.** Firefox goes direct if the extension is
   not running, and historically when `proxy.onRequest` returned an invalid
   result (bug 1528873). The design avoids invalid results and exceptions,
   and step 4 must prove with captures that a mapped container never goes
   direct when the proxy fails, at startup and across daemon restarts. The
   "extension not running" case stays a documented limitation.
3. **WebRTC policy choice** (§9.6) may need `proxy_only`, which breaks WebRTC
   in default tabs.
4. **OpenVPN 2.7 specifics** (DCO default, `dns-updown`, the `dns_*`
   environment of the hook) are handled by forced options but untested so far.
5. **Session limitations:** no `sudo` inside profiles; programs that call
   resolved over the system D-Bus resolve through the host.
6. **Tailscale exit node:** if the user enables one, VPN endpoint packets
   (already encrypted) go through Tailscale. Not a leak, documented.
7. **Test VM gaps** (§15.2): DNS and IPv6-in-OpenVPN need a server-side
   change, and I will ask first.

## 17. Other platforms: Windows and macOS (approved 2026-11-29)

**Status: approved by the user on 2026-11-29** for issues #69 and #70.
The decisions are listed in §17.13 and in DECISIONS.md "Supported
platform". No Windows or macOS platform code is written before this
section is merged to `main`. §1–§16 are the Linux design and are not changed by this
section. Targets: Windows 11 (x64 and arm64), primarily through WSL2
(§17.4), and macOS 15 Sequoia or later (Apple silicon and Intel). Facts
were checked on 2026-11-28 and 2026-11-29; links are to vendor
documentation or project source.

### 17.1 What the Linux design relies on, and what is missing

The Linux guarantees come from three kernel features. Neither Windows nor
macOS has an equivalent of its own. On Windows, WSL2 provides them by
running a real Linux kernel (§17.4); the Windows column below is about
Windows itself:

| Linux mechanism | Gives | Windows 11 | macOS |
|---|---|---|---|
| Network namespace per profile (§4.1) | own routing table (overlap), fail closed by construction, confined terminals | none usable: one routing table per host | none: one routing table; no namespace or VRF in xnu (Apple says nothing explicitly; nothing in the sources suggests one) |
| Private mount namespace (§5) | per-profile `resolv.conf` for every program | none | none; `getaddrinfo` asks `mDNSResponder` over IPC ([Apple DTS](https://developer.apple.com/forums/thread/773337)), `/etc/resolver/*` is host-wide per domain ([resolver(5)](https://keith.github.io/xcode-man-pages/resolver.5.html)) |
| Privileged ports, systemd fd store (§7) | no local user can squat a SOCKS port, even while the daemon restarts | no privileged ports (none documented); no fd store | binding 127.0.0.1 below 1024 still needs root (only wildcard binds were opened up in Mojave, [Apple DTS](https://developer.apple.com/forums/thread/674179)); launchd can own listening sockets ([launchd.plist(5)](https://keith.github.io/xcode-man-pages/launchd.plist.5.html)) |

Name lookups are the hardest part on both systems. Programs resolve
through a system service, not from their own process: the DNS Client
service (`dnscache`) on Windows, `mDNSResponder` on macOS. So a filter per
process never sees the lookup. Mullvad's driver documents this for
Windows: from the network's point of view "all DNS requests are made by a
particular instance of svchost"
([win-split-tunnel README](https://github.com/mullvad/win-split-tunnel/blob/main/README.md)).
A per-profile resolver is possible only for traffic that vpncell resolves
itself: SOCKS requests with remote DNS, as on Linux (§5, last bullet).

### 17.2 Approaches considered

**(a) A userspace network stack per profile behind the SOCKS proxy.**
Each profile is a wireguard-go device whose "tun" is a gVisor network
stack inside a vpncell process
([`tun/netstack`](https://github.com/WireGuard/wireguard-go/blob/master/tun/netstack/tun.go),
MIT). The profile's addresses, routes and sockets exist only in that
process. The only way in is the profile's SOCKS server (§7, unchanged
code), and the only way out is WireGuard's encrypted UDP socket. Tailscale
uses the same pattern in its userspace-networking mode, and so does
wireproxy.

- Leaks: none possible for SOCKS traffic. There is no code path from a
  profile's stack to the host's sockets, and DNS for SOCKS requests runs
  through the stack to the profile's servers. Fail closed holds: a
  destination outside `AllowedIPs` is dropped, IPv6 without a tunnel
  address has no route, and a stopped tunnel closes its stack.
- Overlap: yes, without limits. Every stack has its own tables.
- Privileges: none for the data path (UDP sockets and loopback
  listeners). On macOS, SOCKS ports below 1024 on 127.0.0.1 need root, so
  keeping §7's protection needs a root daemon. Windows has no such
  protection (§17.8).
- Host changes: none. No adapter, route, firewall rule or DNS setting.
- Signing: ordinary code signing only (§17.11).
- Covers: Firefox containers and other SOCKS clients. Not terminals:
  ordinary programs do not use the stack.
- Effort: medium. The control protocol, `socks`, `profile`, `importer`,
  the native host and the extension already build for both OSes (#68).
- **Spike:** `test/spikes/wgnetstack`
  ([#98](https://github.com/gallbotond/vpncell/pull/98)) runs two profiles
  with the same addresses and names behind the unchanged `internal/socks`.
  It passes on `windows-latest`, `macos-latest` and `ubuntu-latest`:
  isolation, 400 concurrent requests with no cross-talk, fail closed, no
  access to the host's `127.0.0.1`, real UDP on loopback, and no new host
  interface. One stream through SOCKS, both stacks and WireGuard on
  loopback measured 18.5 MB/s on the Windows runner (4 vCPU), 93 MB/s on
  the macOS runner (3 vCPU, M1), 121 MB/s on the Linux runner and
  207 MB/s on the dev host. Windows is the slow one; this must be
  measured again against a real server (open item, §17.13).

**(b) Windows Filtering Platform.**

- *(b1) User-mode WFP filters, no driver.* Filters at
  `ALE_AUTH_CONNECT_V4/V6` can permit or block by user identity
  (`FWPM_CONDITION_ALE_USER_ID`, a security descriptor checked against the
  process token) or by executable path (`ALE_APP_ID`). There is no
  condition for a process ID or a process tree
  ([ALE](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-),
  [conditions](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-)).
  To tag one terminal session, the daemon (LocalSystem) would log the
  user on again with `LsaLogonUser` and an extra group SID in
  `LocalGroups` (needs `SeTcbPrivilege`)
  ([LsaLogonUser](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-lsalogonuser)).
  Filters for that SID would block everything except the profile's SOCKS
  port. This gives *enforced proxy* terminals (§17.7), but not routing
  into a profile. Not confirmed: that WFP matches such a group SID (very
  likely, since it is an ordinary access check). The new logon session
  also needs its own window-station grants and profile loading
  ([CreateProcessAsUser](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)),
  and its effect on credential manager, mapped drives and DPAPI is
  unknown. DNS goes through `dnscache` and cannot be filtered per
  session, so **names can leak to the host resolver**. Filters must be
  persistent or boot-time to fail closed: a dynamic WFP session deletes
  its filters when the service dies
  ([object management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)).
  Windows 11 24H2 adds `FwpmConnectionPolicyAdd0`, "process-based
  routing" from user mode by app, user or package
  ([doc](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmconnectionpolicyadd0)).
  It can only choose an interface or next hop, so it would need one
  adapter per profile and would still share one routing table.
- *(b2) A WFP callout driver.* A kernel callout can redirect a process's
  connections to a local proxy
  ([connect redirection](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection)).
  Mullvad's `win-split-tunnel` (GPL-3.0 or MPL-2.0) tracks process trees.
  But it *excludes* apps from a tunnel by rebinding them to the physical
  interface; it does not route into one
  ([README](https://github.com/mullvad/win-split-tunnel/blob/main/README.md)).
  A vpncell driver would combine this with (a): redirect a session's
  connections into the profile's SOCKS/stack. The DNS problem stays.
  Shipping a kernel driver needs an EV certificate for the Hardware Dev
  Center account
  ([signing requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs)).
  Microsoft's current docs call attestation signing "for testing
  purposes only"
  ([signing offerings](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings)),
  so a release may need WHCP/HLK certification. The driver must also be
  HVCI-compatible
  ([HVCI](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/implement-hvci-compatible-code)).
  Effort: very high, and the driver is kernel code that runs on every
  connection.

**(c) macOS NetworkExtension.**

- *Packet tunnel* (`NEPacketTunnelProvider`): "Only one enterprise VPN
  configuration can be enabled on the system at a time"
  ([NETunnelProviderManager](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager)).
  Starting a second one stops the first, so it would also knock out the
  user's corporate VPN. Its routes go into the one host routing table.
  This rules it out for several profiles and for overlap.
- *Per-app VPN* (`NEAppRule`): the documentation says it needs MDM.
  Apple DTS says a macOS app can set it up itself since 10.15.4
  ([forum](https://developer.apple.com/forums/thread/674187)). Rules match
  apps by signing identity, and child processes count as the app that
  started them, so `curl` in Terminal is Terminal.app
  ([matchTools](https://developer.apple.com/documentation/networkextension/neapprule/matchtools)).
  It cannot tell two terminal sessions apart and is still a packet tunnel
  underneath. Rejected.
- *Transparent proxy* (`NETransparentProxyProvider`, macOS 11+): a
  system extension, distributable with Developer ID, with no MDM
  requirement listed
  ([TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)).
  Each flow carries the source process's audit token
  ([NEFlowMetaData](https://developer.apple.com/documentation/networkextension/neflowmetadata)),
  so the provider could map a flow to a vpncell session's process tree
  and forward it into that profile's userspace stack (a). This is the
  strongest per-session option on macOS. Limits:
  - Returning NO from `handleNewFlow` sends the flow direct
    ([doc](https://developer.apple.com/documentation/networkextension/netransparentproxyprovider)),
    so the provider must claim every session flow and fail it itself.
  - Connect-by-name flows are resolved by the host before the proxy sees
    them (same page), so names leak unless a DNS proxy
    (`NEDNSProxyProvider`) also attributes lookups to sessions. Forum
    reports say DNS proxy flows often show `mDNSResponder` as the source;
    this is not confirmed and needs a prototype.
  - Requirements: the `app-proxy-provider-systemextension` (and
    `dns-proxy-systemextension`) entitlement on a Developer ID
    provisioning profile
    ([entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)),
    an app bundle in `/Applications`, and approval by the user
    ([installing system extensions](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers)).
    The provider is Swift or Objective-C, with Go linked in as a
    `c-archive`, as wireguard-apple does
    ([Makefile](https://raw.githubusercontent.com/WireGuard/wireguard-apple/master/Sources/WireGuardKitGo/Makefile)).
  - The approval cannot be automated on CI runners.
  - Effort: high.

**(d) macOS Seatbelt (`sandbox-exec`) for terminals.** A sandbox profile
applies to a process and all its children
([Mozilla bug 1415159](https://bugzilla.mozilla.org/show_bug.cgi?id=1415159)).
A profile that allows outbound network only to the profile's SOCKS port on
localhost and to Unix sockets, and denies the `mDNSResponder` socket, makes
a terminal fail closed. Programs that honour the proxy variables work, and
the others fail instead of leaking (§17.7). Limits:

- `sandbox-exec` is marked DEPRECATED
  ([man page](https://keith.github.io/xcode-man-pages/sandbox-exec.1.html)).
- SBPL "has never been documented for third-party use, and thus is not
  considered API" ([Apple DTS](https://developer.apple.com/forums/thread/777509)).
- Programs that sandbox themselves fail under it (Firefox, Chrome,
  Electron: `sandbox_init` fails in an already sandboxed process, same
  Mozilla bug).
- It still works on macOS 26 ([forum](https://developer.apple.com/forums/thread/854443)).
- Cost and privileges: no entitlement and no root. Effort: low.

**(e) One adapter per profile (wintun/utun) with no routes, and sockets
bound to it.** Windows binds with `IP_UNICAST_IF`, macOS with
`IP_BOUND_IF` ([in.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/netinet/in.h),
[Apple DTS](https://developer.apple.com/forums/thread/736083)). This
changes the host: adapters appear in network settings, firewall profiles
and other VPN clients. Unbound programs can still use the adapter if
anything adds routes. Overlapping subnets work only for bound sockets. On
macOS, Apple says it "no longer support[s] folks building macOS VPN
product using ad hoc techniques"
([forum](https://developer.apple.com/forums/thread/793037)). Wintun's
signed driver may be redistributed only with software that uses its API
([licence](https://git.zx2c4.com/wintun/tree/prebuilt-binaries-license.txt)).
Rejected: (a) does the same for SOCKS clients without touching the host.

**(f) The Linux vpncell inside a Linux VM: WSL2 on Windows.** WSL2 runs
a real Linux kernel in a utility VM that Windows manages itself. The
Ubuntu package inside it gives the full Linux guarantees (namespaces,
confined terminals, WireGuard and OpenVPN) for everything that runs in
the distro. Windows Firefox reaches the profiles through WSL's localhost
forwarding. Windows programs outside the distro are not confined. WSL2 is
a Windows feature many developers already use. It needs virtualization
support, and it is the VM's virtual adapter, not vpncell, that appears on
the host
([WSL networking](https://learn.microsoft.com/en-us/windows/wsl/networking)).
**Chosen as the primary Windows approach: §17.4.** On macOS there is no
built-in equivalent. A third-party Linux VM (Lima, UTM) would work the
same way but is a separate install with its own networking, so it is not
proposed.

**Comparison**

| | (a) userspace stack + SOCKS | (b1) WFP user mode | (b2) WFP driver | (c) NE transparent proxy | (d) Seatbelt | (e) adapter per profile | (f) WSL2 (Windows) |
|---|---|---|---|---|---|---|---|
| Firefox containers | yes, same model as Linux | – | – | – | – | yes | yes, through localhost forwarding |
| Overlapping subnets | yes | – (no routing) | with (a) | with (a) | – (no routing) | bound sockets only | yes |
| Confined terminals | no | enforced proxy only | yes | yes | enforced proxy only | no | yes, for WSL shells; Windows programs no |
| DNS per profile | SOCKS requests: yes | names leak to host DNS | names leak to host DNS | names leak unless a DNS proxy attributes them (unconfirmed) | lookups blocked (fail closed) | bound sockets only | yes, as on Linux (§5) |
| OpenVPN | no (macOS: `unix:` later) | – | – | – | – | adapter | yes |
| Privileges | none (root on macOS for ports < 1024) | LocalSystem, `SeTcbPrivilege` | kernel driver | root system extension, user approval | none | admin/root | root inside the distro; none on Windows for the companion |
| Host changes | none | WFP filters | driver + WFP | system extension, proxy configuration | none | adapters | WSL itself (user-installed); a registry key and a Firefox policy |
| Signing | normal code signing | normal | EV + WHCP/attestation | Developer ID + NE entitlement + notarization | normal | normal; wintun licence terms | the companion `.exe` only |
| Effort | medium | high (unproven chain) | very high | high | low | medium | low to medium (WSL adaptations, companion) |

### 17.3 Recommendation

1. **Windows: (f), the Linux package inside WSL2** (§17.4). WSL shells
   get confined terminals, WireGuard and OpenVPN, exactly as on Linux.
   Windows Firefox containers use the same profiles through WSL's
   localhost forwarding and a small Windows relay for native messaging.
   Windows programs outside WSL are not confined (T1 only, §17.7).
2. **macOS: (a), a userspace network stack per profile.** Each profile is
   a userspace WireGuard stack, reached only through its SOCKS proxy.
   Firefox containers keep the Linux model unchanged (§9). No host
   changes, no driver, no entitlement.
   - **One worker process per active profile**, started by the daemon:
     `vpncelld profile-worker <name>`. The worker owns the WireGuard
     device, the stack and the SOCKS listener. The daemon is the control
     plane and adopts workers again after a restart, over a private
     socket. This keeps the Linux promise that a daemon restart or
     upgrade drops no tunnel (§13), which an in-process design would
     break. It also puts each profile in its own address space.
   - **Terminals: not confined.** `vpncell shell` and `vpncell run`
     refuse, with a message that says why. `vpncell env <profile>` prints
     proxy variables, labelled as best effort (§17.7).
   - **OpenVPN: not in the first version** (§17.6). Next: real `openvpn`
     2.7 feeding the worker's stack through `--dev-node unix:`, after a
     spike.
3. **Windows without WSL2: (a) as a fallback, later and optional.** The
   same worker design as macOS, as a native Windows service (§17.8). It
   covers Firefox containers with WireGuard only: no terminals, no
   OpenVPN (no adapter-free path on Windows, §17.6). It is for machines
   where WSL2 is not allowed or virtualization is off. It is built only
   if users ask for it.
4. **Later, each as a separate decision with a spike first:** enforced
   terminals with (d) on macOS; then, if needed, (c) on macOS for
   per-session routing. On Windows, WSL2 makes (b1) and (b2) unnecessary;
   they are not proposed.

**Support matrix**

| Feature | Linux (approved, §1–§16) | Windows 11 with WSL2 (primary) | macOS | Windows without WSL2 (fallback, later) |
|---|---|---|---|---|
| WireGuard | kernel WireGuard in a namespace | as Linux, in the distro | userspace (wireguard-go + gVisor) in a worker process; no adapter | as macOS |
| OpenVPN | `openvpn` 2.7 + tun moved into the namespace | as Linux, in the distro | **not in the first version**; O2 (`openvpn` 2.7 over `unix:` into the worker's stack) after a spike | **not supported** (only O3 would work) |
| Overlapping subnets | yes | yes | yes | yes |
| Firefox containers | SOCKS per profile, fail closed | Windows Firefox, same model and extension, through localhost forwarding; no grace period; port squatting possible on a multi-user machine (§17.8) | same model and extension; ports below 1024 on 127.0.0.1 are root-only, as on Linux | as Windows with WSL2 |
| Terminals | confined: all traffic and DNS in the namespace, fail closed | **WSL shells: confined, as Linux.** Windows programs (PowerShell, cmd, Windows apps): not confined, `vpncell env` best effort only | **not confined.** `shell`/`run` refuse; `vpncell env` is best effort: programs that ignore proxy variables go direct and use host DNS (T2 with Seatbelt is the planned next step) | not confined, as macOS |
| DNS | per profile for every program in a profile (§5) and for SOCKS | as Linux for WSL programs and SOCKS | per profile for SOCKS requests only; never through the host resolver for them | as macOS |
| No host or LAN access | yes (namespace, nftables) | as Linux; the profile cannot reach the distro or Windows | yes for SOCKS traffic (the stack has no path to the host) | as macOS |
| Daemon restart / upgrade | tunnels and sessions survive | as Linux while the distro runs; stopping the distro or WSL stops all profiles (§17.4) | tunnels survive (workers); SOCKS listeners held by workers | as macOS |
| IPv6 fails closed | yes | yes | yes (no IPv6 route without a tunnel address) | yes |
| Host changes | namespaces, moved tun devices; host routes and DNS untouched | inside the distro as Linux; on Windows a registry key and a Firefox policy | none | none |

Why: on Windows, WSL2 is the only option that gives confined terminals
and OpenVPN without a kernel driver, and it reuses the Linux code and
tests almost unchanged. On macOS, (a) is the only option that keeps the
two properties the product exists for, overlap and no leaks, without
changing the host. Every macOS option that confines terminals either
cannot route (d), needs signing and approvals that CI cannot automate
(c), or still leaks names through the system resolver (c).

### 17.4 Windows: vpncell in WSL2 (primary approach)

Native Windows has no namespaces. So §17.3's native design gives Firefox
containers but no confined terminals, and no OpenVPN. Windows 11 already
ships a real Linux kernel, though: WSL2 runs Linux distributions in a
lightweight utility VM. On Windows, vpncell runs **the Ubuntu
package itself inside an Ubuntu 26.04 WSL2 distribution**. Every profile,
tunnel and terminal session then has the full Linux design (§1–§16), and
Windows Firefox uses the same profiles through their SOCKS ports. For
developers, whose tools (shells, git, ssh, compilers, VS Code's WSL
terminals) usually live in WSL anyway, this covers what native Windows
cannot.

**Components**

| Where | Component | Role |
|---|---|---|
| WSL2 distro (Ubuntu 26.04, systemd on) | `vpncelld`, `vpncell`, `vpncell-native`, `vpncell-openvpn@.service` | the unchanged `.deb`: namespaces, kernel WireGuard, OpenVPN, nftables, SOCKS listeners on `127.0.0.1:700–799`, confined `vpncell shell` |
| Windows | `vpncell-native-wsl.exe` (Go, `GOOS=windows`, small; shipped in the `.deb`) | Firefox's native messaging host on Windows. It starts `wsl.exe -d <distro> --exec /usr/lib/vpncell/vpncell-native` and copies stdin/stdout both ways, so the extension talks to the Linux native host, and through it to the control socket, exactly as on Linux |
| Windows | registry key `…\Mozilla\NativeMessagingHosts\vpncell` | points Firefox at the companion's manifest |
| Windows | Firefox policy (registry) | locks `network.dns.native_https_query` (§17.10) |
| Windows | Firefox + extension | unchanged code; Windows settings for the grace period and fail-closed target (§17.8) |
| Windows ↔ WSL | WSL localhost forwarding (NAT mode) or shared localhost (mirrored mode) | makes the distro's `127.0.0.1:<port>` SOCKS listeners reachable from Windows `127.0.0.1:<port>` |

**What happens on a request:** a Windows Firefox tab in a container mapped
to `work` gets `socks 127.0.0.1:<port>` from the extension, as on Linux.
WSL forwards the connection into the distro. There `vpncelld`'s SOCKS
server resolves the name with `work`'s DNS and connects from inside the
`vpncell-work` namespace (§6, §7). The tunnel's encrypted packets leave
the distro through WSL's own network and then through Windows. Like on
Linux, the host side only ever sees encrypted packets to the VPN
endpoint.

**What the user gets:**

- `vpncell shell work` in a WSL terminal is confined: all traffic and DNS
  go through the profile, it fails closed, and nftables is the second
  layer.
- WireGuard and OpenVPN, overlapping subnets, per-profile DNS, daemon
  restarts without dropping anything: all as on Linux.
- Windows Firefox containers, as with the native design.
- **Not confined:** Windows programs (PowerShell, cmd, Windows-native git,
  Windows apps). For them only T1 applies (`vpncell env`, §17.7), printed
  in PowerShell syntax. The same holds for Windows programs started *from*
  a profile shell; see item 1 below.

**How it fits WSL2** (checked against WSL 3.0.5, kernel 6.18):

- **Kernel features.** Microsoft's WSL kernel builds network and user
  namespaces, veth and nftables (inet, IPv4, IPv6, NAT) in. WireGuard and
  tun are modules
  ([config-wsl](https://github.com/microsoft/WSL2-Linux-Kernel/blob/linux-msft-wsl-6.18.y/arch/x86/configs/config-wsl),
  [arm64](https://github.com/microsoft/WSL2-Linux-Kernel/blob/linux-msft-wsl-6.18.y/arch/arm64/configs/config-wsl-arm64)).
  Modules ship with WSL since 2.5.1, are mounted into each distro, and
  `tun` is loaded by default
  ([2.5.1](https://github.com/microsoft/WSL/releases/tag/2.5.1),
  [wsl-config](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)).
  vpncell's in-namespace ruleset (§14) uses only built-in expressions.
- **Distro and systemd.** `wsl --install` installs Ubuntu 26.04 by
  default, and `Ubuntu-26.04` is listed too
  ([DistributionInfo.json](https://github.com/microsoft/WSL/blob/master/distributions/DistributionInfo.json)).
  Ubuntu turns systemd on in WSL by default
  ([Ubuntu](https://documentation.ubuntu.com/release-notes/24.04/)). With
  it, systemd is PID 1 of the distro
  ([WSL systemd](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/systemd.md)),
  so the units, transient scopes and fd store of §13 should work. That
  is inferred; no WSL document covers scopes or the fd store.
- **One network namespace for all distros.** Each distro has its own
  mount, PID and UTS namespaces but shares the VM's network namespace
  ([init](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/init.md)).
  vpncell's SOCKS listeners are in that namespace, as they are in the host
  namespace on Linux. Profile namespaces are separate from it, as on
  Linux.
- **Localhost from Windows.**
  - NAT mode (the default): WSL scans the distro's listening TCP sockets
    every second. `wslrelay.exe` on Windows binds the same port on
    `127.0.0.1` (for IPv4 listeners) and relays connections. There is no
    port-number filter, so `700–799` are forwarded too
    ([localhost](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/localhost.md),
    [localhost.cpp](https://github.com/microsoft/WSL/blob/master/src/windows/wslrelay/localhost.cpp)).
  - Mirrored mode: Windows and the distro share localhost.
    `localhostForwarding` does not apply, and binds in other network
    namespaces (vpncell's profiles) are ignored by WSL's port tracker
    ([networking](https://learn.microsoft.com/en-us/windows/wsl/networking),
    [GnsPortTracker.cpp](https://github.com/microsoft/WSL/blob/master/src/linux/init/GnsPortTracker.cpp)).
- **IPv6: NAT mode has none.** "NAT is only IPv4"
  ([NatNetworking.cpp](https://github.com/microsoft/WSL/blob/master/src/windows/common/NatNetworking.cpp),
  [issue 4518](https://github.com/microsoft/WSL/issues/4518)). Mirrored
  mode supports IPv6 when the host has it. A VPN endpoint reachable only
  over IPv6 therefore needs mirrored mode; `free-vm` is one (§15.1).
- **DNS.** WSL makes `/etc/resolv.conf` a symlink to
  `/mnt/wsl/resolv.conf`, which all distros share
  ([config.cpp](https://github.com/microsoft/WSL/blob/master/src/linux/init/config.cpp)).
  With DNS tunnelling (the default) it points at `10.255.255.254`
  ([wsl-config](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)).
- **Lifetime.** A distro stays up only while a Windows process holds it
  (a `wsl.exe` or a terminal). A systemd service alone does not. Then
  WSL stops the distro after `instanceIdleTimeout` (15 s; -1 disables it; under `[general]`, see item 7)
  and the VM after `vmIdleTimeout` (60 s)
  ([wsl-config](https://learn.microsoft.com/en-us/windows/wsl/wsl-config),
  [FAQ](https://learn.microsoft.com/en-us/windows/wsl/faq),
  [LxssUserSession.cpp](https://github.com/microsoft/WSL/blob/master/src/windows/service/exe/LxssUserSession.cpp)).
  `wsl.exe -d <distro> <cmd>` starts a stopped distro.
- **Interop.** Windows programs start from WSL through a VM-wide
  `binfmt_misc` entry that runs `/init`. `/init` reaches Windows through
  a Unix socket `/run/WSL/<pid>_interop`, found through `$WSL_INTEROP` or
  the parent processes' PIDs
  ([interop](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/interop.md),
  [util.cpp](https://github.com/microsoft/WSL/blob/master/src/linux/init/util.cpp)).
  WSL says interop settings are not a containment boundary
  ([security](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/security.md)).
- **Sleep and network changes.**
  - The VM is paused, not suspended by Linux, so there is no logind
    `PrepareForSleep` (not confirmed). WSL syncs the clock on resume,
    which means a wall-clock jump
    ([helpers.cpp](https://github.com/microsoft/WSL/blob/master/src/windows/common/helpers.cpp),
    [Ubuntu time sync](https://ubuntu.com/wsl/docs/stable/explanation/time-sync/)).
  - In NAT mode the distro's address stays the same when Windows changes
    network. In mirrored mode host interface and address changes are
    mirrored into Linux as netlink events (inferred from WSL's source).
  - Open WSL issues report lost networking after sleep
    ([issue 12747](https://github.com/microsoft/WSL/issues/12747)).
- **Firefox native messaging.** Firefox starts the host without a console
  window and kills it with its job object
  ([subprocess_win.worker.js](https://github.com/mozilla-firefox/firefox/blob/main/toolkit/modules/subprocess/subprocess_win.worker.js)).
  `wsl.exe` relays stdin and stdout over hvsockets
  ([relay](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/relay.md)).
  Whether that relay is binary-safe for native messaging's length-prefixed
  frames is not confirmed; it needs a test.
- **Isolation between users.** A distro "is not a security boundary from
  the Windows host or from other distributions running for the same
  user". `wsl --user` works for any distro user without a password
  ([security](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/security.md),
  [basic commands](https://learn.microsoft.com/en-us/windows/wsl/basic-commands)).

**Changes the Linux package needs for WSL2.** All are small and live in
`internal/platform` behind a "running on WSL" check, so plain Ubuntu does
not change:

1. **Block interop inside profile sessions.** A Windows program started
   from a profile shell (`code .`, `explorer.exe`, `curl.exe`,
   `/mnt/c/...`) runs on Windows, outside the profile. That is the same
   kind of escape as `firefox <url>` on Linux (§8.2), but much easier to
   trigger. The session helper already builds a private mount namespace
   (§8.1). On WSL it also mounts an empty read-only tmpfs over
   `/run/WSL` and drops `WSL_INTEROP`, so starting a `.exe` fails instead
   of escaping. The shell banner says so. Files under `/mnt/c` stay
   accessible (that is not networking). Verified on `lab-win11` (W3,
   #113): `cmd.exe` and `.exe` files under `/mnt/c` fail in a session and
   in a nested session, even with `WSL_INTEROP` set by hand.
   - `session-exec` also installs a seccomp filter (on the thread that
     calls `execve`, all threads synchronised) that fails
     `socket(AF_VSOCK, …)` with `EPERM` in WSL sessions (x86-64, x32,
     i386, arm64, arm). On the Linux side, WSL's hvsockets are
     `AF_VSOCK` sockets, and network namespaces do not isolate vsock, so
     neither the profile namespace nor nftables covers them.
   - Hiding `/run/WSL` alone is not enough against a program that looks
     for the socket on purpose: the user's own `vpncell` client runs
     outside the session as the same user, so
     `/proc/<pid>/root/run/WSL/<n>_interop` is readable from the
     session. WSL's `/init` then still fails, because interop needs a
     vsock socket (`UtilBindVsockAnyPort: socket failed 1`). The vsock
     filter therefore closes this path too, and a session cannot reach
     any Windows-side hvsocket listener, because it cannot create a vsock
     socket at all. Root sessions find no such path (no capabilities).
   - Limit: i386's `socketcall(2)` passes the address family in memory,
     which a filter cannot read; current glibc uses `socket(2)` directly.
2. **DNS files.** `/etc/resolv.conf` is a symlink into the shared
   `/mnt/wsl`. The session helper bind-mounts the profile's file over the
   symlink's target, inside its namespace. The mount namespace is already
   recursive slave (§8.1 step 4), so the mount cannot propagate to `/mnt/wsl`
   or other distros. §5's `nsswitch.conf` and socket masks apply unchanged.
   No code change was needed (W4, #114); it is verified:
   - `/mnt/wsl` is a `shared` tmpfs. `TestWSLSessionDNSFilesPrivate`
     keeps a session open and shows that `/mnt/wsl/resolv.conf` is
     unchanged outside it, in this distro and in a second distro
     (Debian on `lab-win11`, read through `wsl.exe`), and after the
     session. Inside, the file is the profile's (`10.99.0.53`, not WSL's
     `10.255.255.254`) and read-only. To check that the second distro would
     see a propagating mount: a plain `mount --bind` in the distro's own
     mount namespace changes what Debian reads, and the session's mount does
     not.
   - `systemd-resolved` is active on Ubuntu's WSL image, but
     `/etc/resolv.conf` does not link to its stub (WSL's link wins). The
     "other" branch of `SetupResolver` applies: `/run/systemd/resolve` is
     masked (resolved's varlink socket) and the profile's file is bound
     over the link's target. `TestDNSIsolationShell` passes on WSL: queries
     reach only the profile's DNS server and nothing leaks in a capture.
   - Windows' own DNS is not reachable from a profile: WSL's resolver
     (`10.255.255.254`) lives on the distro's loopback, outside the profile
     namespace (W1, spike).
3. **Kernel modules.** `vpncelld` checks at start that `wireguard` and
   `tun` are available: loaded, built in, or listed in the running
   kernel's `modules.dep`, so that the kernel's autoload finds them when
   the daemon creates a WireGuard link or opens `/dev/net/tun`. It loads
   nothing itself (no `CAP_SYS_MODULE` in the unit). If one is missing,
   the daemon logs a message naming WSL's `kernelModules` setting, and
   `up` of a profile whose backend needs it fails with that message;
   other profiles still work (W2, #112).
4. **No NetworkManager, no portal, no snap Firefox in the distro.** The
   NetworkManager drop-in, `import --from-nm`, the identity-conflict check
   and the portal notes detect this and do nothing, as they already do on
   a host without NetworkManager.
5. **Network changes and sleep.** The host network watcher (§4.3 item 6)
   gets events in mirrored mode. In NAT mode it gets none, and recovery
   relies on WireGuard's keepalive (§12 item 15) and OpenVPN's
   ping-restart. After a resume there is no `PrepareForSleep`, so the
   daemon also treats a wall-clock jump as "resumed" and re-resolves
   endpoints.
6. **Networking mode.** NAT mode works for IPv4 endpoints. Mirrored
   mode is needed for IPv6-only endpoints and for prompt reconnects, so the
   docs recommend it, and `vpncell status` shows the mode and warns when
   a profile's endpoint is IPv6-only in NAT mode. Mirrored mode was
   supported and tested first (decision 2026-11-29); NAT mode followed in
   W9 (#119) and is supported too, with the limits below.
   - **NAT mode: measured (W9, 2026-12-15, `lab-win11` and the
     `windows-latest` runner).** The distro has an `eth0` in a private
     `172.x.x.x/20` network (`172.30.96.0/20` on `lab-win11`) with the
     Windows host as gateway and DNS (`10.255.255.254` through DNS
     tunnelling), IPv4 only: `curl -6` fails. The integration suite passes
     in NAT mode like in mirrored mode, with the same exceptions (no
     NetworkManager, no XFRM, no Linux Firefox; the free-vm tests need
     IPv6). The kernel WireGuard handshake works without the `ip rule` that
     mirrored mode needs. Windows Firefox with the extension, through
     `wslrelay.exe`'s forwarding and the relay of §17.8: containers,
     fail-closed state, distro stopped, system-proxy fallback, lifetime and
     keep-alive tests pass.
   - **The distro's subnet overlaps the test networks.** WSL picks the
     NAT subnet from `172.16.0.0/12`, and the lab's destinations include
     `172.30.0.0/16`. The Windows host sends mDNS and ARP to the distro's
     `eth0`, and the distro itself talks NTP from its `172.30.x` address,
     so the leak capture of the integration suite saw "packets to test
     destinations" that were not profile traffic (four tests failed). In
     NAT mode the capture now leaves out the interface's own subnet
     (`natSubnetExclusion` in `test/integration/capture_test.go`); a leak
     to a lab address outside that subnet (`172.30.0.80`) is still found.
   - **Kernel WireGuard in mirrored mode: verified (2026-11-29).**
     WireGuard's UDP socket is a kernel socket in the distro's network
     namespace (§4.3 step 2). WSL's port tracker learns the distro's
     ports from `bind()` calls (inferred from `GnsPortTracker.cpp`), so
     there was a risk that mirrored mode delivers the handshake replies
     to Windows instead of the distro.
   - The first spike (`test/spikes/wslwg`, on `lab-win11`: WSL 3.0.5,
     kernel 6.18.58.1, Windows 11 25H2) shows it does not: with the
     device created in the distro and moved into a test namespace, as
     vpncelld does, the handshake with `free-vm` over IPv6 completes, the
     replies arrive on the distro's `eth0`, and ping, HTTP and internet
     exit (IPv4 and IPv6) work through the tunnel. In NAT mode the same
     run sends nothing: the distro has no IPv6 route, as expected. The
     user-space socket fallback is not needed for an IPv6 endpoint.
   - **Not verified: an IPv4 endpoint in mirrored mode.** The lab's
     endpoints are IPv6 only (DECISIONS.md), so the spike and the W1
     suite never send an IPv4 WireGuard handshake through mirrored
     mode. IPv4 is the common case in practice, and the IPv4 loopback
     case already fails (W1, #112): Windows reflects UDP only to ports a
     Linux process bound. Test an IPv4 endpoint before relying on kernel
     WireGuard for IPv4 profiles; the user-space socket fallback stays
     open until then.
   - **Loopback endpoints in mirrored mode** (W1 baseline, #112): TCP
     and UDP to `127.0.0.1` go to Windows (`ip rule` → table 127 →
     `loopback0`), and Windows sends replies only to ports a Linux
     process bound, so kernel WireGuard gets none. A profile whose
     endpoint is a local relay (wstunnel, udp2raw) does not connect.
     Decision (W2): `vpncell status` warns about such an endpoint; the
     daemon does not add an `ip rule` for it, because that would change
     the distro's routing outside the profile namespaces.
7. **Lifetime.** While Firefox runs, its native messaging relay holds the
   distro. A WSL terminal holds it too. Once neither is running, the
   distro stops and every profile goes down (fail closed: nothing listens
   and nothing is forwarded). For profiles that must stay up without
   either, the companion can add a logon task that keeps one hidden
   `wsl.exe` running, or the user sets `instanceIdleTimeout=-1`. The user
   chooses; the docs explain both. Measured and built in W8 (#118, on
   `lab-win11`, WSL 3.0.5, mirrored mode):
   - **Idle stop:** the distro stops **about 18.7 s** after the last
     Windows process that uses it ends (the same with the daemon, the lab
     and two tunnels up: `TestWinLifetimeIdle`; after Firefox ended:
     18.4 s, `TestWinLifetimeFirefox`). Its SOCKS port is free for a
     Windows process at once. While Firefox runs with the extension, the
     relay alone holds the distro and the daemon stays up (checked over
     45 s).
   - **What does not hold the distro:** daemons and units (systemd
     services, `vpncelld`, tunnels), login sessions that remain after a
     `wsl.exe -u <user>` command, and a background process a command left
     running (`setsid nohup sleep`, tested). One exception was found:
     `vpncell-lab`, started with `setsid nohup … &` from a
     `wsl.exe --exec bash -s` session, kept the distro up indefinitely
     while the same shape with `sleep`, or `systemd-run`, did not. The
     cause is not pinned down; start long-running programs as services.
   - **`instanceIdleTimeout=-1`** keeps the distro up, but belongs under
     **`[general]`** in `%USERPROFILE%\.wslconfig`, not `[wsl2]` (WSL
     reports `Unknown key 'wsl2.instanceIdleTimeout'` and ignores it). It
     applies to all distributions and ends only with `wsl --shutdown`.
   - **Keep-alive** (`vpncell windows-setup --keep-alive`, built): a
     per-user entry in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
     (not a Task Scheduler task: it needs no admin and no password, and it
     shows in Windows' list of startup apps) runs
     `conhost.exe --headless vpncell-native-wsl.exe --keep-alive`. That mode
     of the relay runs `wsl.exe -d <distro> --exec /bin/sleep infinity`
     inside its job object (so nothing outlives it), starts it again with
     a delay of 2 s growing to 60 s when it ends (`wsl --shutdown`, an
     update; the distro was back after 12 s), holds a lock so that only one
     runs, and logs to `keep-alive.log` next to the relay. `--keep-alive`
     also starts it at once, detached; `--no-keep-alive` and `--remove` delete
     the entry and stop the running instance (not Firefox's relay, which is the
     same program without the flag); the distro stops 18 s later.
   - **Logon, end to end:** with the entry registered and an interactive
     logon (autologon on `lab-win11`, a reboot), the entry started the
     keep-alive about one minute after the logon (Windows delays startup
     apps); the distro was up with no terminal and no Firefox. Without an
     interactive logon nothing starts it: the keep-alive is for a user who
     logs on, not a service.
   - **Scopes and the fd store under WSL's systemd** (§13, checked by
     `TestWinSystemdFdStoreAndScopes`): `FileDescriptorStoreMax=256` and
     `FileDescriptorStorePreserve=yes` are in effect; after
     `systemctl restart vpncelld` the store still holds its 3 descriptors,
     the SOCKS listener is kept, the daemon takes the adopt path and the
     profile stays up, and a session's systemd scope and its process
     survive.
8. **The Windows companion.** One Go program, `vpncell-native-wsl.exe`,
   plus its manifest. It runs `wsl.exe -d <distro> --exec
   /usr/lib/vpncell/vpncell-native` (distro name from its settings,
   default `Ubuntu`) and copies the two pipes. If `wsl.exe`'s relay turns
   out not to be binary-safe, the fallback is `wslg.exe` or a
   length-preserving framing between the two halves.
   - **Built (W5, #115):** `internal/wslrelay` (the copy loop, portable) and
     `cmd/vpncell-native-wsl` (settings, `main`). The settings file
     `vpncell-native-wsl.json` (`{"distro": "…"}`) sits next to the
     `.exe`; the name is checked (letters, digits, `-_.`; no leading `-`
     or `.`) because it goes into `wsl.exe`'s command line. Firefox's two
     arguments (manifest path, extension id) are ignored.
   - The relay does not parse frames. It ends when the host's output ends,
     when Firefox closes stdin (the host's stdin is closed; a host that
     then stays silent for 30 s is killed), when writing to Firefox fails,
     or on a start failure. The exit code is the host's.
   - **`wsl.exe` is binary-safe** (checked on `lab-win11`, WSL 3.0.5):
     frames from 1 byte to 1 MiB with every byte value come back
     identical in order, 3 MiB of unrequested host output arrives
     complete, EOF and exit codes pass through, in both directions. So no
     fallback framing is needed. `wsl.exe`'s own messages (for example
     "Nested virtualization is not supported", an unknown `.wslconfig` key)
     go to its standard error, not to the stream Firefox reads.
   - **No console window and no leftovers.** Firefox starts the host with
     `CREATE_NO_WINDOW` and `CREATE_SUSPENDED` inside its own job object
     ([subprocess_win.worker.js](https://github.com/mozilla-firefox/firefox/blob/main/toolkit/modules/subprocess/subprocess_win.worker.js)),
     so the console-subsystem relay opens no window; it starts `wsl.exe`
     with `CREATE_NO_WINDOW` too. The relay puts `wsl.exe` in a job object
     of its own with `KILL_ON_JOB_CLOSE`, nested in Firefox's. If Firefox
     kills the relay (`TerminateProcess`), `wsl.exe` dies with it and the
     host in the distro, which sees its input close, ends (about 10 s for a
     host that never reads its input; `vpncell-native` exits at EOF). The
     test fails without the job object (checked with the code disabled).
   - The `.deb` ships the relay, built with `GOOS=windows` for the
     `.deb`'s CPU architecture, with the same `0.9.N` version, as
     `/usr/lib/vpncell/windows/vpncell-native-wsl.exe`. There is no
     separate Windows package for the WSL2 setup.
   - Per-user setup needs no admin: `vpncell windows-setup`, run inside
     the distro, copies the relay from the `.deb` to
     `%LOCALAPPDATA%\vpncell\` and registers it under `HKCU` through
     interop (outside a profile session). It writes the current distro's
     name (`$WSL_DISTRO_NAME`) into the relay's settings, and refuses when
     that distro's `/etc/os-release` is not a supported release (Ubuntu
     26.04).
   - **Built (W6, #116).** Steps: `reg.exe add` of the manifest path as the
     default value of
     `HKCU\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell` (Firefox reads
     both registry views); the relay `.exe`, `vpncell-native-wsl.json` and
     the manifest `vpncell-native.json` (path = the relay's Windows path)
     in `%LOCALAPPDATA%\vpncell\`. The relay is not copied again when it
     is identical (a running relay cannot be replaced on Windows; a
     different one is written under a temporary name and renamed, and a
     failure says to close Firefox). `--remove` deletes the key, the three
     files and the directory (not a directory that holds other files, and
     not the Mozilla-owned parent key) and is no error when nothing is set
     up. Refusals, checked before anything is written: not WSL; the caller
     is in a profile session (asked from the daemon, which finds it from
     the cgroup; the environment is the fallback); not Ubuntu 26.04; the
     distro name is unknown or not valid. Windows programs are found in
     `PATH` or `/mnt/*/Windows/System32` and run from `/mnt/c`: `sudo`
     drops `PATH`, `WSL_DISTRO_NAME` and `WSL_INTEROP` (the name then
     comes from `wslpath -w /`), and `cmd.exe` is run with `chcp 65001` so
     user names with accents read correctly.
   - The Firefox policy (§17.10) needs `HKLM`, so the setup prints one
     elevated command that adds it, and one that removes it. Both are one
     PowerShell line. Firefox reads a registry policy as a tree: for
     `Preferences` a subkey per preference with `Value` (a DWORD; 0 and 1
     become booleans, see the Windows note in `Policies.sys.mjs`) and
     `Status` (`locked`)
     ([WindowsGPOParser.sys.mjs](https://github.com/mozilla-firefox/firefox/blob/main/toolkit/components/enterprisepolicies/WindowsGPOParser.sys.mjs)).
     `--strict` adds the HTTPS-First preferences, as
     `firefox-policy install --strict`. The remove command deletes all
     preferences vpncell may have added and then the Preferences, Firefox
     and Mozilla keys if they are empty (a key with other policies stays).
     Checked on `lab-win11` in an elevated PowerShell: add (twice), read
     back, remove, in both cases. Firefox itself is not installed there
     yet, so that Firefox applies the policy is checked with W7.
   - `vpncell env [--powershell] <profile>` (§17.7, T1) prints the three
     proxy variables (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, with
     `socks5h://`) and the T1 warning on standard error, so that standard
     output can be evaluated: `eval "$(vpncell env work)"` in a POSIX
     shell, `wsl vpncell env --powershell work | Invoke-Expression` in
     PowerShell (the SOCKS port is reachable from Windows as in §17.4).
     Verified on `lab-win11`: the output parses in Windows PowerShell 5.1,
     and `curl.exe` with the variables exits where a confined WSL shell
     does, not where a direct connection does.

**What is weaker than on Linux:**

- **The forwarded port on Windows.** In NAT mode `wslrelay.exe` binds
  `127.0.0.1:<port>` for the distro's listener (§17.4). Measured in W9
  (`TestWinNATPortTakingWhileRunning`, `TestWinNATPortTakenAcrossRestart`,
  `TestWinPortTakenAcrossRestart` in NAT mode on `lab-win11`):
  - **While the distro runs**, a second Windows process cannot take
    connections away from the daemon. Binding `127.0.0.1:<port>` without
    options or with `SO_EXCLUSIVEADDRUSE` fails. With `SO_REUSEADDR`, and
    binding `0.0.0.0` or `[::1]`, succeeds, but all 20 test connections
    still reached the daemon (the first listener keeps them).
  - **If the process binds first**, while the distro is stopped, it keeps
    the port. When the distro starts again the daemon listens in the
    distro without any conflict (the distro does not see Windows' ports),
    hands out its SOCKS credentials, and `wslrelay.exe` cannot take the
    port. **All connections from Windows then go to the squatter**: 20 of
    20 in the raw test, whatever socket option it used; and with Firefox,
    a mapped container's requests (10 connections) reached it, with the
    SOCKS login and the host names. The container's page does not load,
    so nothing reaches the network, but the squatter has the login and
    the names. **This is a real limit of NAT mode** and mirrored mode does
    not have it (next item: there the daemon refuses to listen). The
    extension cannot tell, because it cannot open a raw connection to
    check who answers.
  - **What vpncell does:** `vpncell windows-setup` prints this limit in
    NAT mode and says to use mirrored mode. The README's Windows section
    ("Limits on Windows", W10) says the same. On a one-person machine the attack needs software that already
    runs as that user (it can read the browser anyway); on a shared
    machine it is a real limitation. A check that the port's owner is the
    daemon (a nonce through the native channel) is not built; it is a
    possible hardening if NAT mode matters.
  - **Mirrored mode reserves the port, in both directions** (W7, #117,
    `lab-win11`: `TestWinMirroredPortReservation`). While the distro's
    daemon listens on `127.0.0.1:700`, a Windows process cannot bind
    `127.0.0.1:700`, `0.0.0.0:700` or `[::1]:700` ("only one usage of each
    socket address"). Conversely, a process in the distro cannot bind a
    port that a Windows process holds (`EADDRINUSE`), and a connection
    from the distro to such a port reaches the Windows process. So a
    squatter cannot shadow the daemon while the distro runs; the NAT-mode
    comparison is W9.
  - A Windows process that takes a profile's port **while the distro is
    stopped** keeps the daemon from listening on it when the distro
    starts again. This denies the profile; it does not leak: the daemon
    logs `SOCKS listen … address already in use` and then refuses to hand
    out credentials for a port it does not hold (`no SOCKS listener for
    "<profile>"`), so the extension has nothing to send and the container
    fails closed. The squatter receives no connection
    (`TestWinPortTakenAcrossRestart`, which loads pages from the moment the
    distro may start again). For this the Windows extension drops its
    cached credentials when the daemon goes away and counts it as up only
    after it has fetched new ones (`onDaemonUp`, `decide.ts`). Linux keeps
    the cached ones across a restart (#145), because there the ports are
    root-only and stay bound in the fd store; on Windows doing the same
    sent the first requests after `daemon_up` and the credentials to the
    squatter (post-merge review, 2026-12-16). How soon Windows lets go of a
    stopped distro's port varies: a squatter could take it at once in some
    runs and only after 27.6 s in another (mirrored mode keeps the port
    reserved meanwhile, which is the safe side).
  - The extension's Windows settings (no grace period, a fail-closed
    target nobody can bind) apply as in §17.8.
- **Access control inside the distro** (`[access]`, the `vpncell` group)
  works as on Linux between the distro's users. But anyone who can run
  `wsl.exe` as the owning Windows user is root in the distro. Other
  distros of the same user share the network namespace, so they can reach
  the SOCKS ports, though not the credentials. In practice vpncell on
  WSL is a single-user tool.
- **Profiles live only while the distro runs** (item 7). On Linux they
  live from boot.
- **Firefox inside WSL (WSLg)** also works. It is the Linux setup with
  the Linux native host and no relay. But most users run Windows Firefox,
  which is the case designed for here.

**Why WSL2 first:** it gives Windows developers the property the product
exists for, confined terminals, plus OpenVPN, without new isolation code.
The daemon, backends and tests are the Linux ones; the Windows-specific
code is one small relay program and its registration. The native design
(§17.3 item 3) remains the fallback for Windows machines without WSL2
(policy, no virtualization). It covers Firefox only and comes later, if
at all.

### 17.5 Backends: WireGuard

On Windows with WSL2 the Linux backend (§4.3) applies unchanged. This
section is about macOS and the native Windows fallback.

- wireguard-go with `tun/netstack` in the worker: the spike's code path.
  The profile file and the wg-quick importer are unchanged. `Address`,
  `DNS` and `MTU` are applied to the stack. `AllowedIPs` work as on
  Linux: the stack's default route goes into the device, and WireGuard
  drops destinations without a peer.
- A connect outside `AllowedIPs` times out (about 3 s in the spike)
  instead of failing at once with `ENOKEY` as on Linux. The worker should
  check `AllowedIPs` before dialing and answer SOCKS reply `0x02` at once.
- Endpoint: resolved through the host resolver, as on Linux (§4.3). The
  encrypted UDP goes out through the host's normal routes. If the user
  runs another VPN with a full tunnel, these packets go through it,
  already encrypted. As on Linux (§16 item 6), this is not a leak.
- Network changes and resume: the daemon tells the workers, and each
  worker resolves its endpoint again and rebinds its UDP socket
  (`device.BindUpdate`). Windows: `SERVICE_CONTROL_POWEREVENT` /
  `PBT_APMRESUMEAUTOMATIC` and `NotifyIpInterfaceChange`
  ([svc](https://pkg.go.dev/golang.org/x/sys/windows/svc),
  [PBT_APMRESUMEAUTOMATIC](https://learn.microsoft.com/en-us/windows/win32/power/pbt-apmresumeautomatic),
  [NotifyIpInterfaceChange](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyipinterfacechange)).
  macOS: `IORegisterForSystemPower` on a dispatch queue and
  `SCDynamicStore` or `NWPathMonitor`
  ([IORegisterForSystemPower](https://developer.apple.com/documentation/iokit/1557114-ioregisterforsystempower),
  [NWPathMonitor](https://developer.apple.com/documentation/network/nwpathmonitor)).
  WireGuard roams by itself for IP endpoints.
- Health and status: as §4.3 item 5, read from the device (`IpcGet`).
- ICMP: the stack supports ping sockets, but a SOCKS client cannot use
  them. Not needed for Firefox.

### 17.6 Backends: OpenVPN

On Windows with WSL2 the Linux backend (§4.4) applies unchanged:
`openvpn` 2.7 from the Ubuntu archive runs in the distro, and its tun is
moved into the profile namespace. This section is about macOS and the
native Windows fallback.

OpenVPN 2.x has no data path except a tun/tap device:

- On Windows, 2.7 uses the `ovpn-dco-win` driver by default and dropped
  wintun
  ([README.dco](https://github.com/OpenVPN/openvpn/blob/master/README.dco.md)).
- On macOS it opens a utun
  ([manual](https://raw.githubusercontent.com/OpenVPN/openvpn/release/2.6/doc/man-sections/vpn-network-options.rst)).
- `--dev null` exists but carries no traffic.
- Handing the tunnel to another program over the management interface
  (`OPENTUN`, fd passing) exists only in Android builds
  ([android.txt](https://github.com/OpenVPN/openvpn/blob/master/doc/android.txt)).

So `openvpn` on these OSes always means an adapter in the host routing
table: option (e), with its host changes and broken overlap.

There is one exception. OpenVPN 2.7 added `--dev-node unix:<program>`
("Support for tun/tap via unix domain socket",
[Changes](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.7.5/Changes.rst)):

- `openvpn` creates an `AF_UNIX` datagram socketpair, starts the program
  with the other end in `TUNTAP_SOCKET_FD`, and exchanges tun packets over
  it instead of a device.
- The driver is `#ifndef WIN32`; on Windows it reports "AF_UNIX socket
  support not available on this platform"
  ([tun_afunix.c](https://raw.githubusercontent.com/OpenVPN/openvpn/master/src/openvpn/tun_afunix.c)).
- OpenVPN's reference consumer, lwipovpn, has no Windows port either
  ([lwipovpn](https://github.com/OpenVPN/lwipovpn)).

So on macOS, real OpenVPN can feed the worker's userspace stack with no
utun and no routes. On Windows it cannot.

| Option | What | Verdict |
|---|---|---|
| O1 Not supported | WireGuard only; the importer refuses `.ovpn` with a clear message | **chosen for the first macOS version** (on Windows, OpenVPN comes with WSL2) |
| O2 macOS: `openvpn` 2.7 with `--dev-node unix:` | `openvpn` runs per profile under the worker. The "program" is a small vpncell helper that passes the socket to the worker (`SCM_RIGHTS`), and the worker attaches it to its gVisor stack. Addresses, routes and DNS come from the `--up` environment, as in §4.4. The same allowlist importer (§10.2) and forced options (`route-noexec`, `ifconfig-noexec`, no `dns-updown`) apply. | **chosen as the macOS OpenVPN path, after a spike** against the lab servers (tls-crypt). Needs an `openvpn` 2.7 binary: shipped in the `.pkg` (GPL-2.0, with the source offer) or taken from Homebrew. Not on Windows. |
| O3 OpenVPN 3 Core library | C++ library. The embedding app can supply its own in-process tun through `ExternalTun::Factory`, with no fd, which also suits Windows ([ovpncli.hpp](https://raw.githubusercontent.com/OpenVPN/openvpn3/master/client/ovpncli.hpp)). Licence AGPL-3.0-only **or MPL-2.0** ([LICENSE.md](https://raw.githubusercontent.com/OpenVPN/openvpn3/master/LICENSE.md)). | the only Windows path without an adapter. Needs cgo, a C++ toolchain (CMake, vcpkg, asio, OpenSSL) per platform, and a wrapper (no official Go bindings). Large effort; a later decision. |
| O4 `ooni/minivpn` (pure Go) | the OpenVPN protocol in Go, exposing tunnel packets as a `net.Conn` ([pkg](https://pkg.go.dev/github.com/ooni/minivpn/pkg/tunnel)) | rejected. tls-auth, tls-crypt and tls-crypt-v2 are TODO, it is IPv4 only, has no re-keying, says "Intended for research purposes only", and its last commit was 2024-10 ([README](https://github.com/ooni/minivpn)). |
| O5 `openvpn` with an adapter and no routes (e) | real OpenVPN, bound sockets only; 2.7 on Windows uses `ovpn-dco-win` | rejected: host changes, no overlap for unbound programs |

#### 17.6.1 Other backends: OpenConnect and IKEv2

The Linux track adds OpenConnect (#81) and IPsec IKEv2 (#91). They are
designed in §4.5 and §4.6 (PRs #100 and #101), not here.

- **Windows with WSL2, OpenConnect:** `openconnect` uses a tun device,
  like OpenVPN, so it works in the distro as on Linux. Tested in W10
  (#120, 2026-12-16, `lab-win11`, mirrored mode, package `0.9.59`): all
  26 `TestOpenConnect*` integration tests pass against the local lab
  (ocserv 1.6.0 with password, certificate and SSO logins, DTLS fallback,
  split routes, reconnects, crashes; openconnect's fake GlobalProtect, F5,
  Fortinet and Juniper servers). Not tested: a real vendor gateway, and
  NAT mode.
- **Windows with WSL2, IKEv2:** the Linux design needs XFRM interfaces
  (`CONFIG_XFRM_INTERFACE`). Microsoft's WSL kernel
  `linux-msft-wsl-6.18.64.1` (2026-11-23) builds it as a module for arm64
  but not for x64: "`# CONFIG_XFRM_INTERFACE is not set`"
  ([config-wsl](https://github.com/microsoft/WSL2-Linux-Kernel/blob/linux-msft-wsl-6.18.64.1/arch/x86/configs/config-wsl#L1242),
  [config-wsl-arm64](https://github.com/microsoft/WSL2-Linux-Kernel/blob/linux-msft-wsl-6.18.64.1/arch/arm64/configs/config-wsl-arm64#L1206)).
  So IKEv2 does not work on x64 Windows with Microsoft's kernel. On arm64
  it may, but that is not tested (W10 had no arm64 Windows host, and the
  `.deb` is amd64 only). When the module is missing, the backend
  fails with a clear message, as in §17.4 item 3. A later WSL kernel may
  add it; check again on the Windows 11 VM (open item, §17.13).
- **macOS and the native Windows fallback:** neither backend for now.
  Both need a kernel device in the host routing table, like O5. Later
  items, each after a spike.

### 17.7 Terminal sessions: the guarantee

Without namespaces, a shell cannot be put into a profile. These are the
options, each with the exact guarantee it gives:

| Option | Guarantee | Not guaranteed |
|---|---|---|
| T0 Not supported | `vpncell shell`/`run` refuse; nothing is claimed | – |
| T1 `vpncell env <profile>` (best effort) | programs that honour `ALL_PROXY`/`HTTPS_PROXY`/`HTTP_PROXY` with `socks5h://` send their traffic, names included, through the profile | **everything else**: programs that ignore the variables connect directly over the host's normal connection and resolve names with the host resolver. Not fail-closed. The proxy credentials are visible to the user's other processes. |
| T2 Enforced proxy (macOS (d), Windows (b1)) | processes in the session can open connections only to the profile's SOCKS port on 127.0.0.1; everything else fails. On macOS lookups through `mDNSResponder` are blocked too | names may still leak on Windows (`dnscache`). Work handed to an already-running process (XPC services, `open`, `start`, a running browser) escapes, as on Linux (§8.2). Programs that sandbox themselves fail on macOS. |
| T3 Per-session routing (macOS (c), Windows (b2)) | session connections go into the profile's stack, without needing proxy support | names leak unless a DNS proxy or driver can attribute lookups (unconfirmed on macOS, not possible with `dnscache` on Windows). Needs a system extension or a kernel driver. |

How much T1 covers, with `socks5h://` in `ALL_PROXY`, `HTTPS_PROXY` and
`HTTP_PROXY`:

- **Covered, with remote DNS:** curl and git over HTTPS (curl: `socks5h`
  = "Proxy resolves URL hostname",
  [CURLOPT_PROXY](https://raw.githubusercontent.com/curl/curl/master/docs/libcurl/opts/CURLOPT_PROXY.md)).
  Go programs, through `HTTP(S)_PROXY` only; Go has no `ALL_PROXY` and
  treats `socks5` like `socks5h`
  ([ProxyFromEnvironment](https://pkg.go.dev/net/http#ProxyFromEnvironment),
  [transport.go](https://raw.githubusercontent.com/golang/go/master/src/net/http/transport.go)).
  PowerShell 7 and .NET 6 or later
  ([DefaultProxy](https://learn.microsoft.com/en-us/dotnet/api/system.net.http.httpclient.defaultproxy),
  [.NET 6](https://devblogs.microsoft.com/dotnet/dotnet-6-networking-improvements)).
- **Covered only with an extra package:** Python requests, with PySocks
  ([requests](https://requests.readthedocs.io/en/latest/user/advanced/)).
- **Not covered:** Node.js (env proxies only behind a flag, and no SOCKS,
  [http.md](https://raw.githubusercontent.com/nodejs/node/main/doc/api/http.md)),
  ssh and git over ssh, Windows PowerShell 5.1 and WinHTTP tools (no
  SOCKS,
  [WinINet vs WinHTTP](https://learn.microsoft.com/windows/win32/wininet/wininet-vs-winhttp)),
  macOS apps that use the global system proxy, and anything that opens
  its own sockets or resolves names itself. These go **directly over the
  host network, outside the VPN**.

**Decision (2026-11-29): T0 + T1.**

- **Windows: WSL shells are confined, as on Linux** (§17.4). This table
  only matters for Windows programs outside WSL; they get T1, printed in
  PowerShell syntax (`vpncell env --powershell`).
- **macOS:** T0 for `shell` and `run`, plus T1 as a separately named
  command. It must not look like the Linux `shell`. It prints a warning
  on every use, and `VPNCELL_PROFILE` is not set, so prompts do not
  suggest confinement. T2 with Seatbelt is the next step, after a spike.
- T2 and T3 are later decisions, each after a spike.

### 17.8 Daemon, control channel and authentication

On Windows with WSL2 (§17.4) the daemon is the Linux `vpncelld` inside
the distro, with the Linux control socket and `SO_PEERCRED` (§11)
unchanged. The Windows column below is the native fallback for machines
without WSL2 (§17.3 item 3).

| | Windows without WSL2 (fallback) | macOS |
|---|---|---|
| Daemon | `vpncelld.exe` as a Windows service ([x/sys/windows/svc](https://pkg.go.dev/golang.org/x/sys/windows/svc)), automatic start, restart on failure. Runs as a virtual service account (`NT SERVICE\vpncelld`), not LocalSystem: (a) needs no privileges. (b1) would need LocalSystem. | `vpncelld` as a LaunchDaemon (`/Library/LaunchDaemons/io.github.gallbotond.vpncell.plist`, `KeepAlive`), as root: only root can bind 127.0.0.1 below 1024. Workers get their listener from the daemon and drop to `nobody`. |
| Workers | child processes; a service restart must leave them running (the SCM stops the service process, not its children; to be verified on Windows); listening sockets handed over with `WSADuplicateSocket` ([doc](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsaduplicatesocketw)) | child processes; listeners passed with `SCM_RIGHTS` |
| Control channel | named pipe `\\.\pipe\vpncell`, created with `FILE_FLAG_FIRST_PIPE_INSTANCE` and an SDDL DACL: SYSTEM and Administrators full, the local group `vpncell` read/write ([go-winio ListenPipe](https://github.com/microsoft/go-winio/blob/main/pipe.go)) | Unix socket `/var/run/vpncell/control.sock`, `0660 root:vpncell`, in a root-owned directory |
| Caller identity | `ImpersonateNamedPipeClient` after the first read, then the thread token's user and group SIDs; `GetNamedPipeClientProcessId` for the PID ([doc](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient), [doc](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid)). Admin = an elevated token in BUILTIN\Administrators (`import` from an elevated prompt or `sudo` on Windows 11). | `LOCAL_PEERCRED` (`xucred`: uid and groups) and `LOCAL_PEERPID` ([unix(4)](https://keith.github.io/xcode-man-pages/unix.4.html), [un.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/un.h)); admin = uid 0 (`sudo vpncell import`) |
| Server identity (for the native host) | the client checks that the pipe's server process (`GetNamedPipeServerProcessId`) runs as the service's SID, so a squatted pipe is refused | only root can create the socket in `/var/run/vpncell` |
| Protocol | §11 unchanged except `exec` (no sessions) and descriptor passing; the `control.Transport` split from #68 is the seam | same |
| Profiles and secrets | `%ProgramData%\vpncell\` with a DACL for SYSTEM, Administrators and the service SID only (the root-owner check of `profile` cannot run on Windows, §3; it is replaced by a DACL check) | `/Library/Application Support/vpncell/` (`0700 root`) |

**SOCKS port squatting on Windows (native fallback).** Windows has no
privileged ports. `SO_EXCLUSIVEADDRUSE` and "enhanced socket security"
stop another user from taking a port the daemon holds, but nothing stops
a user from binding it first while the daemon or a worker is not running
([doc](https://learn.microsoft.com/en-us/windows/win32/winsock/using-so-reuseaddr-and-so-exclusiveaddruse)).
A squatter would receive a container's requests, hostnames included, and
the SOCKS credentials. With WSL2 the Windows-side ports are
`wslrelay.exe`'s forwards, not the daemon's; that case is in §17.4 ("What
is weaker than on Linux"). Counter-measures for the native fallback (the
two extension settings apply with WSL2 too):

- The daemon binds every configured profile's port at start, before any
  worker runs, and keeps it for the profile's whole life. Workers get
  duplicates and survive daemon restarts.
- The extension uses no grace period on Windows (Linux: 30 s, §9.2). As
  soon as the native host loses the daemon (the pipe, or the control
  socket in WSL2), mapped containers get the fail-closed proxy. Built in
  W7 (`DAEMON_GRACE_MS_WINDOWS`); the extension finds out it runs on
  Windows synchronously, from `navigator.platform` and the user agent,
  because `runtime.getPlatformInfo()` is asynchronous and the squattable
  target must never be used in the meantime. On `lab-win11` a container
  fails in about 0.4 s after `wsl --terminate`.
- The fail-closed proxy (§9.2, `127.0.0.1:1`) is itself squattable on
  Windows. **Measured (W7, #117, `lab-win11`, Firefox 161.0.1,
  `TestFailClosedTargets`):** with squatters listening on `127.0.0.1:1`,
  `[::1]:1`, `0.0.0.0:1` and a dual-stack `[::]:1`, one failed page load
  through a SOCKS proxy at `127.0.0.1` or `::1` put 52–77 connections on
  the squatter, which also received them when it was a wildcard listener.
  A proxy at `0.0.0.0` or `::` fails at once (`proxyConnectFailure`, 0.2 to
  1 s), reaches no listener on the machine whatever its address, sends no
  SYN to that address (decoded from a `pktmon` capture of the adapters) and
  puts no name on the wire. The extension uses **`0.0.0.0:1` on Windows**
  (an IPv4 literal, which exists with IPv6 disabled too); Linux and macOS
  keep `127.0.0.1:1`, a privileged port.
- Remaining risk, documented: on a machine with several local users,
  another user can take a port while vpncell is stopped or not yet
  started. A later option is an HTTPS proxy (Firefox supports TLS to the
  proxy) with a certificate installed by policy, which authenticates the
  daemon. That is a larger change.

On macOS the Linux protection carries over (root-only ports on 127.0.0.1).
launchd can also hold a listening socket across daemon restarts, but its
`Sockets` are static in the plist. Workers holding their own listeners are
simpler.

### 17.9 DNS per profile

On Windows with WSL2, §5 applies inside the distro, with the
`resolv.conf` change of §17.4 item 2. The rest of this section is about
macOS and the native fallback.

- **SOCKS requests (Firefox): as on Linux.** `socks.Resolver` queries the
  profile's servers (from `DNS =` in the wg-quick file, or set by hand)
  through the worker's stack. The host resolver, `dnscache` and
  `mDNSResponder` are never asked. The spike shows the same name getting a
  different answer per profile.
- Pushed DNS (OpenVPN) does not apply while OpenVPN is unsupported.
- Firefox side: `proxyDNS: true` sends names to the SOCKS server, as on
  Linux. The HTTPS-record leak of §12 item 26 also exists here. Firefox's
  native HTTPS lookup has no proxy check before it, and it is on by
  default on Windows 11 (`DnsQuery_A`) and macOS
  (`DNSServiceQueryRecord`)
  ([nsHostResolver.cpp](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/netwerk/dns/nsHostResolver.cpp),
  [PlatformDNSWin.cpp](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/netwerk/dns/PlatformDNSWin.cpp),
  [PlatformDNSMac.cpp](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/netwerk/dns/PlatformDNSMac.cpp)).
  This is inferred from the shared code and must be confirmed with a
  capture. The same locked pref fixes it (§17.10).
- Terminals: see §17.7. Only T2 on macOS blocks host lookups. Nothing
  makes host lookups per profile on either OS. NRPT on Windows and
  `/etc/resolver` on macOS are host-wide per domain
  ([NRPT](https://learn.microsoft.com/en-us/powershell/module/dnsclient/add-dnsclientnrptrule),
  [resolver(5)](https://keith.github.io/xcode-man-pages/resolver.5.html)),
  so they would send *every* program's lookups for a domain to one
  profile's server. Not used.

### 17.10 Firefox containers

The per-profile SOCKS model of §7 and §9 carries over unchanged. The
extension and `vpncell-native` are the same code:

- Native messaging host registration: Windows registry
  (`HKLM\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell`, or `HKCU`
  for one user); macOS `/Library/Application Support/Mozilla/NativeMessagingHosts/vpncell.json`
  (or `~/Library/...` for one user)
  ([MDN](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests)).
  There is no snap or portal step (§9.4 is Linux only).
- `proxy.onRequest`, SOCKS5 with username and password, `proxyDNS` and
  `failoverTimeout` are documented without OS differences
  ([ProxyInfo](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/proxy/ProxyInfo)).
  HTTP/3 is not used through a SOCKS proxy
  ([HttpBaseChannel.cpp](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/netwerk/protocol/http/HttpBaseChannel.cpp)),
  and the WebRTC policy of §9.6 is shared code.
- **System proxy fallback.** Firefox's default `network.proxy.type` is 5
  (use the system proxy)
  ([StaticPrefList](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/modules/libpref/init/StaticPrefList.yaml)).
  MDN says a request "fails over to any browser-defined proxy" unless the
  listener's answer ends in `null`
  ([onRequest](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/proxy/onRequest)).
  Corporate Windows and macOS machines often set a system proxy or PAC
  file. Then a failing vpncell proxy could fall over to the corporate
  proxy. **This was a real leak, on every platform** (W7, #117):
  - Windows with a system proxy (WinINet, `network.proxy.type` 5) and
    vpncell's proxy unreachable: the mapped container loaded a page from
    the system proxy, which received the host name and the request
    (`TestWinSystemProxyFallback`).
  - Linux with a manual proxy in Firefox and the daemon stopped past the
    grace period: the same (`TestBrowserNoFailoverToBrowserProxy`).
  - Fix, in the shared extension: every SOCKS answer for a mapped
    container is `[proxy, null]` (`noFailover` in `decide.ts`), which
    stops the failover. With it the tests find nothing at the browser's
    proxy; a working container, containers' normal use and the existing
    fail-closed tests are unchanged. Default tabs and private windows
    keep following the browser's proxy settings (direct answers).
- **Firefox policy for the HTTPS-record lookup** (§12 item 26). The
  `Preferences` policy may lock `network.dns.native_https_query`, because
  `network.` is an allowed prefix
  ([Policies.sys.mjs](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/browser/components/enterprisepolicies/Policies.sys.mjs)).
  - Windows: registry policy under `HKLM\SOFTWARE\Policies\Mozilla\Firefox`
    ([EnterprisePoliciesParent.sys.mjs](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/toolkit/components/enterprisepolicies/EnterprisePoliciesParent.sys.mjs)).
  - macOS: `/Library/Preferences/org.mozilla.firefox.plist`, which takes
    effect only with `EnterprisePoliciesEnabled`
    ([admin docs](https://firefox-admin-docs.mozilla.org/reference/policies/enterprisepoliciesenabled/)).
    A `policies.json` inside `Firefox.app` would be replaced by Firefox
    updates, so it is not used.
  - The packages install the policy by default and remove it on
    uninstall, as the `.deb` does. With WSL2, `vpncell windows-setup`
    prints the elevated commands for it (§17.4 item 8).

Changes for these platforms:

1. The native messaging manifest is registered per OS (§17.11). On
   Windows with WSL2 it points to the relay `vpncell-native-wsl.exe`
   (§17.4 item 8).
2. The extension reads `runtime.getPlatformInfo().os` and uses a
   different grace period and fail-closed target on Windows (§17.8).
3. The "no host or LAN access" property (§15.4) holds by construction.
   Inside a profile's stack, `127.0.0.1` is not the host, and the spike's
   `TestNoHostAccess` checks this. LAN addresses go into the tunnel or are
   dropped.

### 17.11 Packaging, services and signing (#70; plan only)

**Windows with WSL2 (primary)**: the Ubuntu `.deb` inside the distro.
The `.deb` also ships the Windows relay `vpncell-native-wsl.exe`, with
the same `0.9.N` version, and `vpncell windows-setup` installs it
(§17.4 item 8). No MSI is needed. The MSI below is only for the native
fallback, later.

**Windows: MSI**, built with WiX on the `windows-latest` runner. WiX v7.0.1
is current; organisations with more than $10,000 annual revenue must pay
the Open Source Maintenance Fee, and v7 makes you accept its EULA
([releases](https://github.com/wixtoolset/wix/releases),
[OSMF](https://docs.firegiant.com/wix/osmf/)). `wixl` from msitools runs
on Linux but implements only part of WiX
([msitools](https://wiki.gnome.org/msitools)), so CI builds on Windows.

- Files: `C:\Program Files\vpncell\` (`vpncelld.exe`, `vpncell.exe`,
  `vpncell-native.exe`, `vpncell-native.json`); `vpncell.exe` on the
  system `PATH`. One MSI per architecture (x64, arm64).
- Service: `ServiceInstall` (`Type="ownProcess"`, `Start="auto"`, virtual
  account) and `ServiceControl` to stop and remove it on uninstall
  ([ServiceInstall](https://docs.firegiant.com/wix/schema/wxs/serviceinstall/)).
- The local group `vpncell` is created by a custom action that calls the
  service binary (`vpncelld install-group`), and removed on uninstall.
- Native messaging: `HKLM\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell`,
  default value = path to the manifest
  ([MDN](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests)).
  Firefox checks the 32-bit registry view first and then the 64-bit one.
- Firefox policy (installed by default, §17.10): registry values under
  `HKLM\SOFTWARE\Policies\Mozilla\Firefox`, removed on uninstall.
- Uninstall removes only the MSI's components, the service, the group,
  the registry values and runtime files. `%ProgramData%\vpncell\`
  (profiles and secrets) stays unless the user ticks "remove profiles",
  like `apt purge`.

**macOS: `.pkg`**, built with `pkgbuild` and `productbuild` on the
`macos-latest` runner. These ship only with Xcode; `rcodesign` can sign
and notarize a finished `.pkg` from Linux but cannot build one
([rcodesign](https://gregoryszorc.com/docs/apple-codesign/main/apple_codesign.html)).

- Universal binaries: `GOARCH=amd64` and `arm64` builds merged with `lipo`
  ([Apple](https://developer.apple.com/documentation/apple-silicon/building-a-universal-macos-binary)).
- Files: `/usr/local/vpncell/` (binaries), a `/usr/local/bin/vpncell`
  symlink, `/Library/LaunchDaemons/io.github.gallbotond.vpncell.plist`,
  and `/Library/Application Support/Mozilla/NativeMessagingHosts/vpncell.json`
  (MDN as above).
- `postinstall`: create the group `vpncell` (`dseditgroup`), then
  `launchctl bootstrap system <plist>`; an upgrade boots out and bootstraps
  again
  ([launchctl](https://keith.github.io/xcode-man-pages/launchctl.1.html)).
  Workers survive (§17.3 item 2).
- Uninstall: macOS has no package uninstaller, and `pkgutil --forget`
  only drops the receipt
  ([pkgutil](https://keith.github.io/xcode-man-pages/pkgutil.1.html)). The
  package ships `vpncell-uninstall`. It boots out the daemon, stops the
  workers, and deletes exactly the files listed by `pkgutil --files` for
  vpncell's package ID, the manifest and the group. Profiles stay unless
  `--purge` is given.
- If (c) is ever chosen, the daemon must ship as an app bundle in
  `/Applications` with the system extension inside, a Developer ID
  provisioning profile and user approval. `SMAppService` can register the
  daemon from that bundle
  ([SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice)).

**Signing.** Decision (2026-11-29): unsigned builds only, for now. The
accounts and certificates below are a later decision.

What unsigned means for users:

- Windows: with Smart App Control on, Windows blocks the unsigned relay
  `vpncell-native-wsl.exe`. Windows Firefox containers then do not work
  on that machine until builds are signed. WSL shells are not affected.
- macOS: Gatekeeper warns about the unsigned `.pkg`. The user must allow
  it in System Settings (Privacy & Security).

Unsigned artefacts come from CI. Signing is a script the user
runs on their own machine, like `packaging/amo-sign.sh`. Keys and
credentials are never committed, and they go into CI secrets only if the
user decides so.

- `packaging/sign-windows.sh`: Authenticode with `jsign` from Linux
  (PE and MSI; key stores for Artifact Signing, Azure Key Vault, PKCS#11
  and YubiKey) ([jsign](https://ebourg.github.io/jsign/)) or
  `osslsigncode`. It signs the `.exe` files, the MSI is built from them,
  then the MSI is signed. Always with a timestamp.
- Certificate options for an individual in Hungary (prices seen
  2026-11-28):
  - Microsoft Artifact Signing (formerly Trusted Signing), $9.99 a month.
    Individuals must be in the US or Canada, so in the EU only a legal
    entity can use it
    ([quickstart](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart),
    [SKUs](https://learn.microsoft.com/en-us/azure/artifact-signing/how-to-change-sku)).
  - Certum Open Source Code Signing in the cloud, €49
    ([Certum](https://shop.certum.eu/open-source-code-signing-on-simplysign.html)).
    jsign does not list Certum's SimplySign, so the script may need
    `osslsigncode` with PKCS#11.
  - A standard OV certificate, from about $129 to €209 a year. Since 2023
    every code signing key must be in a hardware module
    ([CA/B Forum](https://cabforum.org/working-groups/code-signing/requirements/)).
  - EV is not worth it: "EV certificates no longer bypass SmartScreen".
    Every new certificate builds reputation over weeks, and Smart App
    Control blocks unsigned files
    ([Microsoft](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)).
- `packaging/sign-macos.sh`: `codesign --options runtime --timestamp`
  with a Developer ID Application certificate on each binary; build the
  `.pkg`; `productsign` with Developer ID Installer; `xcrun notarytool
  submit --wait`; `xcrun stapler staple`. From Linux, `rcodesign` does the
  same steps with an App Store Connect API key.
  - Apple Developer Program: 99 USD a year. An individual enrols under
    their legal name; an organisation needs a D-U-N-S number
    ([enrol](https://developer.apple.com/programs/enroll/)).
  - Notarization requires the hardened runtime and a secure timestamp
    ([notarizing](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)).
  - The NE entitlement is needed only for (c).
- The Firefox extension stays one `.xpi` for all platforms, signed with
  `amo-sign.sh` as today.

**Release builds in CI.** A workflow builds unsigned MSIs (x64, arm64)
and the `.pkg` on tags and on demand, and uploads them as artefacts. It
uses no secrets.

**Version numbers.** Today agents pick the next free `0.9.N` when they
build a `.deb` (AGENTS.md "Parallel work"). Format limits: MSI
`ProductVersion` is `major.minor.build` with major and minor ≤ 255 and
build ≤ 65535
([ProductVersion](https://learn.microsoft.com/en-us/windows/win32/msi/productversion)).
`CFBundleShortVersionString` is three integers
([Apple](https://developer.apple.com/documentation/bundleresources/information-property-list/cfbundleshortversionstring)).
`0.9.N` fits all three formats.

| Option | How | Effect on the Linux `.deb` | Effect on "pick the next free number" |
|---|---|---|---|
| V1 One shared version | every build on any platform takes the next `0.9.N`, reserved by pushing a git tag `v0.9.N` (a tag push is atomic, so two agents cannot take the same number) | format unchanged, but Linux numbers get gaps when Windows or macOS builds take numbers. Debian only needs them to increase, so gaps are fine. | the rule changes for Linux too: "free" means "no tag exists", not "no local `.deb`". AGENTS.md would say so. |
| V2 One version per platform (**chosen**) | Linux keeps `0.9.N`, and so does the WSL2 relay shipped in the `.deb`. The native Windows fallback and macOS start at `0.1.N`, each with its own counter, recorded in its progress file and tagged `windows/v0.1.N`, `macos/v0.1.N` | none | unchanged for Linux; the same rule per track for Windows and macOS. Compatibility between components is the control protocol's `hello {version}` (§11), not the package number. |
| V3 Shared release line, per-platform patch | one shared `major.minor` that moves together (e.g. `1.0`), patch numbers per platform | the Linux version jumps once when the line changes (`0.9.N` to `1.0.0`) | per-track counter within a line; changing the line is a user decision |

V2 needs no change to the Linux scheme now. V3 fits a joint 1.0 release
later. This section does not change the Linux scheme.

### 17.12 Tests and where they run

**Windows with WSL2.** The Linux integration suite (§15.4) runs inside the
distro almost unchanged: namespaces, the local lab, captures with
`AF_PACKET` and the Firefox tests with Linux Firefox. On top of it, a
WSL-specific set:

| Test | How |
|---|---|
| Interop blocked | from a profile shell, running `cmd.exe /c echo` and a `.exe` under `/mnt/c` fails; from a normal WSL shell it works |
| vsock blocked | from a profile shell, `socket(AF_VSOCK, …)` fails with `EPERM`; from a normal WSL shell it succeeds |
| Mirrored mode and kernel WireGuard (first spike) | in mirrored mode, a kernel WireGuard handshake with a lab peer outside the VM completes; a capture in the distro shows the reply arriving (§17.4 item 6) |
| `resolv.conf` stays private | during a profile session, `/mnt/wsl/resolv.conf` and another distro's `/etc/resolv.conf` are unchanged |
| Windows Firefox | geckodriver and Windows Firefox with the extension and the relay: exit/identity per container through the forwarded ports, default tabs direct, distro stopped means fail-closed state and no direct packets (capture on Windows with `pktmon`). Built in `test/winbrowser` (W7): `TestWinContainers`, `TestWinContainerExitIP`, `TestWinDistroStopped`, run on `lab-win11` by `test/lab/win11/browser-test.sh` |
| Relay framing | native messaging frames of 1 byte to 1 MiB, binary payloads and EOF through `wsl.exe`, both directions |
| Lifetime | Firefox closed and no WSL terminal: the distro stops and the forwarded ports disappear; with the keep-alive task it stays. Built in `test/winbrowser` (W8): `TestWinLifetimeIdle`, `TestWinLifetimeFirefox`, `TestWinLifetimeKeepAlive` (also `wsl --shutdown` and `--no-keep-alive`), `TestWinSystemdFdStoreAndScopes` (daemon restart keeps profiles and sessions: fd store, scopes) |
| Networking modes | NAT and mirrored: the suite passes in both (IPv6-only endpoints in mirrored mode only). W9: NAT mode on `lab-win11` (`itest.sh` and `browser-test.sh` with `networkingMode=nat`) and on `windows-latest` (CI job `wsl-nat`, `test/ci/wsl-nat.ps1`; no free-vm, no IPv6) |
| Port taking (new) | with the distro stopped, another Windows process binds a profile port: in mirrored mode the extension shows the fail-closed state and nothing reaches the port (W7: `TestWinDistroStopped`, `TestWinPortTakenAcrossRestart`, `TestWinMirroredPortReservation`). In NAT mode (W9: `TestWinNATPortTakingWhileRunning`, `TestWinNATPortTakenAcrossRestart`, `TestWinPortTakenAcrossRestart`): while the distro runs, no squatter gets a connection; **if it binds first it gets all of them** (§17.8), and the tests assert that measured limit |

**macOS and the native Windows fallback.** The Linux tests map like this.
"Lab" means in-process WireGuard server peers on their own userspace
stacks, as in the spike, which need no host networking:

| Linux test | macOS and native Windows |
|---|---|
| Isolation / overlap | two and four profiles against lab peers with the same `10.99.0.0/24` and names; real server: `free-vm` from a VM with IPv6 |
| Fail closed | profile down, worker killed, tunnel closed, peer gone, destination outside `AllowedIPs`, IPv6 without an address: SOCKS requests and container loads fail. A capture on the physical interface (Windows: `pktmon`; macOS: `tcpdump`) shows only UDP to the endpoint, and no test marker. |
| DNS | marker names resolve only through the profile; they never appear in a capture outside the tunnel, nor in the host resolver cache (Windows: `Get-DnsClientCache`) |
| Thread safety | the spike's concurrent test, scaled up across four profiles and workers |
| Browser | geckodriver with the installed Firefox (161 on `windows-latest`, 160 on `macos-latest`, [runner images](https://github.com/actions/runner-images)); exit/identity per container, default tabs direct, daemon stopped means error page and no direct packets |
| No host or LAN access | host `127.0.0.1` listener, host LAN address, gateway: unreachable through a profile |
| Access control | a second local user (created on the runner) in and out of the `vpncell` group; pipe/socket refused, `socks` refused |
| Import safety | the importer's unit and fuzz tests already run on all platforms (CI `cross-compile` vets them; native runs to be added) |
| Daemon restart | restart the service / `launchctl kickstart -k` during a page-load loop; workers keep serving |
| `down` with sessions | not applicable while terminals are not confined |
| Port squatting (new) | Windows: with the daemon stopped, a second user binds a profile port; the extension shows the fail-closed state and the squatter receives nothing |

Where they run:

- **GitHub-hosted runners** (`windows-latest`: Windows Server 2025, admin,
  UAC off; `macos-latest`: macOS 26 arm64 with passwordless sudo; free for
  a public repository,
  [runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)):
  unit tests, lab tests, service/LaunchDaemon install from the built
  package, browser tests, captures. Runners have no IPv6, so they cannot
  reach `free-vm` (IPv6-only endpoints, §15.1;
  [runner-images#668](https://github.com/actions/runner-images/issues/668)). No secrets and no `.env`.
  The runner is disposable, so the tests may install, uninstall and
  create users. This needs no hard limits beyond "no secrets".
- **WSL2 on the runners:** `windows-latest` (Windows Server 2025) has
  WSL 3.0.5 with WSL2 preinstalled
  ([runner image](https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-VS2026-Readme.md)),
  so the WSL suite in NAT mode can run in CI. About 1 % of WSL2 jobs
  freeze there
  ([runner-images#14938](https://github.com/actions/runner-images/issues/14938)),
  and Server 2025 is not Windows 11, so mirrored mode may differ.
- **A Windows 11 VM** on the user's Proxmox (90-day Enterprise evaluation
  ISO, OVMF with Secure Boot, vTPM;
  [evaluation](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise),
  [Proxmox](https://pve.proxmox.com/wiki/Windows_11_guest_best_practices)).
  It needs nested virtualization for WSL2: CPU type `host` and nested
  KVM on the Proxmox host
  ([WSL FAQ](https://learn.microsoft.com/en-us/windows/wsl/faq),
  [Proxmox](https://pve.proxmox.com/wiki/Nested_Virtualization)).
  It runs the WSL suite in mirrored mode against `free-vm` over IPv6,
  with a desktop Windows Firefox. Microsoft's free developer VMs are no
  longer offered. This VM is a shared resource, like `free-vm` (one
  agent at a time).
- **macOS:** the licence allows macOS VMs only on Apple hardware ("up to
  two (2) additional copies… on each Apple-branded computer",
  [macOS Tahoe SLA](https://www.apple.com/legal/sla/docs/macOSTahoe.pdf)).
  Options: a Mac the user owns, or a cloud Mac for a day when needed
  (Scaleway Mac mini M4 about €0.22 an hour with a 24-hour minimum, seen
  in search results only; AWS EC2 Mac has a 24-hour minimum host
  allocation,
  [FAQ](https://aws.amazon.com/ec2/instance-types/mac/faqs/)). Real-server
  tests and the (c)/(d) spikes need one of these. Decision
  (2026-11-29): no Mac for now. macOS runs on the GitHub runners only,
  so real-server and IPv6 tests and the (c)/(d) spikes wait until a Mac
  is available.
- **This Linux host:** cross-compiling only. It never runs Windows or
  macOS tests, and the hard limits in AGENTS.md stay as they are.
- AGENTS.md gets each platform's test host, commands and shared resources
  once the hosts exist. The Windows 11 VM is the first.

### 17.13 Decisions (approved 2026-11-29), and open items

The user decided these on 2026-11-29:

1. **Isolation approach per OS:** Windows runs the Linux package in WSL2
   (§17.4). macOS uses (a), a userspace stack behind SOCKS (§17.3).
2. **Windows without WSL2:** the native fallback is built later, and only
   if users ask for it.
3. **Terminal guarantee outside WSL and on macOS:** T0 + T1 (§17.7).
   T2 and T3 are later decisions.
4. **OpenVPN:** on Windows it comes with WSL2. On macOS: O1, not in the
   first version; then a spike of O2 (`openvpn` 2.7 over `unix:`)
   (§17.6). Whether the `.pkg` ships `openvpn` or uses Homebrew is
   decided with that spike.
5. **Ubuntu on WSL2 is a supported Linux variant:** the same 26.04
   package, with the WSL changes of §17.4. Mirrored networking mode is
   supported and tested first; NAT mode followed in W9 (#119), with the
   limits of §17.4 item 6 and §17.8. This depended on the
   first Windows spike: a kernel WireGuard handshake reply must reach
   the distro in mirrored mode (§17.4 item 6). The spike passed on
   2026-11-29, so mirrored mode comes first, with kernel WireGuard.
6. **Signing:** unsigned builds only, for now. The Apple Developer
   Program and a Windows certificate are a later decision (§17.11).
   Until then, Smart App Control blocks the unsigned relay `.exe`, so
   Windows Firefox containers do not work where it is on, and Gatekeeper
   warns about the unsigned macOS `.pkg`.
7. **Version scheme:** V2 (§17.11). Linux keeps `0.9.N`, and the WSL2
   relay `.exe` ships in the `.deb` with the same version. The native
   Windows fallback (MSI) and macOS start at `0.1.N`, each with its own
   counter.
8. **Test hosts:** a Windows 11 VM on the homelab with nested
   virtualization, for WSL2. No Mac for now: macOS runs on the GitHub
   runners only (§17.12).

Open items (to settle during implementation, not decisions):

- WSL2, mirrored mode: kernel WireGuard handshake with an **IPv4**
  endpoint (§17.4 item 6). The first spike used an IPv6 endpoint only.

- Native Windows throughput (fallback only): 18.5 MB/s on the runner
  over loopback. Measure against a real server; check the RIO bind and
  the UDP buffer sizes.
- ~~The fail-closed proxy target on Windows, checked with captures~~ Done
  (W7, #117): `0.0.0.0:1` (§17.8). Still open for macOS: its privileged
  port 1 is expected to work as on Linux; checked with the macOS track.
- ~~Whether a non-admin can bind `127.0.0.1:700` on Windows~~ Done (W7): a
  standard user's token (`administrator: False`, `LogonUser` and
  impersonation) binds `127.0.0.1:700`, `127.0.0.1:1`, `0.0.0.0:700` and
  `::1:700`; there is no privileged range (§17.8).
- ~~System proxy fallback when the vpncell proxy fails (§17.10)~~ Done
  (W7): it leaked on Windows and on Linux; fixed in the extension (§17.10).
- ~~WSL2, first spike on the Windows 11 VM: kernel WireGuard handshake
  replies in mirrored mode (§17.4 item 6).~~ Done 2026-11-29: they reach
  the distro (`test/spikes/wslwg`).
- ~~WSL2: whether mirrored mode reserves forwarded ports exclusively on
  Windows~~ Done (W7): it does, in both directions (§17.4). ~~Scopes and
  the fd store under WSL's systemd~~ Done (W8): they work (§17.4 item 7).
- WSL2 backends (§17.6.1): ~~OpenConnect in the distro~~ done (W10:
  the lab tests pass in mirrored mode); IKEv2
  needs `CONFIG_XFRM_INTERFACE`, which Microsoft's x64 WSL kernel does
  not build. Check again on the Windows 11 VM, and arm64 when possible
  (W10: there is no arm64 Windows host, so arm64 is still not tested).
- `socks.errCode` maps Linux errnos; with gVisor errors (macOS, native
  Windows) it needs its own mapping (deferred from #80).
- ~~README: a per-OS support matrix, written when a platform ships~~ Done
  (W10, #120): README "Supported platforms".
