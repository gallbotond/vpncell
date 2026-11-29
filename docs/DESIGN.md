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

### 4.5 OpenConnect (design for #81, not built yet)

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
| Hook variables (ocserv) | `TUNDEV`, `VPNGATEWAY`, `VPNPID`, `INTERNAL_IP4_ADDRESS`/`_NETMASK`/`_NETMASKLEN`/`_NETADDR`/`_MTU`, `INTERNAL_IP4_DNS` (**holds the IPv6 DNS server too**: `10.99.0.53 fd99::53`), `INTERNAL_IP6_ADDRESS`, `INTERNAL_IP6_NETMASK` (`addr/len`), `CISCO_DEF_DOMAIN` (space-separated list), `CISCO_SPLIT_DNS`, `CISCO_SPLIT_INC`/`_EXC` with `_n_ADDR`/`_MASK`/`_MASKLEN`, `CISCO_IPV6_SPLIT_INC_n_ADDR`/`_MASKLEN`, and the raw `X-CSTP-*` headers, among them `X-CSTP-Session-Timeout-Remaining` (seconds until the login expires). The variables are the same on `reconnect`. |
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
  - at most 64 split routes per list, 8 DNS servers and 8 search
    domains;
  - `X-CSTP-Session-Timeout-Remaining` a decimal number, `0` or `none`;
  - no newline or other control character in any value it uses.
  An invalid value fails the hook (phase `failed`, `error: "hook: <name>:
  invalid"`, `SIGHUP` as above). The hook never applies part of a
  configuration: it checks everything first, then moves and configures
  the tun. This matters most for the OC8 protocols, whose settings come
  from XML or JSON and can hold any character. Values are only written
  through netlink and JSON; nothing passes through a shell.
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
  lines in the unit's journal, classified as in 4.5.6. `LogHint`:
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
| `auth-failure` | `Login failed.`, `401 Authentication failed` | login | 3 | no |
| `login-failed` | any other login failure, including `User input required in non-interactive mode` after a form vpncell did not expect (password change, extra OTP field, banner) | login | 3 | no |
| `login-needed` | `Cookie was rejected by server`, or no cookie (`interactive`/`sso`) | tunnel | 2 | no |
| `cookie-rejected` | a cookie the unit has just obtained is refused (`password-file`/`certificate`) | tunnel | 3 | no |
| `unreachable` | `Failed to open HTTPS connection`, connection refused, timeout, name not resolved — and **only if** no TLS session with the gateway was established in this attempt (OC3 pins both the transport lines and the line that shows the server answered) | login | 1 | yes |
| `unreachable` | the same lines | tunnel | 1 | yes |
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
   literal>`; the cookie is printable ASCII without spaces or newlines, at
   most 4 KiB. It keeps the cookie in memory only (in the redacting secret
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

- **SSO port 29786:** openconnect listens on this fixed local port for the
  browser's callback (4.5.1). Only one SSO login can run at a time on the
  host; a second one, or another local user who holds the port, makes it
  fail with `Failed to listen on local port 29786`. Whether openconnect
  listens on IPv4 only, and so whether another user could listen on
  `[::1]:29786` and receive the redirect, is checked in OC6 before SSO
  ships.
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
| OC8 #89 | `protocol = gp, pulse, nc, f5, fortinet, array` | login phase against OpenConnect's fake servers, including GlobalProtect's portal → gateway step with the gateway in `allowed_hosts` (and refused without it); README says which vendors are tested end to end |
| OC9 #90 | interop checks (Keycloak, ASAv if obtainable, a volunteer's real ASA/FTD, a load-balanced ASA/FTD that redirects the login), release notes | manual checklist |

Until OC7, clients that do not know `login-needed` show it like a failure:
the popup's state pill is red and the badge shows `!` (fail closed).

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

### 4.6 IPsec IKEv2 (design for #60 and #91, not built yet)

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

Not covered by the spike: NAT-T through a NAT, MOBIKE and host network
changes, DPD timeouts (IK4); PSK and EAP (IK3); libreswan and Windows
(IK5); a vpncell charon next to a system strongSwan in the **same**
namespace (4.6.5).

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
  <profile>"`, `start_action = none`, `dpd_action = restart`,
  `close_action = none`. Then `initiate`.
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
    path MTU minus ESP overhead; IK2 measures it, 1400 in the spike), link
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
  load = random nonce openssl pem pkcs1 pkcs8 x509 revocation constraints pubkey socket-default kernel-netlink vici updown
  # IK3 adds: eap-identity eap-mschapv2 eap-tls eap-gtc
  port = 0                  # random IKE ports (verified)
  port_nat_t = 0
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
# ik-hook needs CAP_SYS_ADMIN for setns
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_IPC_LOCK CAP_SYS_ADMIN
NoNewPrivileges=yes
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
  to stop and mask it. Coexistence with a system strongSwan is IK4's
  question (4.6.5).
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
  host. A system strongSwan or libreswan in the same namespace was **not**
  tested. Risks to test: anything that flushes all XFRM state (`ip xfrm
  state flush`, another IPsec daemon's start-up) ends vpncell's tunnels
  (vpncell then sees the CHILD_SA go down and initiates again); two
  charons allocate `reqid`s independently. IK4 tests coexistence with a
  system strongSwan in a test namespace. Until then the daemon refuses
  IKEv2 while a system strongSwan unit is active (4.6.4).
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
  the IKE_SA is `CONNECTING` or after `down-client` with
  `dpd_action = restart`; `failed: <reason>` from charon's log lines for
  the connection (IK3 classifies authentication failures, unreachable,
  proposal mismatch, as #14 did for OpenVPN). Bytes from `list-sas`.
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
- **Host network change or resume:** MOBIKE (on by default) moves the
  IKE_SA to the new address; without MOBIKE support at the gateway, the
  daemon initiates again. IK4 verifies both.
- **First start after boot / uninstall** (§13): delete `vpnik*` links in
  the host namespace and XFRM entries in vpncell's `if_id` range; stop
  `vpncell-charon.service`.

#### 4.6.7 Logins

Certificates, PSK, EAP-MSCHAPv2 with a password file and EAP-TLS are
non-interactive (IK2, IK3): the daemon loads the secrets over vici.
Interactive EAP (password or OTP typed by the user) reuses the `login`
request and the `login-needed` state designed for OpenConnect (§4.5.8,
§11): the CLI asks for the secret, sends it in
`login`, the daemon loads it with `load-shared` and initiates; it is kept
in charon's and the daemon's memory only (IK6, after OC5).

#### 4.6.8 Where the code lives

| Package | What | Platform |
|---|---|---|
| `internal/profile` | `[ikev2]` section and its validation | portable |
| `internal/importer` | `ikev2.go`: the TOML import file (4.6.10), proposals, identities, files (pure functions, fuzzed) | portable |
| `internal/backend/ikev2` (new) | XFRM interface, vici client (`github.com/strongswan/govici`), `ik-hook`, status, stale-entry cleanup | Linux only |
| `internal/daemon` | wiring, charon unit start/stop, vici events | Linux only |
| `packaging/` | `vpncell-charon.service`, `/usr/lib/vpncell/strongswan.conf`, `Suggests: charon-systemd`, the AppArmor include and its dpkg file trigger, the NetworkManager drop-in gets `interface-name:vpnik*` | Linux only |
| `internal/brand` | `IkIfPrefix = "vpnik"`, `CharonUnit`, `CharonVici`, the `if_id` base | portable |

`govici` is pure Go; only the Linux-only backend imports it.

#### 4.6.9 Layers

| Layer | Ships | Tests |
|---|---|---|
| IK0 #91 | this design; `test/ikspike` | the spike (4.6.1), repeatable with `make spike-ikev2` |
| IK1 #92 | strongSwan responder in `test/lab` (certificates, virtual IP pools, DNS through the configuration payload), from the spike's responder | harness self-test: a lab-namespace client connects |
| IK2 #93 | `backend = "ikev2"`, certificate login (CA pinned per connection), IPv4, full tunnel; `vpncell-charon.service`, strongswan.conf, `ik-hook`, status from vici, stale-entry cleanup; `Suggests: charon-systemd` and the README's mask step; the AppArmor include (postinst, dpkg file trigger) and the daemon's checks for it and for an active system strongSwan (4.6.4) | isolation; fail closed; leak capture: only UDP 500/4500 (or ESP) to the gateway; host routes, rules, nftables and `xfrm_acq_expires` unchanged; host SPD policies only with vpncell `if_id`s (plus charon's socket policies); a gateway certificate from another profile's CA is refused; up refused while `strongswan.service` is active or the include is missing |
| IK3 #94 | PSK, EAP-MSCHAPv2 (password file), EAP-TLS; IPv6 inside and outside; split routes from narrowed selectors; search domains (`INTERNAL_DNS_DOMAIN` through `PLUTO_*` if charon exports it, else the Unity attribute; to verify); failure reasons | one lab variant each |
| IK4 #95 | rekey, DPD, NAT-T through a lab NAT, MOBIKE and host network changes, `Adopt`, charon restart; strongSwan on `free-vm`; coexistence with a system strongSwan in a test namespace (4.6.5) | overlap, real IPv6 path, leak capture on `ens18`, restarts during traffic |
| IK5 #96 | libreswan responder; Windows RRAS (manual) | libreswan in `make itest`; Windows checklist |
| IK6 #97 | interactive EAP through `login`, `login-needed`, `import --from-nm` for NetworkManager-strongswan | secrets never in `ps`, the journal or `/run/vpncell`; refused login gives `login-needed`; NM golden test |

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
  Established proxied connections are closed when the old process exits.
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
- Limits: per-profile connection cap, handshake timeout, no logging of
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

# [openconnect]                 # planned (§4.5), backend = "openconnect"
# gateway       = "https://vpn.example.com/engineering"
# protocol      = "anyconnect"  # OC8: gp, pulse, nc, f5, fortinet, array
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

# [ikev2]                       # planned (§4.6), backend = "ikev2"
# server     = "vpn.example.com"
# remote_id  = "vpn.example.com"
# auth       = "pubkey"         # "psk" | "eap-mschapv2" | "eap-tls" (IK3)
# ca         = "/etc/vpncell/secrets/corp/ca.pem"
# cert       = "/etc/vpncell/secrets/corp/client.pem"
# key        = "/etc/vpncell/secrets/corp/client.key"
# local_id   = ""               # default: the certificate's subject
# remote_ts  = ["0.0.0.0/0", "::/0"]
# ipv6       = true             # also ask for an IPv6 virtual IP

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
sudo vpncell import NAME --openconnect URL [--protocol anyconnect]
     [--servercert pin-sha256:…]... [--allow-host H]... [--usergroup G] [--user U]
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
- `--password-file`: the file's first line, stored as
  `secrets/<name>/password` (0600 root). With `--user`.
- `--cert`/`--key`: PEM or PKCS#12, copied to `secrets/<name>/`.
  Encrypted keys and PKCS#12 with a passphrase are rejected (nothing could
  type the passphrase), as for OpenVPN. PKCS#11 and TPM keys: later.
- `--login interactive|sso` stores no secret at all.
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

**IKEv2** (planned, §4.6; IK2 first) — vendors have no common client file
(Windows uses PowerShell or phonebook entries, macOS `.mobileconfig`,
strongSwan `swanctl.conf` with scripts), so vpncell takes its own small
TOML file, with an allowlist like the others:
`sudo vpncell import NAME --ikev2 FILE`.

```toml
server    = "vpn.example.com"      # host name or address; port 500 (4500 with NAT-T)
remote_id = "vpn.example.com"      # default: server
local_id  = ""                     # default: the certificate's subject / the EAP identity
auth      = "pubkey"               # IK2: pubkey; IK3: psk, eap-mschapv2, eap-tls
ca        = "ca.pem"               # CA for the gateway's certificate (pubkey, eap-*)
cert      = "client.pem"           # pubkey, eap-tls
key       = "client.key"           # unencrypted PEM; encrypted keys are rejected
psk_file  = "psk.txt"              # psk (IK3)
eap_identity  = "alice"            # eap-mschapv2 (IK3)
password_file = "password.txt"     # eap-mschapv2 (IK3)
remote_ts = ["0.0.0.0/0", "::/0"]  # what to send into the tunnel; narrower = split tunnel
ipv6      = true                   # ask for an IPv6 virtual IP too
ike_proposals = []                 # optional strongSwan proposal strings; default: charon's
esp_proposals = []
mobike    = true
```

- Referenced files are read by the CLI and stored under
  `secrets/<name>/` (0600 root); the profile's `[ikev2]` section points at
  them. The daemon gives them to charon over vici; charon never reads them.
- Rejected: unknown keys; anything that runs a program (`updown`);
  anything vpncell sets itself (`if_id_*`, `mark_*`, `vips`,
  `local_addrs`, `local_port`, `start_action`, `install_policy`,
  `policies`); IKEv1 (`version = 1`, aggressive mode, XAuth); encrypted
  keys; weak proposals (`modp768`, `modp1024`, `des`, `3des`, `md5`;
  `sha1` with a warning); PSKs under 20 bytes (warning: offline guessable).
- `import --from-nm` for NetworkManager-strongswan connections is IK6.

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
(`no-login`, `cookie-rejected`, `expired`). Clients that do not know the
state treat it as a failure (the extension already does).

**The cookie** is a secret like the SOCKS password: it travels only in
`login` (client → daemon) and `tunnel_secret` (daemon → `oc-exec`, root),
never in a reply to any other request, an event, a log line, argv, the
environment or a file. `oc-exec` hands it to openconnect on a pipe as
stdin (`--cookie-on-stdin`).

`vpncell status --json` prints the `status` reply. Errors are
`{error: {code, message}}`. Limits: request size, per-uid exec rate,
idle timeouts. The SOCKS credentials are the only secret ever sent to a client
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
    (`PTRACE_MODE_READ_FSCREDS` then sees the same user).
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
    links deleted.
36. **`import --replace` keeps settings** (#16). The daemon parses the old
    profile and carries over `autostart`, `[access]`, `[dns]` (same
    backend only), `[routing]`, `[socks]`, `[status]` and `[security]`
    unless the request sets them; the CLI sends `$SUDO_USER` as a default
    for new profiles only. Secrets are written to
    `secrets/.<name>.new`, the profile is validated, the old folder is
    renamed to `secrets/.<name>.old`, the new one into place, and the
    profile file written; if that fails, the old folder is put back.
    Imports are serialized.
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
    the subscription on shutdown are not logged.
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
    paths; WireGuard settings become a wg-quick file. The daemon's import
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
| Test VM `free-vm` (gcloud e2-micro, Docker) | 1 × ocserv, 1 × strongSwan, next to wg-easy and OpenVPN | 1 GB RAM, about 440 MB free on 2026-11-28, no `/dev/kvm`: small containers only (limit about 64 MB each). Gives the real IPv6 internet path, exit IP and leak captures. Changes follow the VM rules (backups, README note). |
| Homelab (Proxmox), created by the user | Keycloak, Cisco ASAv, Windows Server RRAS (#63) | Reached over the LAN from this host. Interop only; nothing in `make itest` depends on them. |
| Larger gcloud VM, on demand (#64) | Pay-as-you-go FortiGate or Palo Alto VM-Series | Only for checks the homelab cannot do, because the vendor's free option does not allow them. The user decides each time; create, test and delete the same day. |

**Shopping list: software.** Versions are what Ubuntu 26.04 has on
2026-11-28, unless the row says otherwise.

| Software | Where | Source | License | Why |
|---|---|---|---|---|
| openconnect 9.12 | this host (client) | Ubuntu universe | LGPL-2.1 | The client: `--authenticate`, `--cookie-on-stdin`, `--external-browser`, `--script`. Debian has 9.21; move only if 9.12 lacks something. |
| ocserv 1.3.0 | local lab, `free-vm` | Ubuntu universe; Debian 12 container on the VM | GPL-2.0 | AnyConnect server: password, certificate, TOTP, RADIUS, DTLS, IPv6. |
| ocserv ≥ 1.6.0 | local lab | Pinned source tarball, built into a test directory | GPL-2.0 | OIDC browser mode (`auth = oidc[mode=browser]`) for SSO tests; added in 1.6.0 (2026-10-16), needs GnuTLS ≥ 3.8.2 (Ubuntu: 3.8.12). |
| Dex | local lab | `go install` at a pinned version | Apache-2.0 | Small OIDC provider with static test users for automated SSO tests. |
| oathtool 2.6.14 | test harness | Ubuntu | GPL-3.0 | TOTP codes for OTP tests. |
| strongSwan 6.0.4: `charon-systemd`, `strongswan-swanctl`, `libcharon-extra-plugins` | this host (client), local lab | Ubuntu universe | GPL-2.0+ | IKEv2 client and responders, EAP methods, XFRM interfaces. |
| strongSwan | `free-vm` | Debian 12 container | GPL-2.0+ | IKEv2 responder on the real internet path. |
| libreswan 5.2 | local lab | Ubuntu | GPL-2.0 | Second IKEv2 implementation for interop. |
| FreeRADIUS 3.2.8 (optional) | local lab | Ubuntu | GPL-2.0 | RADIUS behind ocserv and EAP-RADIUS behind strongSwan. |
| Keycloak (optional) | homelab VM | Upstream release | Apache-2.0 | Realistic SSO with TOTP MFA, SAML for the ASAv. |

**Shopping list: VMs.**

| VM | Where | Size | For | Needed? |
|---|---|---|---|---|
| `free-vm` (existing) | gcloud | e2-micro, unchanged | ocserv + strongSwan containers (#61, #62) | yes |
| `lab-idp` | homelab | 2 vCPU, 2–4 GB RAM, 10 GB, Debian 13 | Keycloak: SSO + MFA, SAML for the ASAv | recommended |
| `cisco-asav` | homelab | 1 vCPU, 2 GB RAM, 8 GB (qcow2) | Real AnyConnect headend: Cisco login forms, DTLS, SAML | optional; needs a Cisco account with download rights; 100 kbps without a license, AnyConnect sessions without a license uncertain |
| `win-ikev2` | homelab | 2 vCPU, 4 GB RAM, 40 GB | Windows Server 2025 evaluation (180 days, free) with RRAS: IKEv2 interop | optional |
| FortiGate pay-as-you-go | gcloud, on demand | about 2 vCPU / 4 GB | Fortinet IKEv2 dial-up interop | only if a user asks |
| Palo Alto VM-Series pay-as-you-go | gcloud, on demand | at least 2 vCPU / 6.5 GB | GlobalProtect interop | only if a user asks |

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
