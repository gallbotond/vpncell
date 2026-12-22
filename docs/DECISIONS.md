# Decisions for the build session

These decisions were agreed on 2026-11-24, before the build started. They add to
[vpncell-build-prompt.md](vpncell-build-prompt.md). Where they differ from the
prompt, this file wins.

## Build and test environment

- **Run everything directly on this host.** It is a disposable Proxmox VM set up
  to look like a work laptop: Ubuntu 26.04.1 LTS, KVM, LXD, Docker, passwordless
  sudo. No extra test VM is needed.
- **Full autonomy on this host.** The VM is disposable, so any action that
  needs `sudo` is allowed without asking. Examples: install apt packages (Go,
  build tools, tcpdump, and so on), install and remove the built `.deb`, enable
  and start systemd units, create the `vpncell` group and add the user to it, add
  or change AppArmor profiles, change sysctls and kernel modules, create test
  namespaces, interfaces and firewall rules, and write native messaging
  manifests (per-user, system-wide, snap and portal entries). Document each
  AppArmor change, as the prompt requires. The only limits are the ones below:
  keep the host's network connection and Tailscale working.
  **Outdated (2026-11-28):** the host is no longer disposable. `/etc/vpncell`
  now holds the user's real profiles. The "sudo" section in
  [AGENTS.md](../AGENTS.md) limits what sudo may do and wins over this bullet.
- The host's own network connection must keep working throughout. This is
  already a requirement of the prompt; on this host it also keeps the session
  reachable.

## Supported platform

Approved by the user on 2026-11-29 (issues #69, #70; design in
[DESIGN.md](DESIGN.md) §17, decisions in §17.13). Until DESIGN.md §17 is
merged to `main`, no Windows or macOS platform code is written.

- **Linux: Ubuntu 26.04 LTS.** Full design (§1–§16): namespaces, confined
  terminals, WireGuard and OpenVPN. Keep Ubuntu-specific parts in one
  place, as the prompt says. 24.04 is not supported or tested.
- **Windows 11 (x64, arm64): the Ubuntu 26.04 package inside a WSL2
  distribution** (§17.4). Profiles, WireGuard, OpenVPN and confined
  `vpncell shell` work there as on Linux, with small WSL-specific
  changes in `internal/platform`. Windows Firefox containers use the
  same profiles through WSL's localhost forwarding and a small Windows
  native messaging relay. Windows programs outside WSL are not confined:
  `vpncell env` (best effort, not fail-closed, may leak DNS) is all they
  get. Mirrored networking mode is supported and tested first; NAT mode
  followed in W9 (#119) with two limits: no IPv6, and a Windows process
  that takes a profile's port while WSL is stopped receives the browser's
  connections (DESIGN.md §17.8). The spike behind mirrored mode first passed on 2026-11-29:
  kernel WireGuard handshake replies reach the distro in that mode, for
  an IPv6 endpoint (§17.4 item 6, `test/spikes/wslwg`). An IPv4 endpoint
  is not tested yet: the lab has none.
- **OpenConnect and IKEv2 off Linux** (§17.6.1): in WSL2, OpenConnect
  should work as on Linux (tun device; not tested). IKEv2 needs
  `CONFIG_XFRM_INTERFACE`, which Microsoft's x64 WSL kernel does not
  build; to be checked on the Windows 11 VM. Neither on macOS for now.
- **macOS 15 or later (Apple silicon and Intel): Firefox containers
  with WireGuard profiles.** Each profile is a userspace WireGuard +
  network stack in its own worker process, reached only through its
  SOCKS proxy (§17.3). No adapter, route, firewall rule or DNS setting
  is created on the host. Overlapping subnets and per-profile DNS work
  as on Linux.
- **Terminals on macOS are not confined (T0 + T1).** `vpncell shell` and
  `vpncell run` refuse there. `vpncell env <profile>` prints proxy
  variables for programs that honour them, and says that it is best
  effort, not fail-closed and may leak DNS (§17.7). An enforced mode
  (Seatbelt) is a later, separate decision after a spike.
- **OpenVPN on macOS: not in the first version.** `openvpn` 2.7
  feeding the userspace stack through `--dev-node unix:` is the next
  step, after a spike (§17.6). On Windows, OpenVPN comes with WSL2.
- **Windows without WSL2** (native service with the macOS worker
  design, Firefox and WireGuard only) is a fallback, built later and
  only if users ask for it (§17.3).
- **Not chosen:** a kernel driver or WFP filters on Windows (WSL2
  makes them unnecessary), and a NetworkExtension system extension on
  macOS. They need EV or Apple entitlement signing, and per-app routing
  would still not give overlapping subnets (§17.2).
- **Signing: unsigned builds only, for now** (§17.11). Paid accounts
  (Apple Developer Program, a Windows certificate) are a later decision.
  Limitation until then: with Smart App Control on, Windows blocks the
  unsigned relay `.exe`, so Windows Firefox containers do not work on
  those machines. On macOS, Gatekeeper warns about the unsigned `.pkg`
  and the user must allow it in System Settings.
- **Version numbers: one counter per platform (V2, §17.11).** Linux
  keeps `0.9.N`. The WSL2 relay `.exe` ships in the `.deb` with the same
  version. The native Windows fallback (MSI) and macOS start at `0.1.N`,
  each with its own counter, tagged `windows/v0.1.N` and `macos/v0.1.N`.
- **Test hosts:** a Windows 11 VM on the homelab for WSL2. No Mac for
  now; macOS is tested on the GitHub runners only (§17.12).

## Language

- **Go** for the daemon, the CLI and the native messaging host. Explain the
  choice in `DESIGN.md`.

## Name

- The placeholder was "vpnns". At the design review (2026-11-24) the user chose
  **`vpncell`**, as `DESIGN.md` §1 proposed. It is used everywhere: binaries,
  systemd units, group, paths, extension ID, Go module, docs and the GitHub
  repository name.

## Review gate

- **Stop after `DESIGN.md`**, as the prompt says. Write no code until the user
  approves the design. After approval, build all six steps without further
  stops.

## Git and GitHub

- Create a **private** GitHub repository under the **`gallbotond`** account
  (`gh` is already logged in) and push `main`.
- Work on **one branch and one pull request per build step**.
- **The session merges each PR itself** once that step's tests pass, then
  starts the next step from the updated `main`. The user reviews afterwards.

## Test VPN servers

- The user has VPN servers, and test services behind them, on a **Google Cloud
  VM** (`free-vm`), reached from this host with `gcloud compute ssh` through
  IAP. Inspect the VM before designing the tests, and decide from what is
  there: which VPN servers run, which networks and services are behind them,
  and whether the overlapping setup below already exists.
- **What runs there** (as of 2026-11-24, all in Docker): `wg-easy` (WireGuard,
  UDP 51820), `openvpn` (UDP 1194), `openvpn-ui`, and test services behind the
  VPNs (`whoami`, `nginx`, `iperf3`).
- **Admin UIs, reachable only over the tailnet.** This host is on the user's
  tailnet. `tailscale serve` on the VM publishes:
  - wg-easy: `http://free-vm:51821`
  - openvpn-ui: `http://free-vm:18080`

  Use the name `free-vm` (or its full MagicDNS name), not the tailnet IP:
  `tailscale serve` returns 404 for requests addressed to the IP. The user
  reaches the same UIs at `http://localhost:51821` and `http://localhost:18080`
  on their own computer through an SSH tunnel; those addresses do not work on
  this host.
- **Credentials for the admin UIs** are in `.env` in the repository root. It
  is ignored by git (`.gitignore`) and readable only by the user. These are
  test services only, so the build session may use the credentials freely to
  log in and to create VPN clients and profiles for the tests. The file is not
  in `KEY=VALUE` format; it has two blocks separated by a blank line, wg-easy
  first and openvpn-ui second, each with three lines: the URL, the username
  and the password. Never commit `.env`, and never copy its values into code,
  logs, commit messages, pull requests or test fixtures; read them at runtime.
- **The VPN endpoints are IPv6 only.** The VM has no public IPv4, only
  a public IPv6 address (not recorded here). wg-easy and OpenVPN clients
  must connect to that address. This host has working IPv6, so the tests can run from here.
- **Tailscale runs on this host.** The build and the tests must not disturb it:
  leave its routing table, firewall chains and DNS settings alone, so that the
  session stays reachable. Packet captures in the leak tests will also see
  Tailscale's own traffic (WireGuard on UDP 41641, DERP relays over HTTPS);
  exclude it explicitly and document how, without counting it as a leak or
  hiding real leaks. Never use the VM's tailnet address as a VPN endpoint in
  tests.
- The required tests still apply in full: overlapping `10.99.0.0/24` behind two
  profiles, WireGuard and OpenVPN, and mixed setups. If the VM does not provide
  what a test needs, say exactly what is missing and ask before changing the
  server side.

## Firefox

- **Signing:** build an unsigned `.xpi`. Automated tests install it as a
  temporary add-on through geckodriver. Ship a script for AMO *unlisted*
  signing; the user runs it with their own API keys. The session never uploads
  the extension to Mozilla.
- **Snap Firefox:** the installed snap (`firefox` 160, `latest/stable`) is the
  snap test target.
- **Non-snap Firefox:** use Mozilla's official tarball, unpacked into a test
  directory. It stands in for the deb from Mozilla's APT repository (same binary,
  same native messaging manifest paths). Do not add Mozilla's APT repository and
  do not replace the snap.

## Network behaviour

- **IPv6 fails closed.** If a tunnel carries no IPv6, the namespace has no IPv6
  route, so IPv6 connections fail at once and applications fall back to IPv4
  through the tunnel. IPv6 works in a profile only when the tunnel provides it.
  Do not disable IPv6 with a sysctl.

## Design review (2026-11-24)

The user reviewed and approved `DESIGN.md`, with these decisions:

- **Name:** `vpncell` (see "Name" above).
- **`vpncell shell <profile>`** starts the caller's `$SHELL`, taken from the
  client's environment, as an interactive shell (not a login shell). If
  `$SHELL` is unset, it uses the shell from the caller's passwd entry. The
  README documents this.
- **Test VM changes (`DESIGN.md` §15.2):**
  - Approved: item 1 (one DNS container per service network, pushed by both
    VPNs), item 2 (IPv6 in the OpenVPN tunnel with NAT66) and item 4 (new VPN
    clients through the admin UIs).
  - Not approved: item 3 (a second server of each type). The local lab covers
    WG+WG and OVPN+OVPN overlap.
  - Every change on the VM is documented in the README's test section.
- **Git:** one branch and one PR per build step; the session merges each PR
  when that step's tests pass.
- **Autonomy limits:** never change this host's routing tables, ip rules,
  firewall chains or DNS settings; never commit `.env` or copy its values;
  never upload the extension to Mozilla. A design part that does not work is
  replaced by an alternative that keeps the no-leak and fail-closed
  guarantees, recorded in `DESIGN.md` §12.

## ping in profile sessions (issue #10, 2026-11-26)

Decided by the build session (the issue left the choice open; DESIGN.md
§8.1 step 4 requires sessions without capabilities and with
`no_new_privs`).

- **`net.ipv4.ping_group_range`** is set in every profile namespace to the
  **host's value** (Ubuntu: `0 2147483647`), when the namespace is prepared
  on `up` and again when the daemon adopts it after a restart. A new
  namespace starts with `1 0` (nobody). Copying the host keeps the
  administrator's policy; limiting it to the `vpncell` group would break
  root's sessions and users whose session lacks that group. The setting
  also covers ICMPv6 datagram sockets.
- **File-capability `ping`:** in the session's private mount namespace,
  `/usr/bin/ping` is bind-mounted onto itself `nosuid` (read-only, nodev).
  The kernel ignores file capabilities on a `nosuid` mount, so `ping` runs
  with the user's own, empty capabilities and uses an ICMP datagram socket
  instead of failing `execve` with `EPERM`. The binary stays the system's
  own (updates apply at once; no copy to keep in sync).
- **Rejected:** keeping `CAP_NET_RAW` for sessions (against §8.1: raw
  sockets in the profile namespace would still let a session forge any
  packet into the tunnel); shipping a `vpncell ping` helper (another
  program to maintain, and users type `ping`); a capability-free copy of
  the binary (goes stale on iputils updates).
- The list of binaries treated this way is `platform.CapabilityBinaries`
  (only `ping` today; programs that really need raw sockets, such as
  `arping`, stay unusable in a profile).

## Next backends (2026-11-28)

- **Order:** OpenConnect first, starting with Cisco AnyConnect / Secure
  Client (#58), with interactive logins (SSO, password + OTP, #59). Then
  IPsec IKEv2 with strongSwan and XFRM interfaces (#60).
- **IKEv2 logins (IK3):** a refused password is not retried until the next
  `vpncell up`, as for OpenConnect. The password goes to charon only after
  the gateway's certificate was verified. Two profiles that charon could
  confuse (same identities, other credentials) cannot be up together
  (DESIGN.md §4.6.7). The gateway's search domains are not available with
  strongSwan 6.0.4; `dns_search` in the import file replaces them.
- **IKEv2 reconnects (IK4):** only the daemon reconnects, never charon
  (`dpd_action = clear`). vpncell still refuses IKEv2 while a system
  strongSwan runs: both work side by side, but the other one changes the
  host's `ip rule`s (DESIGN.md §4.6.5, §4.6.6).
- **Deferred:** legacy Cisco IPsec (IKEv1 + XAuth, `vpnc`, `.pcf` files).
  Fortinet SSL VPN gets no special effort: Fortinet removed SSL VPN tunnel
  mode in FortiOS 7.6.3, and its users move to IKEv2.
- **Test environments** (DESIGN.md §15.5): free, self-hosted servers in
  the local lab and on `free-vm` (#61, #62). Heavier interop VMs go on the
  user's homelab (Proxmox, #63). A larger gcloud VM only for checks the
  homelab cannot do, on demand and with the user's decision each time
  (#64).

## Files an import reads (issue #134, 2026-12-16)

`vpncell import` runs as root, and the VPN client sends some of the files
it stores to the server (an `auth-user-pass` file, a certificate). So the
import reads a file only with the rights of whoever chose its path:

- **Config files** (`.ovpn`, IKEv2 import files): only files in the
  config's own folder or below it. Absolute paths outside it, `..` and
  symbolic links that leave it are refused (`readRef`, PR #156). The
  person running `sudo vpncell import` chose that folder.
- **`--from-nm`, private connection** (`connection.permissions` lists
  users): its users can change its paths, so each file is read as each
  of them (`setpriv --init-groups`, no privileges), and a file one of
  them cannot read is refused.
- **`--from-nm`, system-wide connection** (no permissions): on Ubuntu
  any local, active member of `sudo` or `netdev` may create or change it
  without a password (polkit rule for `settings.modify.system`), so it
  may not be the administrator's. Its files are read as the user who
  runs `sudo vpncell import` (`SUDO_USER`): the administrator vouches
  only for files they can read. Without `SUDO_USER` (`sudo env -u
  SUDO_USER vpncell import …`, or a root login; `sudo -i` keeps the
  variable) they are read as root.
- Both rules hold for OpenVPN files and for the OpenConnect client
  certificate and key. A path inside `/etc/vpncell` is refused for
  OpenConnect in every case.
- **`--auth-file`, `--password-file` and the other paths on the command
  line** are read as root: the administrator typed them.

## Importing the name of a removed profile (issue #137, 2026-12-22)

After `remove --force`, or `reload` once a profile file was deleted, the
profile's sessions keep running without network in its namespace
(DESIGN.md §12 item 35).

- **`import` refuses that name until the last of these sessions has
  ended**, also with `--replace` and after a daemon restart. The error says
  how many are left and lists them. Before, the new profile took over the
  namespace, and the old sessions got its network, whatever its `[access]`
  said. A code comment described that takeover, but no design text or test
  asked for it.
- `down --force` followed by `up` is not affected: it is the same profile,
  and its sessions get their network back (DESIGN.md §12 item 9).
- **Not covered:** root who writes `profiles.d/<name>.toml` by hand and runs
  `reload` still gives the old sessions that profile's network. The daemon
  cannot tell a file that was put back from a new one.

## Whose session a caller is in (issue #137, 2026-12-22)

`current`, the marks in `status` and the parent of a nested session come
from the name of the caller's systemd scope, and any user can give a scope
of their own that name. The daemon therefore accepts the session only when
its user is the caller's user, or the caller is root.

- Root is accepted in any user's session, so that `sudo vpncell current`
  works. A user who fakes a scope name and then runs `sudo vpncell …` in it
  can still mislead that one command. Nothing but display and the recorded
  parent depends on it: no permission is decided from it.
- In a session of one user, a process of another non-root user counts as
  outside any session.
