# Build progress

Read this first after an interruption. Requirements: `vpncell-build-prompt.md`
→ `DECISIONS.md` (wins) → `DESIGN.md` (approved; §12 lists changes).

## Current step

**IK6 (#97, typed IKEv2 logins and import from NetworkManager) done
(2026-12-23), package 0.9.73** (see "#97 IK6" in "New backends: IKEv2").
`login = "interactive"` for IKEv2 profiles: `vpncell login` asks for the
password or one-time code; what you type is good for one login, unless the
profile says `reuse_password = true`. New login `eap-gtc`. `vpncell import
--from-nm` reads strongSwan connections. Next: OC9 (#90) and the Windows
Server half of #96.

**IK5 (#96, other IKEv2 gateways): libreswan done (2026-12-23), package
0.9.71** (see "#96 IK5" in "New backends: IKEv2"). The Windows Server half
is a checklist that nobody has run: the VM does not exist (#63, open item
27). Next: IK6 (#97) and OC9 (#90).

**IK4 (#95, IKEv2 robustness and the real internet path) done (2026-12-22),
package 0.9.68** (see "#95 IK4" in "New backends: IKEv2"). IKEv2 profiles
survive network changes, resumes, dead gateways, NATs that lose their
mapping, restarts of the daemon and of charon, and a flush of the kernel's
IPsec entries. Tested over the internet with plain ESP against strongSwan on
`free-vm`. Next: IK5 (#96), IK6 (#97) and OC9 (#90).

**IK3 (#94, IKEv2 logins and full configuration) done (2026-12-22), package
0.9.64** (PR #164; see "#94 IK3" in "New backends: IKEv2"). Pre-shared key,
EAP-MSCHAPv2 and EAP-TLS logins, IPv6 inside and outside the tunnel, split
routes, `dns_search`, failure reasons. The password goes to charon only
after the gateway's certificate was verified; a gateway that does not allow
that is not supported (open item 26). Next: the other IKEv2 layers and OC9
(#90).

**OC7 (#88, popup state and import from NetworkManager) done (2026-12-15),
package 0.9.54** (PR #142; see "#88 OC7" in "New backends, layer 2 and up").
The Firefox popup and badge show `login-needed` with the exact command
(`vpncell login <profile>`), and `vpncell import --from-nm` reads
NetworkManager-openconnect connections (nothing is copied out of
NetworkManager's secrets except the form's user name and group; what has no
vpncell equivalent is refused or listed). The popup has no login button: it
shows the command and a Copy button (open item 25). Next: OC9 (#90) and the
IKEv2 layers.

**IK2 (#93, IKEv2 walking skeleton) done (2026-12-06), package 0.9.53**
(PR #152; see "#93 IK2" in "New backends: IKEv2"). `backend = "ikev2"`:
certificate login, virtual IPv4 and DNS from the configuration payload,
full tunnel, one vpncell charon (`vpncell-charon.service`), one XFRM
interface per profile, status from vici. The charon unit ships **without
`NoNewPrivileges`** (the hook could not `setns` otherwise; you approved it,
DESIGN.md 4.6.4). The host-network watcher now ignores IPv6 link-local
changes (charon's start-up probe made it reconnect your OpenVPN profiles
before; open item 23). Next: IK3 (#94) and the other layers.

**OC8 (#89, other vendor protocols) done (2026-12-06), package 0.9.43**
(PR #144; see "#89 OC8" in "New backends, layer 2 and up"). The OpenConnect
backend now accepts `gp`, `pulse`, `nc`, `f5`, `fortinet` and `array`; only
AnyConnect is tested end to end, GlobalProtect, F5, Fortinet and Juniper
(`nc`) through the login phase against OpenConnect's fake servers, Pulse and
Array not at all (README says so). Next: OC9 (#90) and the IKEv2 layers.

**OpenConnect layers OC2–OC6 done (2026-11-30 to 2026-12-06).** All five
are merged (PRs #122, #123, #130, #131, #132; issues #83–#87 closed): the
password-file walking skeleton, IPv6 and certificates, robustness and the
real IPv6 path to `free-vm`, the terminal login with `login-needed`, and the
SSO login. Package 0.9.39 is installed. See "New backends, layer 2 and up"
and "Open items for the user" (14–19). Next: OC7 (#88), OC8 (#89), OC9
(#90), and the IKEv2 layers (IK2 #93 can start: its lab decision is
DESIGN.md 4.6.10 item 6).

**Backend layers 1 (2026-11-29) done.** OC1 (#82, PR #104): the ocserv
lab server (`AddOcserv`, self-test `TestLabOcserv`). IK1 (#92, PR
#105): the strongSwan lab responder (`AddStrongSwan`, self-test
`TestLabStrongSwan`). Both merged. Next: OC2 (#83) on the critical path;
IK2 (#93) waits for OC5 (#86). During IK1 a stray charon ran in the host
namespace for 10 minutes (my mistake, repaired; open item 11). See "New
backends, layer 1". The post-merge review notes on #104 and #105 are
fixed in PR #106 (CA pin negative tests, stronger charon guard, larger
host-state check).

**Cross-platform groundwork of 2026-11-28 done** (#67, #71, #68; PRs
#74–#79, see "Cross-platform groundwork"). CI runs `make build`, `make
test` and a Windows/macOS cross-compile check on every PR; `main` requires
them. Progress is tracked per platform (`docs/progress/`). The shared
packages build for Windows and macOS (DESIGN.md §3). Package 0.9.24 is
installed; its full integration suite passes. Next for Windows and macOS:
the design, #69, is merged (PR #99); platform work follows it. Linux
continues below.

**Issue run of 2026-11-28 done.** The open PRs #29 and #33 were merged,
and every open issue was fixed and merged: #16, #31, #30, #19, #18, #36,
#37, #34, #35, #38, #39, #40 (PRs #44–#55). Follow-ups found on the way:
#42 (routes log per connection), #43 (the test VM's new IPv4 exit). No
open issues or PRs remain. Package 0.9.21 is installed. The full
integration suite against 0.9.21 had 129 passes and 7 snap browser
failures (plus their parent tests). Those 7 were fixed by the portal grant
for `snap.firefox_geckodriver` (PR #57): since then all 7 `TestBrowser*`
tests pass with the tarball and the snap Firefox, so a snap browser
failure is now a regression, not a known failure. See "Issue run
(2026-11-28)" and "Open items for the user".

**Next: new backends.** OpenConnect (Cisco AnyConnect first) and then
IPsec IKEv2 are planned (DECISIONS.md "Next backends", DESIGN.md §15.5 and
§15.6). Open issues: #58–#60 (backends and interactive logins), #61–#62
(lab servers), #63 (homelab VMs, the user's), #64 (optional cloud checks).
Suggested order: #61, then #58, #59, then #62, #60.

## Steps

| Step | Branch | PR | State |
|---|---|---|---|
| 0. Merge design, rename to vpncell, create repo | `main` | – | done |
| 1. Daemon + WireGuard + namespace | `step1-daemon-wireguard` | [#1](https://github.com/gallbotond/vpncell/pull/1) | merged |
| 2. Terminal sessions in full | `step2-terminal-sessions` | [#2](https://github.com/gallbotond/vpncell/pull/2) | merged |
| 3. SOCKS5 proxy | `step3-socks` | [#3](https://github.com/gallbotond/vpncell/pull/3) | merged |
| 4. Native host + Firefox extension (MV3 spike first) | `step4-firefox` | [#4](https://github.com/gallbotond/vpncell/pull/4) | merged |
| 5. OpenVPN backend | `step5-openvpn` | [#5](https://github.com/gallbotond/vpncell/pull/5) | merged |
| 6. Packaging, README | `step6-packaging` | [#6](https://github.com/gallbotond/vpncell/pull/6) | merged |
| Follow-up: package installs Firefox policy by default | `firefox-policy-default` | [#7](https://github.com/gallbotond/vpncell/pull/7) | merged |

## How to resume

```bash
make build && make test
packaging/build-deb.sh 0.9.N && sudo apt install ./bin/vpncell_0.9.N_amd64.deb
go test -c -tags integration -o bin/itest ./test/integration
cd test/integration && sudo VPNCELL_TEST_INSTALLED=1 ../../bin/itest -test.v -test.timeout 90m
test/scripts/vm-fetch-configs.sh # if /var/lib/vpncell-test/vm is gone
```

The host runs the installed `.deb` **and the user's own profiles**
(`work` = the real work VPN, `demo-openvpn`, `demo-wireguard`) with a
live session. Since #20 the integration harness touches only test profiles
(`t-*`, `vm-*`) and leaves the daemon running. **Do not run
`test/scripts/package-test.sh` on this host**: it purges the package,
which deletes `/etc/vpncell` (the user's profiles). `dev-install.sh`
refuses while the package is installed.

Harness notes: the session runs under the `claude-desktop` AppArmor
profile; confined `tcpdump` cannot be signalled from it, so captures use
AF_PACKET in the test binary.

## Cross-platform groundwork (2026-11-28)

Issues #67 (CI), #71 (per-platform tracking), #68 (portable packages), in
that order, before the Windows and macOS design (#69).

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| #67 CI: `linux` (make build, make test) and `cross-compile` (windows/darwin, amd64/arm64) | `chore/ci` | [#74](https://github.com/gallbotond/vpncell/pull/74) | merged |
| #67 branch protection on `main`; required checks in AGENTS.md | `chore/ci` | [#75](https://github.com/gallbotond/vpncell/pull/75) | merged |
| #71 progress per platform (`docs/progress/`), AGENTS.md per platform, labels | `chore/progress-split` | [#76](https://github.com/gallbotond/vpncell/pull/76) | merged |
| #68a portable `profile` (`statUID` owner known/unknown), `importer`, `backend`; package 0.9.22, itest pass | `chore/portable-profile` | [#77](https://github.com/gallbotond/vpncell/pull/77) | merged |
| #68b portable `control` (Transport interface; SCM_RIGHTS and peer credentials in `_linux.go`), `client`, `cmd/vpncell`, `cmd/vpncell-native`; package 0.9.23, itest pass | `chore/portable-control` | [#78](https://github.com/gallbotond/vpncell/pull/78) | merged |
| #68c portable `socks` (`Dialer` injected; netns parts in `socks_linux.go`); #68d needs no split (no portable package imports `platform` or `session`); package 0.9.24, itest pass | `chore/portable-socks` | [#79](https://github.com/gallbotond/vpncell/pull/79) | merged |
| Post-merge review of #74–#79: root-owner check on macOS too (`stat_unix.go`), `t.Fatal` off the test goroutine, DNS test server start race, one CI package list, AGENTS.md order of work. Deferred to #69: native tests on Windows/macOS, Windows errno mapping in `socks` | `fix/review-groundwork` | [#80](https://github.com/gallbotond/vpncell/pull/80) | merged |
| #69 spike: userspace WireGuard + gVisor stack per profile behind the unchanged `internal/socks` (own module `test/spikes/wgnetstack`; overlap, no cross-talk, fail closed, no host access, real UDP); passes on ubuntu, windows and macOS runners (`spike-wgnetstack` workflow, not required). Design: #99 (approved 2026-11-29) | `chore/spike-wg-netstack` | [#98](https://github.com/gallbotond/vpncell/pull/98) | merged |
| #69/#70 design: Windows via WSL2 (relay `vpncell-native-wsl.exe`), macOS userspace stack + SOCKS, packaging plan (DESIGN.md §17, decisions §17.13, DECISIONS.md "Supported platform"); approved 2026-11-29, review fixes af802c5 | `docs/design-windows-macos` | [#99](https://github.com/gallbotond/vpncell/pull/99) | merged |
| Release workflow: tag `vX.Y.Z` tests, builds the `.deb` and unsigned `.xpi`, attaches both and `SHA256SUMS` to a GitHub release; no signing, no secrets. A tag with a hyphen makes a pre-release whose `.deb` version uses `~` (`0.10.0~rc1` sorts below `0.10.0`; review fix). Not yet run on GitHub (first tag is the first run) | `chore/release-workflow` | [#141](https://github.com/gallbotond/vpncell/pull/141) | merged |
| #126 docs-only PRs skip the build and test steps (`changes` job, `.github/scripts/docs-only.sh`); #135 a failed `changes` job runs everything instead of skipping the required checks. Both paths checked on GitHub with temporary PRs | `chore/ci-docs-only` | [#127](https://github.com/gallbotond/vpncell/pull/127) | merged |

## Next backends: planning (2026-11-28)

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| test lab plan and shopping list for #58–#64 | `chore/backend-test-lab-plan` | [#66](https://github.com/gallbotond/vpncell/pull/66) | merged |
| Lab setup for the OpenConnect and IKEv2 layers (#82–#97): `test/scripts/lab-setup.sh` (and `--check`) installs ocserv 1.6.0 with OIDC, Dex v2.45.1, openconnect 9.12's fake servers and an unpacked libreswan 5.2 under `/opt/vpncell-lab/`, pinned versions and checksums; host routes, rules, nftables, XFRM, DNS and running services unchanged (DESIGN.md §15.5). Open: Dex v2.46 needs Go 1.27; `libnss3-tools` for IK5 | `chore/lab-setup` | [#102](https://github.com/gallbotond/vpncell/pull/102) | merged |
| Homelab VM `lab-idp` (#63, for OC9 #90): Debian 13 (`20261123-2671`), Keycloak 26.8.2 under a Podman quadlet, HTTPS with a lab CA, realm `vpncell-lab` with TOTP test user and OIDC client `ocserv` (PKCE, redirect URIs for OC9); checks and reboot pass, snapshot `clean-setup`. Notes: `test/lab/README.md`; values in `~/.config/vpncell-lab/lab-idp.env` | `chore/homelab-lab-idp` | [#103](https://github.com/gallbotond/vpncell/pull/103) | merged |

## New backends, layer 0 (2026-11-28)

Layer plan: #58 (OpenConnect OC0–OC9), #60 (IKEv2 IK0–IK6). Layer 0 is
design only. The user approved #100 and #101 and answered their open
questions on 2026-11-29 (DESIGN.md §4.5.11, §4.6.10), and said to merge
them on 2026-11-29: #100 first, then #101.

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| #81 OC0: OpenConnect design (DESIGN.md §4.5, §10, §11), openconnect 9.12 and ocserv 1.3.0 behaviour verified in test namespaces (`test/spikes/oc0`) | `feat/oc0-openconnect-design` | [#100](https://github.com/gallbotond/vpncell/pull/100) | merged |
| #91 IK0: IKEv2 spike (`test/ikspike`, `make spike-ikev2`) and design (DESIGN.md §4.6, §10) | `feat/ik0-ikev2-spike` | [#101](https://github.com/gallbotond/vpncell/pull/101) | merged |

**Host packages (2026-11-28).** Installed for layer 0 with
`--no-install-recommends` (ocserv recommends `dnsmasq`, which runs a DNS
service): `openconnect` 9.12-3.3, `ocserv` 1.3.0-3, `charon-systemd`,
`strongswan-swanctl`, `libcharon-extra-plugins`,
`libcharon-extauth-plugins`, `libstrongswan-standard-plugins` 6.0.4,
`oathtool` 2.6.14, `gnutls-bin`. **Before installing**,
`strongswan.service`, `strongswan-starter.service`, `ipsec.service`,
`strongswan-swanctl.service`, `ocserv.service` and `ocserv.socket` were
masked (`systemctl mask`), so no system charon (it adds an `ip rule` for
table 220) and no system ocserv (port 443) ever started; after the
install none of them was active. Keep them masked. `ip rule`, `ip -6
rule`, `ip route`/`ip -6 route show table all`, `nft list ruleset`, `ip
xfrm state` and `ip xfrm policy` were recorded before the install and
compared after it and after every experiment: unchanged each time.
AppArmor: Ubuntu ships profiles for `/usr/sbin/charon-systemd`
(complain mode) and `/usr/sbin/swanctl` (enforce, only `/etc/swanctl` and
`/run/charon.vici`); none for openconnect or ocserv. No local override
was needed (the spikes drive charon over vici, not with swanctl).

### #81 OC0 (docs and a test-only spike)

- Verified on this host (DESIGN.md §4.5.1): `--authenticate` output and
  exit codes, `--cookie-on-stdin` (cookie not in argv or the hook's
  environment), `--script` through `/bin/sh -c`, the hook's `reason`
  values and variables, `SIGUSR2`/`SIGHUP`/`SIGTERM`/`SIGKILL`, exit 2 on
  a refused cookie (at start and on reconnect), DTLS fallback, vhost-net
  after the move, a hardened transient unit, password + TOTP through a
  pty, `X-CSTP-Session-Timeout-Remaining`, the external-browser port
  29786.
- Surprises: openconnect ignores a failing `connect` hook and keeps the
  session (the hook must `SIGHUP` `VPNPID`); `INTERNAL_IP4_DNS` also
  carries IPv6 servers; ocserv with `persistent-cookies = true` keeps a
  cookie even after a logoff; one SSO login at a time (fixed port).
- Decisions (decided 2026-11-29): DESIGN.md §4.5.11.
- Review of #100 (2026-11-29), fixed on the same branch: `disconnect`
  keeps a `failed` hook phase; unknown login failures exit 3 (not
  retried), only positively classified transport errors retry, and
  `RestartSteps` backs retries off to 5 min; `oc-exec` keeps openconnect
  as a child so a pin mismatch on reconnect exits 4; an active tunnel is
  never `login-needed` and automatic logins never enter it; a login in
  use is never replaced (`already_up`); redirected logins need
  `allowed_hosts` (decision 7). Spike: `signal.sh` signals only
  the spike's openconnect, `connect.sh` parses instead of `eval`,
  `lab.sh` fails if ocserv does not start. Spike re-run: auth, tunnel,
  `SIGUSR2`, `SIGHUP` pass.
- Second review (2026-11-29), fixed on the same branch: status order in
  §4.5.5 (exit 2 gives `login-needed`, auto-restart is `activating`);
  oc-exec reads openconnect's stdout and stderr (info lines go to
  stdout outside `--authenticate`); oc-hook input checks; `allowed_hosts`
  checked for automatic logins too; `--servercert` after a redirect
  marked unverified, OC5 tests it with an HTTP 302; §15.6 says split
  routes are reported, not applied; `vpncell run` prompts like `shell`.
  Spike: `lab.sh` no longer kills the PID from a stale pid file and sets
  `use-utmp = false`; `connect.sh` uses `umask 077`. Not re-run (docs and
  small script changes only). #100 merges before #101.

### #91 IK0 (spike and docs)

- Packages: `charon-systemd`, `strongswan-swanctl`,
  `libcharon-extra-plugins`, `libcharon-extauth-plugins`,
  `libstrongswan-standard-plugins` 6.0.4, installed with
  `--no-install-recommends` after `systemctl mask strongswan.service
  strongswan-starter.service ipsec.service strongswan-swanctl.service`
  (none was active afterwards; keep them masked). Host state (`ip rule`,
  `ip -6 rule`, routes of all tables, `nft list ruleset`, `ip xfrm
  state/policy`) compared before and after the install and every run:
  unchanged. No AppArmor change: the spike drives charon over vici, not
  with the enforced `swanctl`; `charon-systemd`'s profile is in complain
  mode.
- `test/ikspike` passed 3 of 3 runs (DESIGN.md §4.6.1): XFRM interfaces
  with `if_id` 42 and 43 moved into two profile namespaces carry IPv4 and
  IPv6; nothing visible from inside; all SPD policies in the host
  stand-in carry an `if_id`; the stand-in's own traffic stays plaintext;
  rekey keeps the `if_id`; terminate fails closed; no routes, rules or
  addresses.
- Surprises: `install_routes = no` alone still adds `ip rule … lookup
  220` (`routing_table = 0` needed); DNS from the configuration payload
  reaches `updown` only with `updown.dns_handler = yes`; `ip xfrm policy`
  also lists charon's per-socket policies (no `if_id`); a killed charon
  leaves working SAs and policies that a new charon ignores; the
  `resolve` plugin would reach the host's systemd-resolved even from a
  test namespace.
- Harness note: a goroutine locked to Go's main thread that enters a
  namespace leaves that thread there (Go never destroys the main
  thread). The spike locks the main thread in `init` and reads host state
  through `nsenter --net=/proc/1/ns/net`.
- Decision for the user: host XFRM state (DESIGN.md §4.6.5); open
  questions §4.6.10.
- Review changes (2026-11-29): `Suggests: charon-systemd` (its postinst
  starts `strongswan.service`), the daemon refuses IKEv2 while a system
  strongSwan unit is active, the AppArmor include gets a dpkg file
  trigger and a check before up (decision 3's reason changed); CA pinned
  per connection with `remote.cacerts`; `ProtectKernelTunables=yes`
  against charon's `xfrm_acq_expires` write. The spike checks the CA pin
  and the host's `xfrm_acq_expires`; it passed again. `make test` vets
  `test/ikspike` with `-tags integration`.

## New backends, layer 1 (2026-11-29)

Lab servers for the walking skeletons (DESIGN.md §4.5.10, §4.6.9, §15.5).
Test code and docs only: no product code, no `.deb`. `make itest` runs
them with `ITEST_ENV='VPNCELL_TEST_INSTALLED=1 VPNCELL_TEST_VM=0'` (no
`free-vm`). `lab-setup.sh --check` passed before the run.

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| #82 OC1: ocserv 1.3.0 lab server (`AddOcserv`), self-test `TestLabOcserv`; `lab.HostState` shared with the IK0 spike | `chore/oc1-ocserv-lab` | [#104](https://github.com/gallbotond/vpncell/pull/104) | merged |
| #92 IK1: strongSwan lab responder (`AddStrongSwan`, `StartCharon`), self-test `TestLabStrongSwan` | `chore/ik1-strongswan-lab` | [#105](https://github.com/gallbotond/vpncell/pull/105) | merged |
| Review follow-ups for #104 and #105: CA pin negative tests, `CheckNetns`, larger `HostState` | `fix/lab-review-followups` | [#106](https://github.com/gallbotond/vpncell/pull/106) | merged |
| Decisions before OC2: `Recommends: openconnect` (4.5.11 item 8), the IK2 loopback relay (4.6.10 item 6, open item 12) | `chore/record-oc2-ik2-decisions` | [#108](https://github.com/gallbotond/vpncell/pull/108) | merged |

### #82 OC1 (test lab only)

- `(*Lab).AddOcserv(name, index)` (`test/lab/ocserv.go`): the system
  ocserv 1.3.0 as a foreground child (`ip netns exec vclab-<name> ocserv
  -f --log-stderr`), config, pid, sec-mod/occtl sockets and log in
  `servers/<name>/`. Password file (`ocpasswd`, user and password
  generated at runtime), IPv4 only, full tunnel, DNS `10.99.0.53`, TCP and
  UDP 443, server certificate and `pin-sha256:` pin generated at runtime.
  `ocserv.service`/`ocserv.socket` stay masked.
- Reachability: ocserv listens on `127.0.0.1:443` inside its namespace; a
  forwarder in the test process listens on `127.0.99.<index>:443` (TCP and
  UDP) on the host loopback and connects from inside the namespace. No
  host addresses or routes, like the other lab servers (host loopback).
  Socket activation (a host-namespace socket handed to ocserv) was
  rejected: ocserv binds and connects its own UDP socket per DTLS client,
  which would land in the lab namespace.
- Without `--log-stderr`, ocserv logs to syslog even with `-f` (seen in
  the host journal on the first run); now it logs only to its file.
- `lab.Remove(name)` stops one server; `Close` and `Cleanup` also kill
  what is left running in a lab namespace (ocserv's sec-mod and workers).
  The integration package locks the main thread in `init`.
- `lab.HostState`/`DiffState` (`test/lab/hoststate.go`): moved from the IK0
  spike and extended with `nft -s`, DNS (`resolv.conf` files,
  `resolvectl dns`/`domain`). `make spike-ikev2` uses it and passed again.
- Self-test `TestLabOcserv`: `openconnect --authenticate` as `vctest1`
  succeeds with the password and pin (the five assignments,
  `FINGERPRINT` = pin), fails with a wrong password (`Login failed.`, exit
  1) and a wrong pin (exit 1); ocserv runs outside the host namespace;
  the password is not in its log; host state unchanged during and after.
  `make itest RUN='^TestLabOcserv$'`: pass. `make test`: pass.
- Not exercised in OC1: DTLS through the forwarder's UDP path (no tunnel
  yet); OC2 and OC4 test it.

### #92 IK1 (test lab only)

- `(*Lab).AddStrongSwan(name, index)` (`test/lab/strongswan.go`), from the
  IK0 spike's responder: charon-systemd 6.0.4 in `vclab-<name>` with its
  own `strongswan.conf` (DESIGN.md §4.6.3 settings, `routing_table = 0`,
  no `resolve`), vici socket, log and pid file in `servers/<name>/`; no
  journal, nothing under `/run`. A veth pair to a second lab namespace,
  `vclab-<name>-h` (the "host side", where a client's charon runs). CA,
  gateway and client certificates generated at runtime (client files in
  `clients/<name>/`), pool `10.203.<index>.0/24`, DNS `10.99.0.53` in the
  configuration payload, full tunnel. `lab.StartCharon` refuses a
  namespace that is not a lab namespace.
- Self-test `TestLabStrongSwan`: a client charon in the host side with an
  XFRM interface moved into a profile stand-in connects with the client
  certificate (CA pinned), gets `10.203.31.1` and `PLUTO_DNS4_1=10.99.0.53`,
  reaches `http://10.99.0.10/` (answered by `lab-server ik1`) and resolves
  `web.lab.test` through the tunnel; SAs only in the two lab namespaces,
  host-side policies all with the `if_id` (3) plus 8 socket policies,
  nothing in the profile namespace, no `ip rule … 220`; system strongSwan
  units masked before and after; host state unchanged during and after.
  `make itest RUN='^TestLab(StrongSwan|Ocserv)$'`: pass, 3 runs; `make
  test`: pass; `lab-setup.sh --check` afterwards: pass.
- **Incident (my mistake, repaired).** The first version of the self-test
  logged the version with `charon-systemd --version`. charon-systemd has
  no such option: it ignored it and ran a charon **in the host namespace**
  with `/etc/strongswan.conf` from 13:31:36 to 13:41:42, until I stopped it
  (SIGTERM, a clean shutdown). It loaded the system plugin set (`resolve`,
  `forecast`, `connmark`, `farp`, `dhcp` …; no connections, so no DNS or
  firewall change), bound UDP 500/4500, probably added `ip rule … lookup
  220` for its lifetime (the system config's default; removed at
  shutdown), joined multicast groups on `ens18`, set
  `/proc/sys/net/core/xfrm_acq_expires` from 30 to 165 and left
  `/run/charon.{vici,lkp,enfy}`. The self-test's host-state check caught
  it. I set `xfrm_acq_expires` back to 30 and removed the three sockets;
  `ip rule`, routes, nftables, XFRM state and policies were the same as
  before. vpncelld logged `host network changed` 2 s after that charon
  started and reconnected your OpenVPN profiles `demo-openvpn` and
  `sonrisa` once (both up again). Fixes: the version comes from
  `dpkg-query`; `CharonBin`'s comment and the README warn; `StartCharon`
  only starts charon in a lab namespace.
- Open for IK2 (#93): the responder is reached only from its host-side
  lab namespace. IK2 runs vpncell's charon in the real host namespace, so
  it needs a path to the responder without host routes, e.g. a
  host-loopback UDP forwarder on 500/4500 like ocserv's, where the
  address change makes charon use NAT-T (ESP in UDP). Not designed or
  tested here.

### Review follow-ups for #104 and #105 (test lab only)

Post-merge review notes on #104 and #105 (2026-11-29). Branch
`fix/lab-review-followups`, PR #106.

- `HostState` also compares links (names and flags), addresses (lifetimes
  masked), the forwarding sysctls and UDP listeners on 500/4500, so a
  charon in the host namespace is caught directly (the IK1 incident).
  `test/lab/README.md` says which keys Tailscale or resolved can change
  during a run.
- Package `lab`'s `init` locks the main thread (every importer, including
  `test/labcmd`); the `init`s in the integration harness and the spike
  are gone.
- `CheckNetns(ns)`: `/run/netns/<ns>` must not be the host's namespace
  (device and inode against `/proc/1/ns/net`). `StartCharon` and the IK0
  spike's own charon start call it; the spike also requires its
  `vcspike-` prefix. `TestLabCheckNetns` checks it against a bind mount of
  the host namespace (only the check runs, never charon).
- `TestLabStrongSwan` tests the CA pin both ways first, with a second CA
  generated at runtime (`lab.NewIKEPKI`): a client that pins the other CA
  refuses the gateway (`no trusted ECDSA public key found`), and the
  responder refuses a client certificate from the other CA (`no issuer
  certificate found`, `AUTH_FAILED`). `initiate` fails and no ESP SA
  stays. The lab charons' logs now start empty and are flushed per line.
- ocserv: `Lab.OcservHostPort` for a host where `*:443` is taken (ocserv
  uses the same port inside the namespace, because it announces its DTLS
  port); the forwarder's bind error says so. The forwarder's connection
  goroutines are in its WaitGroup.
- `checkIndex`: server indexes 1–155 for every `Add…` helper.
- README: the homelab paragraph that OC1 had moved into the ocserv
  section is back in the intro; the IK2 note says the forwarder must relay
  500 and 4500 and the test should assert `encap espinudp`.

Results: `TestLabOcserv`, `TestLabStrongSwan`, `TestLabCheckNetns` pass;
`make spike-ikev2` and `make test` pass; host unchanged under the larger
`HostState`.

## New backends, layer 2 and up: OpenConnect (2026-11-30)

Layers OC2–OC6 (#83–#87) of DESIGN.md §4.5.10, one PR each. Lab: the
ocserv lab gateways of OC1 on the host loopback; `lab-setup.sh --check`
passed before each run. Tests run against the installed package
(`ITEST_ENV='VPNCELL_TEST_INSTALLED=1'`).

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| #83 OC2: OpenConnect walking skeleton (password file, IPv4, full tunnel); package 0.9.26, full suite pass | `feat/oc2-openconnect-skeleton` | [#122](https://github.com/gallbotond/vpncell/pull/122) | merged |
| #84 OC3: IPv6, split routes, search domains, certificate login, failure reasons; package 0.9.28, full suite pass | `feat/oc3-openconnect-full` | [#123](https://github.com/gallbotond/vpncell/pull/123) | merged |
| #85 OC4: robustness (reconnect, DTLS and the TLS fallback, key change, crash, backoff), overlap in the shared scenarios, ocserv on `free-vm` over IPv6; package 0.9.35, full suite pass | `feat/oc4-openconnect-robust` | [#130](https://github.com/gallbotond/vpncell/pull/130) | merged |
| #86 OC5: interactive login (password and OTP in the terminal), `login-needed`, `tunnel_secret`; package 0.9.37, full suite pass | `feat/oc5-openconnect-login` | [#131](https://github.com/gallbotond/vpncell/pull/131) | merged |
| #87 OC6: SSO login in the user's browser (ocserv 1.6 + Dex); package 0.9.39, full suite pass | `feat/oc6-openconnect-sso` | [#132](https://github.com/gallbotond/vpncell/pull/132) | open |
| #89 OC8: other vendor protocols (`gp`, `pulse`, `nc`, `f5`, `fortinet`, `array`), fake-server lab (`AddFake`), login-phase tests; package 0.9.43, full suite pass | `feat/oc8-vendor-protocols` | [#144](https://github.com/gallbotond/vpncell/pull/144) | merged |
| #88 OC7: `login-needed` in the Firefox popup and badge; `import --from-nm` for NetworkManager-openconnect; package 0.9.59, full suite pass except the free-vm tests (host IPv6 down, see below) | `feat/oc7-popup-nm-import` | [#142](https://github.com/gallbotond/vpncell/pull/142) | merged |
| OpenConnect hook: split route cap 64 → 1024 (review finding on #123; the routes are only reported) | `fix/oc-split-route-cap` | [#139](https://github.com/gallbotond/vpncell/pull/139) | open |

### #83 OC2 (package 0.9.26)

- Backend `openconnect` (`internal/backend/openconnect`), unit
  `vpncell-openconnect@.service` (hardening of DESIGN.md §4.5.3),
  `vpncelld oc-exec` and `vpncelld oc-hook`, import with `--openconnect
  URL --servercert pin --login-user U --password-file F` (trust on first
  use with a terminal), new portable package `internal/ocauth` (in the
  cross-compile list). Package: `Recommends: openconnect`, the unit,
  NetworkManager ignores `vpnoc*`, prerm stops the units.
- Two design questions answered by the user (2026-11-30): the gateway
  user flag is `--login-user` (§10.2 said `--user`, which is `[access]`);
  a cookie may contain spaces (ocserv's do; §4.5.8 refused them).
- Found while building: openconnect keeps running when its tun is
  deleted (`Failed to write incoming packet: File descriptor in bad
  state`), so the daemon restarts the unit when the hook reported
  `connected` and the tun is gone (no adopt). A dropped connection shows
  `SSL negotiation with` without a TLS session, so that line does not
  mean "the server answered" (retried as `unreachable`).
- Review (fresh subagent), fixed on the branch: a refused login could be
  retried after `systemctl reset-failed` or a D-Bus error at adopt; now
  oc-exec records each run's reason and exit code in `oc-state.json`
  (phase `failed` for exit 2–5) and `Adopt` never restarts on an error;
  `server-cert` is sticky; auto-restart is not "tun deleted"; unknown
  tunnel exit codes are retried; signals during the login; long lines; the
  hook checks `TUNDEV`. DESIGN.md §4.5.7 records it.
- Tests: unit tests and fuzz targets (gateway URL, importer, `ocauth`
  parse/check, hook environment, classification, argv). Integration
  (`make itest RUN=OpenConnect`, 0.9.26): `TestOpenConnectSkeleton`
  (shell, SOCKS, pushed DNS, leak captures on the physical interface and
  on lo with only TCP/UDP 443 to the gateway, host state unchanged
  before/during/after, password not in argv/env of the login process
  (watched), the journal or `/run/vpncell`, down), `FailClosed` (the
  supervisor restores a deleted tun), `HookFailure` (`failed: hook: …`,
  not retried, also not by a daemon restart), `LoginRefused` (exit 3,
  one login at the gateway, not retried after 12 s, `reset-failed` or a
  daemon restart), `Unreachable` (retried), `ImportSafetyOpenConnect`.
  Full suite against 0.9.26 (with `free-vm`): 66 passed, 1 skipped
  (`TestPackageUpgradeAndRemove`, run only through `package-test.sh`), 0
  failed. (A first full run against 0.9.25, before the review fixes, also
  passed: 64 passed, 1 skipped.)
- GitGuardian flagged a made-up test password in the first push
  (incident 42434253, open item 13); the branch was rewritten before the
  merge, so it is not in `main`.

### #84 OC3 (package 0.9.28)

- Hook: the IPv6 address (`INTERNAL_IP6_NETMASK`, else `_ADDRESS/128`),
  pushed search domains; the profile's `::/0` only with an IPv6 address
  (IPv6 stays fail-closed otherwise). The gateway's split include/exclude
  routes and split DNS are recorded in `pushed.json` and shown in `vpncell
  status` (`gateway routes`, `excludes`, `split DNS`), not applied.
- Certificate login: `--cert` (PEM with or without the key, or PKCS#12
  without a passphrase, converted to PEM) and `--key`; encrypted keys and
  PKCS#12 with a passphrase are rejected at import; the certificate is
  stored as `cert.pem` and `key.pem` (0600 root). New dependency
  `software.sslmate.com/src/go-pkcs12` v0.7.4. `cert` is refused with an
  `interactive`/`sso` login (the login runs as the user; the key is
  root-only).
- Lab: `Lab.AddOcservWith(name, index, OcservOptions)`: IPv6 pool, split
  include/exclude routes, domains, split DNS, certificate auth (CN is the
  user), password + TOTP (`oathtool`), session timeout.
- Measured with openconnect 9.12 (pinned in `TestOpenConnectOutputLines`
  and the unit tests): login lines go to stderr; a dropped connection and
  a refused client certificate print the same
  `SSL connection failure: The TLS connection was non-properly
  terminated.`; a made-up cookie gets `VPN service unavailable` (exit 1),
  only a cookie of an ended session gets `Cookie was rejected by server`
  (exit 2); ocserv logs one `using 'plain' authentication` line per login
  session (the tests count it).
- Review (fresh subagent), fixed on the branch: status decided IPv4 and
  IPv6 full tunnel together (now per family, like vpnc-script); a refused
  client certificate was not retried because `Server certificate verify
  failed` counted as "the server answered" (now retried, status says it
  may be the certificate); a CA-first bundle; `--key` without PEM;
  specific PKCS#12 passphrase error; wording. DESIGN.md §4.5.4, §4.5.6.
- Tests: unit and fuzz (client certificates, per-family routes, classifier
  lines, `fullFamily`); integration (`RUN=OpenConnect`, 0.9.28, pass):
  `IPv6SplitDomains` (v6 address and `::/0`, split routes reported, search
  domain through `getent hosts web`, byte counts, host unchanged),
  `SplitFamilies`, `Certificate` (PEM and PKCS#12; encrypted key and locked
  PKCS#12 rejected), `FailureReasons` (wrong pin exit 4 with zero logins;
  second factor exit 3 with one login; name not resolved, dropped
  connection and refused client certificate retried), `OutputLines`, and
  OC2's tests, plus an IPv4-only check (no IPv6 route, `curl -6` fails).
  Full suite against 0.9.28 (with `free-vm`): 71 passed, 1 skipped
  (`TestPackageUpgradeAndRemove`), 0 failed.

### #85 OC4 (package 0.9.35)

- Product: `OnHostNetworkChange` sends `SIGUSR2` to the unit's main process
  (oc-exec forwards it) while the hook reports `connected` (unit test per
  state). Everything else the layer lists (reconnect keeps the tun,
  `Adopt`, restart after a crash, the backoff) was already in OC2's design
  and is now tested.
- Bug found on the real IPv6 path to `free-vm` (not by any lab test):
  openconnect prints `RESOLVE` for an IPv6 gateway as `[addr]:addr`, which
  the login check refused, so no IPv6-literal gateway worked. Fixed in
  `internal/ocauth` (a literal address needs no `--resolve` anyway).
- Lab: ocserv restartable (`RotateKey`: a hard stop and a new key;
  `BlockUDP`: both directions in the lab namespace). OpenConnect profile
  sets (two gateways; with WireGuard; with OpenVPN) join the shared
  scenarios (overlap, fail closed, daemon restart and `kill -9`, SOCKS,
  DNS, ping, thread-safety, browsers). New tests: reconnect keeps process,
  tun and cookie (no new login, no restart); DTLS blocked at start (up over
  TLS) and lost while up (345 UDP and 0 TCP packets before, TLS only after);
  a key change gives `server-cert`, exit 4, not retried, with one login in
  the journal (a reconnect, not a fresh login); `kill -9` of openconnect
  (fail closed, restart, no leak); the restart waits grow (5.1, 7.7, 11.5,
  17.2 s).
- VM: `test/scripts/vm-ocserv-setup.sh` and `test/lab/vm-ocserv/` build an
  ocserv container on `free-vm` (README "Test VM changes" 5 and 6: the
  compose override file, and the GCP firewall rule
  `allow-vpn-lab-ocserv-v6`, `tcp:443,udp:443` from `::/0`, approved by
  the user). `TestVMOpenConnect`: page behind the gateway, the VM's IPv4
  exit address through the NAT, pushed DNS, daemon restart and `kill -9`
  during traffic, fail closed, capture on `ens18` (IPv6 packets to the
  gateway on 443; nothing else to the endpoint but the VPN ports of the
  user's own live profiles; no marker in clear text);
  `TestVMOpenConnectOverlap` with `vm-wg` and `vm-ovpn`.
- Found while running the VM tests (item 7 of README "Test VM changes"):
  the Windows track's WSL2 distro and this host both used the wg-easy
  client `vpncell-test`. WireGuard accepts a handshake only with a newer
  timestamp than the last one from that key, so the machine with the clock
  behind was locked out (handshakes unanswered, server still showing the
  other machine's). This host now has its own client `vpncell-test-host`.
  Anyone running the suite from another machine should use its own client.
- The shared harness now needs ocserv, openconnect, openssl and oathtool
  (since OC2); `VPNCELL_TEST_OC=0` turns the OpenConnect lab and its
  tests off for hosts without them (the WSL2 distro). The VM tests need
  `/var/lib/vpncell-test/vm/vm-oc.env` (`test/scripts/vm-ocserv-setup.sh`).
- Review (fresh subagent), fixed on the branch: the SIGUSR2 path had no
  unit test; the reconnect, key-change and DTLS tests were too weak
  (shown above); the ICMP leak exemption was tied to WireGuard and
  OpenVPN ports; the VM script put the password on a command line.
- Package number: the Windows track built its own `0.9.29` (from `main`,
  inside WSL2) at the same time as this track's `0.9.29`; they are different
  builds. This track continued with 0.9.30 and 0.9.31.
- Full suite against 0.9.35 (with `free-vm`): 78 passed, 1 skipped
  (`TestPackageUpgradeAndRemove`), 0 failed. Earlier full runs failed only
  on the shared WireGuard key (README "Test VM changes" 7) and on `vm-oc`
  being left up by my own VM tests (fixed).

### #86 OC5 (package 0.9.37)

- `login = "interactive"`: `vpncell login NAME` runs `openconnect
  --authenticate` as the calling user in the host namespace (prompts on
  the terminal; refuses to run inside a profile); the cookie, fingerprint
  and host go to the daemon in a `login` request, which checks them against
  the profile (pins, `allowed_hosts`, resolve, no query, the gateway's
  port), keeps the cookie in memory only (the redacting `Secret`) and hands
  it, as root and only from the unit's own cgroup, to `oc-exec` through
  `tunnel_secret`. `vpncell up`, `shell` and `run` ask for the login when
  they run in a terminal. New state `login-needed` (event reasons
  `no-login`, `cookie-rejected`, `expired`), `login_expires`, `login_user`
  and `login_command` in status; a login in use is never replaced
  (`already_up`); `down` forgets the cookie.
- Found on the way: the hook never saw `X-CSTP-Session-Timeout-Remaining`:
  `/bin/sh -c` (dash) drops variables whose names contain `-`, and the
  OC0 spike's script ran without a shell. The hook reads the header from
  `CISCO_CSTP_OPTIONS`; DESIGN.md §4.5.1 is corrected.
- Review (fresh subagent), fixed on the branch: a login given right after
  the unit failed could be adopted away (the user's password and OTP
  wasted); `vpncell login` exited 0 when the profile did not come up;
  expiry rewrote the state of a running unit; `oc-exec` did not check the
  held login against an edited profile; a login could name a query, another
  port or a local resolve address; no rate limit; NSS lookups in the
  daemon; the cgroup check needed `/system.slice` and unit tests.
- Test host notes: a leftover lab `openvpn` (from an interrupted run)
  filled a log with 1 GB of "read from TUN/TAP" lines; after an
  interrupted `make itest`, kill the lab servers under
  `/run/vpncell-lab/servers` (test processes only) and run
  `bin/vpncell-lab -cleanup`.
- Tests: unit (ocauth checks, cgroup parser, login store and status,
  hook header, args); integration (`RUN=OpenConnect`, VM off):
  `InteractiveLogin` (up without a terminal fails closed with
  `login-needed` and an event; a user without access cannot log in;
  password and TOTP in a pty; cookie and password not in argv, environment,
  the journal or `/run/vpncell`, with the real cookie captured by a wrapper;
  a second user gets `already_up` and the first one's traffic continues; a
  daemon restart keeps the tunnel up, not `login-needed`; `down` then `up`
  needs a login), `LoginExpiry` (`login_expires`; an expired session gives
  `login-needed` and stays fail-closed; a new login brings it back; a
  password-file profile logs in again by itself and never shows
  `login-needed`), `Redirect` (an HTTP 302 to a second host: refused when
  its key is not pinned, so openconnect checks the pins again after a
  redirect, and when the host is not in `allowed_hosts` (daemon for
  `interactive`, `oc-exec` for `password-file`); accepted when pinned and
  allowed), `LoginAuthorization` (raw requests as root, as a group user,
  as a user without access and from inside a profile: `tunnel_secret`
  always denied, `login` only from the host; seven hand-made bad logins
  refused and the unit not started; wrong password gives a non-zero exit),
  `UpPrompts` (`up` and `run` ask on a terminal).
- Full suite against 0.9.37 (with `free-vm`): 83 passed, 1 skipped
  (`TestPackageUpgradeAndRemove`), 0 failed.

### #87 OC6 (package 0.9.39)

- `login = "sso"` (`--login sso`): `vpncell login NAME` runs `openconnect
  --authenticate --external-browser CMD` as the user; the daemon side is
  OC5's (cookie in memory, `tunnel_secret`, `login-needed`). `CMD` is
  `$VPNCELL_BROWSER` (a command name or absolute path without spaces; it
  gets the page's URL) or `/usr/bin/xdg-open`; that is also how the tests
  drive a scripted browser. Embedded-browser flows are not supported
  (documented in README and DESIGN.md §4.5.8).
- Lab: `OcservOptions{SSO: true}` starts ocserv 1.6.0 with
  `auth = oidc[mode=browser]` and Dex 2.45.1 in the lab namespace (a
  forwarder offers Dex on the host loopback; one generated account; the
  user-name claim is `sub`). **Dex needed a one-line patch:** ocserv 1.6.0
  refuses an ID token whose header has no `"typ": "JWT"` (`Token malformed
  - wrong typ claim`) and Dex signs without it, so `test/scripts/lab-setup.sh`
  builds the lab's Dex with `WithType("JWT")` (marker file
  `/opt/vpncell-lab/bin/dex.typ-jwt`; `--check` verifies it). Only the lab's
  identity provider is changed. Other things found: Dex's local login takes
  the email address; its bcrypt cost must be at least 10; `net/http` dials
  from other threads, so a readiness probe inside a lab namespace needs a
  plain dial on the locked thread.
- Measured and recorded in DESIGN.md §4.5.8: openconnect listens on
  `[::1]:29786` only (not `127.0.0.1`); a second concurrent login fails at
  once with `Failed to listen on local port 29786: Address already in use`;
  a login whose browser was closed keeps the port until Ctrl-C; the token
  is encrypted to the client's own key (ocserv's documentation), so a
  process on `127.0.0.1:29786` can only make a login fail. The browser is
  redirected through openconnect's port, so the scripted browser exercises
  the real callback.
- Tests (`RUN=OpenConnectSSO`, 0.9.38, pass): `SSO` (up without a terminal
  fails closed; `vpncell login` with the scripted browser fills in Dex's
  form, the browser is sent to the provider's authorization endpoint with
  the gateway's callback and ends on the gateway's final page; the profile
  is up, traffic flows, status shows the user; the cookie and the provider
  password are not in argv, the environment, the journal or `/run/vpncell`;
  `down` then needs a new login; a wrong provider password does not
  complete, Ctrl-C exits non-zero), `SSOPort` (listener on `[::1]` only; a
  second login fails with the message; the first is undisturbed), and
  `SSOExpiry` (ocserv `session-timeout` 25 s: `login_expires`, then
  `login-needed`, fail-closed; a new login brings it back).
- Review (fresh subagent), fixed on the branch: openconnect starts the
  browser with `posix_spawn` (no `PATH` search), so `VPNCELL_BROWSER=firefox`
  hung the login: names are resolved by the CLI and an unusable value falls
  back to `xdg-open` with a warning; a login nobody completes held port
  29786: it is now bounded (10 minutes), cancelled by SIGTERM/SIGHUP and
  ended with the CLI; lab and test hardening (see the commit). Open, in
  DESIGN.md §4.5.8: the URL from the gateway reaches the browser unfiltered.
- Full suite against 0.9.38 (with `free-vm`): 86 passed, 1 skipped
  (`TestPackageUpgradeAndRemove`), 0 failed. The review fixes came after
  that run; every OpenConnect test (`RUN=OpenConnect`, 25 tests, VM off)
  passes again on 0.9.39, which is the installed package.

### #89 OC8 (package 0.9.43)

- `protocol` takes openconnect's names (`profile.Protocols`) in the profile,
  the importer and `vpncell import --protocol`; the name reaches
  `--protocol=` only after validation. `login = "sso"` stays AnyConnect-only
  (profile parser and importer refuse it with the other protocols). **Found
  against the fake GlobalProtect server:** openconnect 9.12's GlobalProtect
  SAML ignores `--external-browser` (it prints the SAML URL and wants the
  cookie back through a form field), so vpncell's SSO flow cannot work
  there; DESIGN.md §4.5.12 records it. Lifting it needs a design: your call
  (open item 20).
- Vendor differences handled (DESIGN.md §4.5.12): cookie shapes (GlobalProtect
  `authcookie=…&…`, F5 `MRHSession=…; F5_ST=…`, Fortinet `SVPNCOOKIE=…`,
  Juniper `DSID=…`: no change needed in the checks); GlobalProtect portal →
  gateway (needs the gateway host in `allowed_hosts`, any port; refused with
  the host named otherwise); the hook treats `::/1` + `8000::/1` (what the
  F5 fake pushes) and `0/1` + `128/1` as a full tunnel; no X-CSTP headers,
  so no `login_expires` for these protocols; Fortinet's `Invalid
  credentials; try again.` is `auth-failure`; GlobalProtect's HTTP 512 and a
  second factor stay `login-failed` (not retried). Not verified:
  the ESP/UDP transports of these protocols (the leak captures are for
  AnyConnect).
- **The fake servers need a shim.** The F5, Fortinet and Juniper stubs crash
  on Ubuntu 26.04's Werkzeug 3.1 (`set_cookie` gets bytes: HTTP 500 at the
  end of the login); only GlobalProtect's works as shipped. The pinned
  scripts stay untouched: `test/lab/fake.go` writes a small `shim.py` that
  decodes the bytes, switches Werkzeug's debugger and reloader off (the stubs
  force them on, and the server is on the host loopback), and runs the
  script. There is no stub for Pulse (the Juniper one answers Pulse's
  IF-T/TLS request with 501) or Array.
- Lab: `(*Lab).AddFake(name, index, kind)` runs a stub as `nobody` in a lab
  namespace on `127.0.99.<index>:4443` with a forwarder on the host loopback
  (GlobalProtect also on `127.0.98.<index>` as a portal on another host than
  the gateway the stub names), `FakeConfigure`, `FakeLog`, `FakeRequests`.
  Documented in `test/lab/README.md`.
- Tests: unit (vendor hook environments, two-halves full tunnel, protocol
  lists, importer and profile for every protocol, SSO refusal, classification
  lines, cookie shapes, `Check` for portal → gateway, command lines). Importer
  fuzz target now varies the protocol. Integration (0.9.43): `TestLabFakeServers`
  (harness self-test per protocol: five assignments, pin, wrong pin, outside
  the host namespace, host state unchanged), `TestOpenConnectVendorLogin` (per
  protocol through the daemon: `failed: cookie-rejected`, one login, one
  tunnel request, not retried, cookie prefix not in argv, journal or
  `/run/vpncell`), `TestOpenConnectVendorFormNotExpected` (GlobalProtect and
  Fortinet second factor: `login-failed`, one attempt),
  `TestOpenConnectGlobalProtectGateway` (portal → gateway, password-file and
  interactive, with and without `allowed_hosts`), `TestImportVendorProtocols`.
  `TestImportSafetyOpenConnect` used `--protocol gp` as its invalid example:
  it now uses `ipsec` (the semantics changed, the check is the same).
- Review (fresh subagent), fixed on the branch: README/DESIGN claimed the
  unit-test environments all come from the fake servers (only F5 and
  Fortinet do; the others are made up from the variables' documentation);
  README narrowed (`vpncell login` tested with GlobalProtect only;
  Fortinet's refusal message is a unit test); the stubs' debugger was
  reachable on the host loopback (now off); the cookie-leak check for the new
  cookie shapes; `allowed_hosts` is checked after openconnect has logged in
  at the gateway (the pin protects the password; README says so); the
  self-test indexes moved off the ocserv tests' (71–74, 81–94).
- Full suite against 0.9.43 (with `free-vm`): 87 passed, 1 skipped
  (`TestPackageUpgradeAndRemove`), 4 failed: three were mistakes in my new
  tests (the profile file aligns `=`, a cookie prefix too short for the
  secret check, an existing test that used `gp` as an invalid protocol), fixed
  and re-run; `TestVMExitIP/vm-ovpn` timed out resolving once (`curl (28)
  Resolving timed out`, the VM path while another session may have used
  the shared `vm-ovpn` client certificate) and passed on the re-run. All
  OC8 tests and `TestImportSafetyOpenConnect` pass on 0.9.43, the
  installed package. Host state unchanged in each self-check;
  `lab-setup.sh --check` passed before and after.

### #88 OC7 (package 0.9.59)

- **Popup and badge.** `decideWithReason` fails closed with its own reason
  `login-needed` for an OpenConnect profile in `login-needed` (it was
  "tunnel down" before); the badge is a blue `!` titled "login needed, run:
  vpncell login <profile>"; the popup shows a "login needed" pill, the reason
  (`no-login`, `cookie-rejected`, `expired`, from the `profile_changed`
  event, since `status` does not carry it), the command in a box and a Copy
  button (clipboard, with a select-the-text fallback). The command is the
  status field `login_command`; the event handler falls back to
  `vpncell login <name>` only when the name is a safe one. The extension never
  runs the command. A login-needed profile is not listed as "blocked" in the
  popup; other block reasons still are.
- **`import --from-nm`.** `internal/nmimport` knows
  `org.freedesktop.NetworkManager.openconnect`. `vpn.data` keys come from the
  plugin's `shared/nm-service-defines.h`. Mapped: `gateway`, `protocol`
  (OC8's list), `usercert`/`userkey` (certificate login; copied into the
  profile directory, refused inside `/etc/vpncell`), `disable_udp`
  (`--no-dtls`), the form answers `form:<id>:username` and `group_list`.
  Refused with the reason: CSD/trojan, proxy, software token, machine
  certificate, PKCS#11 URLs and unknown keys. Listed as not carried over:
  `cacert`, `mtu`, `prevent_invalid_cert`, `useragent`, `reported_os`,
  `key_pass`, `pem_passphrase_fsid` and the cached `xmlconfig`, `lasthost`,
  `autoconnect`, `certsigs`. The server pin comes from `--servercert` or trust
  on first use, because NetworkManager does not save `gwcert`.
- **Secrets.** The session cookie, `gwcert`, the resolved gateway and the
  passphrases in NetworkManager's secrets are never read into a value that
  leaves the importer: `PickFormAnswers` keeps only `form:*:username` and
  `form:*:group_list`. A test with a private D-Bus checks that the cookie does
  not reach the result; the integration test searches the profile, the daemon
  log and `/run/vpncell` for the planted secrets. Passwords stay in the
  password file the user names (`--password-file`) or are asked at login.
- **Flags and checks.** OpenConnect flags on the command line win over the
  connection's values (`ocFlags.withNM`); the importer's parser runs as a dry
  run before the trust-on-first-use question, so a bad gateway or protocol is
  refused before the network is touched.
- Tests: unit (extension: decision, view, status/event mapping; Go: golden
  `vpn.data` files for password, certificate and refused, variants,
  `PickFormAnswers`, fake NetworkManager over a private D-Bus,
  `withNM`, `buildImportNMOpenConnect`). Integration
  `TestImportFromNMOpenConnect` (certificate connects to the lab ocserv;
  password; refused), `assertNoSecret`. The test data is made up; user names
  and passwords in the tests are generated at run time (GitGuardian flags
  literal pairs).
- Review (fresh subagent), fixed on the branch: path guard and the printed
  path for certificates, protocol quoting in the summary, `--key` alone must
  not be overwritten, dry run before trust on first use, wording, IPv6
  gateway brackets, the popup hiding other block reasons, the safe fallback
  command in the event handler.
- I squashed the branch to one commit and force-pushed once, to remove a
  literal user/password pair that GitGuardian flagged in a test (the check
  passed afterwards; the incident on the old commit may still show in the
  GitGuardian dashboard). Rebased on `main` after OC8 and IK2 (one conflict,
  `extension/src/decide.ts`: Windows' fail-closed variants and the
  login-needed line).
- Full suite against 0.9.59 (with `free-vm`): 93 passed, 6 skipped, 11 failed. All
  11 failures need `free-vm` and are not OC7: `TestVMExitIP`, `TestVMOpenConnect`,
  `TestVMOpenConnectOverlap`, `TestPingVM`, `TestReachVMOpenVPN`,
  `TestOpenVPNReasonWrongKey`, `TestVMFailClosedAndDNS`, `TestVMSocks`,
  `TestVMOpenVPNConfigAsDownloaded`, and the `snap` variants of
  `TestBrowserContainers` and `TestBrowserLeakPaths` (they use `vm-ovpn`). On
  2026-12-15 and again on 2026-12-16 the host had no global IPv6 address or
  default route on `ens18` (no router advertisement; only link-local), and
  `free-vm`'s WireGuard and OpenVPN endpoints are IPv6, so every try ends in
  `network-unreachable`. I did not touch host routing (hard limit). The same
  set failed on the first run, on 0.9.54, before this rebase. All OC7 tests
  pass (`TestImportFromNMOpenConnect` certificate, password, refused), and so
  do the other OpenConnect, import and extension tests; `lab-setup.sh
  --check` passed before the run. **The VM tests still need a re-run once the
  IPv6 uplink is back** (an open item for you: check the router's IPv6/RA).
  `TestSessionIdentity` failed once on the first run (profile still
  "connecting" at the check) and passes on re-run.

## New backends: IKEv2 (2026-12-06)

| Issue / PR | Branch | PR | State |
|---|---|---|---|
| #93 IK2: IKEv2 walking skeleton (certificates, IPv4, full tunnel); package 0.9.53, full suite pass (two known non-IK2 notes, see below) | `feat/ik2-ikev2-skeleton` | [#152](https://github.com/gallbotond/vpncell/pull/152) | merged |
| #94 IK3: PSK, EAP-MSCHAPv2 and EAP-TLS logins, IPv6, split routes, failure reasons; package 0.9.64 | `feat/ik3-ikev2-logins` | [#164](https://github.com/gallbotond/vpncell/pull/164) | merged |
| #95 IK4: network changes, dead gateways, NAT, reauthentication, flushed entries, tunnel MTU; strongSwan on `free-vm`; package 0.9.68 | `feat/ik4-ikev2-robustness` | [#167](https://github.com/gallbotond/vpncell/pull/167) | merged |
| #96 IK5: libreswan 5.2 as a second gateway in the lab; reason `bad-answer`; checklist for Windows Server; package 0.9.71 | `feat/ik5-ikev2-interop` | [#169](https://github.com/gallbotond/vpncell/pull/169) | merged |
| #97 IK6: typed passwords and one-time codes, EAP-GTC, import from NetworkManager strongSwan; package 0.9.73 | `feat/ik6-ikev2-interactive` | [#171](https://github.com/gallbotond/vpncell/pull/171) | merged |

### #93 IK2 (package 0.9.53)

- Backend `ikev2` (`internal/backend/ikev2`, Linux only), as DESIGN.md
  4.6 describes: `Up` starts `vpncell-charon.service` if needed (and deletes
  vpncell's stale XFRM entries when it started it), terminates and unloads
  an old connection of the profile, deletes the profile's `if_id` entries,
  creates `vpnik<N>` (`if_id = 0x76630000 + N`) in the host namespace and
  moves it into the profile namespace, loads the key (`load-key`) and the
  connection (`load-conn`: CA pinned in `remote.cacerts`, certificate
  inline, child with the `if_id` and `updown = "<vpncelld> ik-hook <p>"`,
  `start_action = none`, `dpd_action = restart`), `initiate`, and waits for
  the hook. `Down` terminates, unloads the connection and (when no other
  vpncell connection needs it) the key, deletes the profile's SAs and
  policies by `if_id` (never a flush), deletes the interface and stops charon
  when no IKEv2 profile is left. `Adopt` finds the IKE_SA in `list-sas`;
  `Status` is `up` for ESTABLISHED + INSTALLED + the virtual IP on the
  interface, `Present` is false (the supervisor brings it up again with
  backoff) when charon is down, knows no IKE_SA of the profile or the
  interface is gone. Failure reasons from `initiate`'s log: `unreachable`,
  `auth-failure`, `no-proposal`, `hook`, `charon`.
- `vpncelld ik-hook <profile>` (charon's updown script): checks
  `PLUTO_CONNECTION`, `PLUTO_IF_ID_IN/OUT`, the virtual IPv4, DNS; configures
  address, MTU (path MTU minus 80, from the host's route to the peer), routes
  and DNS files inside the namespace; never creates or moves the interface.
- Preconditions before every up: `charon-systemd` and
  `/usr/lib/vpncell/strongswan.conf` present; none of `strongswan.service`,
  `strongswan-starter.service`, `strongswan-swanctl.service`, `ipsec.service`
  active; AppArmor include present when charon-systemd's profile exists and
  AppArmor is on ("run `sudo dpkg-reconfigure vpncell`").
- Import: `sudo vpncell import NAME --ikev2 FILE` (DESIGN.md 10.2): allowlisted
  TOML keys, `updown`/`if_id_*`/`vips`/`start_action`/`version` etc. refused
  with reasons, weak proposals refused, IK3 keys (`psk_file`, EAP, `ipv6 =
  true`, IPv6 selectors) refused as "not supported by this version"; CA,
  certificate and key checked and stored root-only.
- Packaging: `vpncell-charon.service`, `/usr/lib/vpncell/strongswan.conf` (a
  unit test keeps the plugin list and compares it with the lab's),
  `/usr/share/vpncell/apparmor/charon-systemd`, postinst/postrm/prerm
  (the include line is appended to
  `/etc/apparmor.d/local/usr.sbin.charon-systemd` and removed again; a dpkg
  file trigger `interest-noawait /etc/apparmor.d/usr.sbin.charon-systemd`),
  `Suggests: charon-systemd`, NetworkManager drop-in with `vpnik*`, README
  "IKEv2 profiles" with the mask step.
- **Design changes found while building** (both in DESIGN.md): no
  `NoNewPrivileges` in the charon unit (charon drops to `CAP_NET_ADMIN`;
  with `NoNewPrivs` the hook cannot regain `CAP_SYS_ADMIN`; approved by you
  on 2026-12-06); charon's `kernel-netlink` makes a transient `xfrmi-test-*`
  link at start, which gave an `fe80::` address and route and made the host
  network watcher reconnect other profiles, so the watcher ignores IPv6
  link-local addresses and `fe80::/64` routes (`isLinkLocal6`, with a test).
- Lab (DESIGN.md 4.6.10 item 6): `(*Server).RelayIKE` relays UDP 500 and
  4500 from `127.0.99.<index>` to the responder from its host-side
  namespace; the source address changes, so charon uses NAT-T and every SA
  has `encap espinudp` (asserted). `StopIKERelay` makes it silent. Responders
  `ikgw1` (41) and `ikgw2` (45), profiles `t-ik1`, `t-ik2`, in the shared
  overlap/fail-closed/stress scenarios (`ikev2`, `ikev2+wireguard`,
  `ikev2+openvpn`). `VPNCELL_TEST_IK=0` turns it off; it is also off without
  `charon-systemd` or in a WSL2 distro without XFRM interfaces.
- Tests. Unit: hook environment (fuzzed), `BuildConn`, `list-sas` parsing,
  failure classification, AppArmor include check, strongswan.conf and unit
  files, profile and importer (fuzzed, weak prefixes), daemon import, the
  watcher's link-local rule. Integration: `TestIKEv2Skeleton` (up, status,
  vici, interface, host XFRM with `encap espinudp`, shell, DNS, SOCKS,
  IPv4 only, leak capture on the physical interface and on `lo`: only UDP
  500/4500 to the gateway, host state unchanged, charon stopped after
  down), `TestIKEv2Isolation`, `TestIKEv2FailClosed` (SA terminated,
  interface deleted, charon `kill -9` with stale SAs replaced),
  `TestIKEv2Unreachable` (reason, fail closed, reconnect when the gateway is
  back), `TestIKEv2WrongCA`, `TestIKEv2Preconditions` (include missing),
  `TestIKEv2DaemonRestart`, `TestImportSafetyIKEv2`, `TestIKEv2CleanupXFRM`
  (in a lab namespace), `TestIKEv2Prerequisites`; each also checks that
  your own profiles kept their state (`guardUserProfiles`). System
  strongSwan active is a unit test only (the units must stay masked).
- Review (fresh agent, 2026-12-06): fixed on the same branch an early exit
  from a streamed vici call (stale events on the session), a failed hook
  going unreported, the range cleanup running after the lock, a key shared
  by two profiles unloaded early, the postinst gluing onto a last line
  without newline, and the weak-proposal match (prefixes). Not changed: a
  failed `Up` keeps charon running while it retries; `TestIKEv2Preconditions`
  edits the real AppArmor local file for a moment and restores it.
- Results (0.9.53 installed): `make build && make test` pass;
  `lab-setup.sh --check` pass; `TestIKEv2*`, `TestImportSafetyIKEv2`,
  `TestLabStrongSwan` pass; full suite on 0.9.53 (99 tests and 196 subtests passed, the rest WSL/package skips); two failures, neither a product defect: `TestIKEv2Skeleton` assumed no other IKEv2 profile was up (a test left `t-ik2` up, so charon correctly stayed; the test now takes both down first, and passes), and `TestBrowserDaemonRestart/snap`, the known flake of #145 (fix in PR #146, not mine; it passed on rerun together with `TestSocksDaemonRestart`). The first full run, on 0.9.50 before the review fixes, had the same IKEv2 test failure (a different assertion of the same assumption) and nothing else. Not tested: raw ESP
  (no NAT), MOBIKE, rekey overlap, DPD timing, NAT through a lab NAT (IK4),
  PSK/EAP, IPv6, split routes (IK3).

### #94 IK3 (package 0.9.64)

- **Logins:** `auth = "psk"`, `"eap-mschapv2"` (password file) and
  `"eap-tls"` next to `"pubkey"`. Each takes exactly its own keys; others
  are refused. Secrets go to root-only files and to charon over vici.
- **IPv6** inside (`ipv6 = true`, the default for new imports) and outside
  the tunnel. **Split tunnels:** the gateway's narrowed selectors are the
  reach in `status`. A profile without the `ipv6` key keeps its meaning (no).
- **Search domains:** `dns_search` in the import file. charon 6.0.4 drops
  what the gateway sends (`INTERNAL_DNS_DOMAIN`), so DESIGN.md's plan to
  take them from `PLUTO_*` is not possible.
- **Reasons:** new `name-not-found`, `server-cert`, `no-selectors`,
  `no-address`, `password-withheld`, `identity-conflict`. A gateway
  certificate from another CA is now `server-cert` (was `auth-failure`), and
  `TestIKEv2WrongCA` expects that.
- **Found with the spike (`TestLogins`), and why the code looks as it does**
  (DESIGN.md 4.6.7):
  - charon answers an MSCHAPv2 challenge before it checks that the gateway
    proved itself, so a gateway that shows no certificate would get a
    response it can attack offline. vpncell loads the password only after
    charon verified the certificate.
  - charon picks secrets and EAP-TLS certificates by identity among all
    that are loaded. vpncell refuses combinations it could confuse, and
    runs password logins with a common identity one after the other.
  - The password cannot be there in time for a gateway that sends no EAP
    identity request. vpncell does not connect there (open item 26).
- A refused password is not retried until the next `vpncell up`, as for
  OpenConnect.
- Lab: `AddIKELogins` (variants), `RelayIKE6`. Tests: `TestIKEv2Logins` (8
  variants: traffic over IPv4 and IPv6, DNS, routes, host state, leaks,
  secrets not in the journal), `TestIKEv2Reasons` (6),
  `TestIKEv2PasswordSafety`; unit and fuzz tests.
- **Results (2026-12-22):** full suite on 0.9.63 (with #158): 109 tests
  pass, 6 skip (WSL and package tests), none fail. After it, two small
  fixes: a restarted daemon unloads a password that a daemon left in charon
  when it died during a login, and a clearer error when charon does not
  load a plugin. 0.9.64 has both; on it only the IKEv2 and strongSwan lab
  tests were run again, all pass.
- Not tested: gateways other than strongSwan (IK5), the real internet path
  (IK4).

### #96 IK5 (package 0.9.71)

- **libreswan 5.2 works with vpncell's connection as it is:** PSK, RSA and
  ECDSA certificates, IPv6 inside and outside, split routes, rekeys from
  both sides, restarts and crashes of the gateway, without MOBIKE.
- **Product changes:** two reasons in `status`. `no-selectors` also when
  the gateway answers with networks nobody asked for (libreswan does that
  instead of refusing; it was `failed`). New: `bad-answer`. libreswan
  before 5.5 sends an IPv6 DNS server malformed, and charon refuses the
  whole answer; status said "the gateway did not answer". vpncell cannot
  repair it (DESIGN.md 4.6.11, README "Gateways").
- A NAT that loses its mapping interrupts a libreswan tunnel for about 80 s
  (until DPD), a strongSwan one for seconds.
- Not testable with 5.2: EAP (its responder is broken), MOBIKE (the kernel
  lacks `CONFIG_XFRM_MIGRATE`).
- **Lab:** `AddLibreswan` (`test/lab/libreswan.go`), pluto in a lab
  namespace with its own mount namespace; `lab-setup.sh` installs
  `libnss3-tools`. The checks of `TestIKEv2Logins` are now
  `checkIKLogin`, used for both gateways.
- **Windows Server:** `test/lab/win-ikev2.md`, written from the
  documentation, not run (open item 27).
- **Results (2026-12-23):** full suite on 0.9.71 with `free-vm`: 120 pass,
  6 skip (WSL2 only, package lifecycle), 0 fail; 22 of the cases are the new
  ones against libreswan.
- #96 stays open for the Windows Server half.

### #97 IK6 (package 0.9.73)

- **Typed logins:** `login = "interactive"` in the import file (default
  `password-file`), for `eap-mschapv2` and the new `eap-gtc`. `vpncell login`
  (also `up`, `shell` and `run` in a terminal) asks without echo and sends the
  secret in the `login` request. `login-needed`, its event, the command and
  the Firefox popup work as for OpenConnect. The secret is only in the
  daemon's memory and, for one login message, in charon.
- **What was typed is good for one login.** vpncell cannot tell a code from
  a password, so after a drop the profile is `login-needed` and nothing is
  sent to the gateway. `reuse_password = true` keeps a real password for
  reconnects until `down`, a daemon restart or a refusal.
- **EAP-GTC** (also with a password file) sends the password readable to the
  gateway. The IK3 rule covers it: the secret goes to charon only after the
  gateway proved its certificate. It is taken out again as soon as charon has
  written the message with it, so a second question in the same login gets no
  answer (`second-prompt`).
- **One question per login:** strongSwan's EAP-GTC client shows no text from
  the gateway and has no way to ask again (DESIGN.md 4.6.7).
- **Reasons:** new `eap-method`, `second-prompt`, `login-used`; events
  `no-login`, `login-refused`, `login-failed`, `login-used`.
- **Import from NetworkManager:** `internal/nmimport/strongswan.go`, key
  names from the plugin's source (1.6.4). No secret is read from
  NetworkManager. What vpncell has no equivalent for is refused or listed.
- **Tests:** spike `TestInteractive` (10 cases: 20 of 20 logins per method,
  secret out of charon within 1.3 ms of the 50 ms window; a gateway without a
  certificate gets nothing). `TestIKEv2InteractiveLogin`,
  `TestIKEv2InteractiveReuse`, `TestIKEv2InteractiveLifetime` (the gateway
  limits the login), `TestIKEv2InteractiveSafety`; an `eap-gtc` case
  in `TestIKEv2Logins`; `TestImportFromNMStrongSwan` with a private D-Bus and a
  stand-in for NetworkManager, so this host's NetworkManager never has a
  strongSwan connection; golden, unit and fuzz tests.
- **Results (2026-12-23):** full suite on 0.9.73 with `free-vm`: 125 pass,
  6 skip (WSL2 only, package lifecycle), 0 fail; 5 of the tests are new. The
  whole spike (`make spike-ikev2`) passes. After the build only a unit test
  and this file changed.
- Not tested: gateways other than strongSwan with EAP; a gateway that really
  asks twice (strongSwan's does not; only a unit test); a real NetworkManager
  strongSwan connection (item 28).

### #95 IK4 (package 0.9.68)

- **Only the daemon reconnects** (`dpd_action = clear` for every login), so
  status has a reason and the backoff applies.
- **After a network change or a resume** the daemon checks each connected
  IKEv2 profile (`internal/backend/ikev2/path.go`) and drops a tunnel whose
  gateway does not answer or whose ESP SAs use an address that is gone. The
  second case is new knowledge: with a password login and a gateway without
  MOBIKE, charon keeps an IKE_SA that works and a tunnel that carries
  nothing, for good.
- **A waiting retry starts at once** after a network change (all backends).
- **Dead gateway:** given up after at most 80 s (`retransmit_tries = 3`);
  strongSwan's default takes about 3 min.
- **Flushed kernel entries** are noticed (charon does not); back in 4 s.
- **`over_time = 90s`:** with charon's default and a gateway that limits
  logins to less than 24 min, charon logged in again without a pause.
- **Tunnel MTU:** at most 1420 is assumed for the path. With the host's 1500
  the first connections to `free-vm` (path 1460) hung.
- **A system strongSwan** works next to vpncell's charon, but adds `ip rule
  220` for the whole host. The refusal stays.
- Reauthentication loses about 50 ms of the gateway's packets (the
  `receive_delay` of IK3).
- **Tests:** `TestRobustness` (`test/ikspike`, 14 cases in namespaces,
  where the host's address can change), `TestIKEv2Robust` (11 cases during
  traffic), `TestVMIKEv2` and `TestVMIKEv2Overlap` (plain ESP over IPv6,
  exit addresses, DNS, rekeys, restarts, leaks, fail closed). New on the VM:
  a strongSwan container and a GCP firewall rule (README "Test VM changes"
  8 and 9).
- **Results (2026-12-22):** full suite on 0.9.67: 111 tests pass, 6 skip
  (WSL and package tests), 1 fails: `TestIKEv2Robust/reauthentication`
  expected that no request at all fails; it now measures the gap (50 ms).
  0.9.68 differs only in the tunnel MTU. On it the IKEv2, strongSwan lab
  and VM tests and part of the shared scenarios ran again (43 tests): all
  pass, the VM tests also without a learned path MTU. In that run
  `TestVMFailClosedAndDNS` first counted the last TCP packets of the
  OpenConnect test before it as a leak; alone it passes.
- Not tested: a real suspend and a real Wi-Fi change on this host (the check
  that runs then is tested; the host's addresses never change for a test),
  gateways other than strongSwan (IK5).

## Fixes (2026-12-06)

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| #145 SOCKS requests failed during a graceful daemon restart (daemon drain, extension keeps credentials while refetching); package 0.9.46 | `fix/socks-restart-drain` | [#146](https://github.com/gallbotond/vpncell/pull/146) | merged |
| #134 import read any file a config named as root (`.ovpn` and IKEv2 parts; `--from-nm` stays open); package 0.9.58 | `fix/import-file-refs` | [#156](https://github.com/gallbotond/vpncell/pull/156) | merged |
| #134, `--from-nm` part: NetworkManager connections' files are read as whoever could choose them (OpenVPN and OpenConnect); package 0.9.61 | `fix/import-nm-file-refs` | [#158](https://github.com/gallbotond/vpncell/pull/158) | merged |
| #136 daemon crash and denial-of-service hardening (control socket and SOCKS ports); package 0.9.65 | `fix/daemon-dos-hardening` | [#165](https://github.com/gallbotond/vpncell/pull/165) | merged |
| #137 session and profile bookkeeping: `--replace` with a broken old file, spoofed `current`, reuse of a removed name, address watcher start-up; package 0.9.69 | `fix/session-bookkeeping` | [#166](https://github.com/gallbotond/vpncell/pull/166) | merged |
| false leak alarm in `TestVMIKEv2` (test only) | `fix/ikev2-vm-leak-false-alarm` | [#168](https://github.com/gallbotond/vpncell/pull/168) | merged |
| `test/ikspike` added to the shared resources in AGENTS.md; reason corrected below (docs only) | `chore/ikspike-shared-resource` | [#170](https://github.com/gallbotond/vpncell/pull/170) | merged |

### #145 (package 0.9.46)

Two intermittent failures on 2026-12-06 had one symptom: a request
through vpncell failed right after `systemctl restart vpncelld`.
`TestBrowserDaemonRestart/snap` got `proxyConnectFailure` on the dev host
(0.9.40), and `TestSocksDaemonRestart/oc+wireguard` got "general SOCKS
server failure" once on WSL2 (0.9.41). Both passed on reruns. There were
two product bugs:

- **Daemon.** On SIGTERM, `daemon.Run` closed the namespace factories while
  the SOCKS accept loops were still running. A connection accepted between
  SIGTERM and exit got reply `0x01` (factory closed) or was reset, instead
  of waiting in the fd-store backlog for the next daemon. The new
  `TestSocksRestartUnderLoad` (8 clients, 12 graceful restarts) failed on
  every restart against 0.9.45 (`ok=232605 fail=94`). Fix:
  `socks.Server.Shutdown` closes the listener's Go handle (the descriptor
  stays in the fd store) and waits for the accept loop to return. It then
  waits up to 5 s for handshakes and for relays that started less than 2 s
  ago. Only then does the daemon close the factories. Against 0.9.46:
  `ok=233327 fail=0`, and a restart waits about 10 ms in the drain.
  Unit tests: `internal/socks/shutdown_test.go` (backlog handover to the
  next server on the same descriptor, handshake wait, bounds).
- **Extension.** On `daemon_up` (after every daemon restart),
  `refreshCredentials` cleared every profile's cached SOCKS credentials
  before fetching them again. A request made during those native round
  trips failed closed ("no credentials", port 1), and Firefox showed
  `proxyConnectFailure`. With the daemon fix alone,
  `TestBrowserDaemonRestart/snap` still failed this way on its first
  load after the restart. Fix: `applyStatus` (decide.ts) keeps the old
  credentials until the new ones arrive. They are still valid after a
  restart; after a reboot the proxy refuses them, which also fails closed.
  Unit tests in `extension/test/decide.test.mjs`.

Not fixed, by design (§7): `systemctl kill -s KILL` or a crash still drops
the connections the old process had already accepted. `TestSocksDaemonRestart`
and `TestBrowserDaemonRestart` also kill the daemon. A request that is in its
handshake at that moment fails. The handshake takes a few milliseconds, so
this is rare, but it is the remaining known cause of intermittent failures
in those two tests. The error is EOF or a reset, not "general SOCKS server
failure".

Tests against 0.9.46 (`VPNCELL_TEST_INSTALLED=1`): the `Restart|Socks|Adopt`
subset (`TestSocksRestartUnderLoad` with `ok=234028 fail=0`,
`TestSocksDaemonRestart`, `TestDaemonRestartShell`,
`TestOpenConnectRestartBackoff`, `TestSocks*`, `TestVMSocks`, …) all pass.
In that run `TestBrowserDaemonRestart/snap` failed with the old extension
(the second bug), then passed 3 of 3 with the fixed one.
`make test` passes.

Found on the way: `/run` (tmpfs, 4.6 GB) was 100 % full. Two lab OpenVPN
servers (`ovpn1`, `ovpn2`) were left over from a full `itest` run in
another worktree at 11:25 (`oc7-popup-nm-import-eadc8f`). Their namespaces
were already deleted, and they spun on "read from TUN/TAP: File descriptor
in bad state", which filled `server.log`. I killed them and truncated the
logs. While `/run` was full, the daemon could not rewrite the user
profiles' DNS files on adopt. The atomic writes kept the old files, so
nothing was lost. Follow-up: the lab teardown should kill its servers
even when a run is interrupted, and the lab should cap `server.log`.

### #134 (package 0.9.58, 2026-12-16)

Found again in a post-merge review (2026-12-16) of the PRs merged without
review; the issue had been open since 2026-12-06. `vpncell import`
(root) read every file an OpenVPN config or IKEv2 import file names, so
`auth-user-pass /etc/vpncell/secrets/<other>/auth.txt` with an attacker's
`remote` sent another profile's login to that server. The CLI now opens
referenced files through `os.Root` on the config's folder: paths outside
it, `..` and symbolic links that leave it are refused. `askpass`,
`secret` and `dh` files are no longer read (the daemon rejects them).
`ikImportFile` (IKEv2 itest helper) copies the lab certificates next to
its import file.

Tests: `make build && make test` pass (new `cmd/vpncell/import_test.go`;
its refusal tests fail on main). Against 0.9.58
(`VPNCELL_TEST_INSTALLED=1`, `IKEv2|ImportSafety|Reach`): all IKEv2 and
import-safety tests pass. `TestReachVMOpenVPN` failed with
`network-unreachable`: the test VM did not answer. The import step before
it passed. Not changed: `--from-nm` reads NetworkManager's absolute paths
(low severity, left in #134).

### #134, `--from-nm` (package 0.9.61, 2026-12-22)

`sudo vpncell import --from-nm` read the files a NetworkManager connection
names as root. Now it reads them with the rights of whoever could choose
their paths (DECISIONS.md "Files an import reads"): a private connection's
as each of its users, a system-wide one's as the user running sudo. This
covers the OpenVPN files and, since the merge with OC7 (#142), the
OpenConnect client certificate and key; `--cert` and `--key` on the command
line are still read as root. To read a system-wide connection's files as
root, use `sudo env -u SUDO_USER vpncell import …`: `sudo -i` keeps
`SUDO_USER` (checked on this host).

Tests: `make test` passes; `TestReadNMFileAsOwner` needs root and passes
with sudo. Integration against 0.9.61: all `TestImportFromNM*` pass
(new: `TestImportFromNMPrivate`, `TestImportFromNMSystemRootOnlyFile`, and
a root-only certificate in `TestImportFromNMOpenConnect`). Full
suite against 0.9.61, with `free-vm`: 105 pass, 6 skip (WSL2 only, package
lifecycle), 1 fail. The failure is `TestSessionIdentity`: the profile was
still "connecting" at the check. It passed when run again on its own; the
same intermittent failure is in the OC7 notes (#88), and this change does
not touch the daemon. Its cause is not known yet.

### #136 (package 0.9.65, 2026-12-22)

Five ways for one local user to crash or block the root daemon for
everybody, found in the post-merge review of #1, #2 and #3. The behaviour
now is in DESIGN.md §12 item 49. Choices that differ from the issue's
suggestions:

- **SOCKS:** no per-source limit, since every local client comes from
  127.0.0.1. Connections that have not logged in have their own budget
  (2048, 5 s) and the oldest makes room, so they no longer use up the 4096
  places of logged-in ones. They are reset, not closed: a client that keeps
  its end open would otherwise use up the local ports towards the listener.
- **Recover:** also in the SOCKS connections and in the per-profile
  goroutines of `status`. Three places held a lock without `defer` across
  code that can panic (status refresh, taking down a removed profile,
  IKEv2 `Up`); after a recover they would have blocked the profile.
- **CLI:** a refused connection is closed before the CLI's hello arrives;
  the CLI now shows the daemon's reason instead of "broken pipe".

Tests: `internal/daemon/hardening_test.go`, `internal/socks/preauth_test.go`,
additions in `internal/control` and `internal/client`. Each fails when its
fix is taken out. Integration: `TestControlConnectionsPerUser` and
`TestSocksFloodWithoutLogin` fail against 0.9.64 (300 of 300 connections
accepted; 146 of 148 requests failed during the flood) and pass against
0.9.65 (at most 256; 90 of 90 requests, slowest 0.1 s, with 24 000 flood
connections per second). Full suite against 0.9.65, with `free-vm`: 111
pass, 6 skip (WSL2 only, package lifecycle), 0 fail.

CI: the optional `spike (macos-latest)` job did not run: GitHub had no
macOS runner for it. The macOS build is covered by `cross-compile`.

### #137 (package 0.9.69, 2026-12-22)

Four bugs from the post-merge review of #2, #26 and #44. The behaviour now
is in DESIGN.md §12 items 34, 35, 36 and 38, the decisions in DECISIONS.md
("Importing the name of a removed profile", "Whose session a caller is in").

- **`import --replace`** refuses when the old profile file does not load or
  cannot be read, and writes nothing. It used to drop `[access]`,
  `[routing]` and `[socks]` with only a warning.
- **`callerSession`** also requires that the session is the caller's own
  (or that the caller is root). Used by `current`, `status` and `exec`.
- **A removed name** cannot be imported while its old sessions run. The
  takeover of the namespace was only a code comment; no test or design
  text relied on it. Root who puts a file back by hand and reloads still
  gives them the network.
- **`watchAddrs`** lists the addresses before and after subscribing,
  reports a difference, and subscribes again when a list fails. IPv6
  link-local addresses are left out.
- The integration setup stops test sessions that outlived an aborted run:
  they would now keep the test profiles' names from being imported.

Tests: `internal/daemon/bookkeeping_test.go`; each test fails when its fix
is taken out. Integration: `TestImportReplaceBrokenProfile`,
`TestSpoofedSessionScope` and `TestImportRemovedNameWithSessions` fail
against 0.9.68 and pass against 0.9.69. The watcher has unit tests only.

Full suite against 0.9.69 (main with IK4 and this change), with `free-vm`:
116 pass, 6 skip (WSL2 only, package lifecycle), 1 fail:
`TestVMIKEv2/vm-ikcert`, "LEAK: 1 packets with tunnel addresses". It is
intermittent (run on its own: 2 of 5 and 1 of 4 runs failed) and a false
alarm of that test, which came with IK4; this change does not touch the
IKEv2 code. The test deletes the tunnel link right after its last request.
A reply still on its way (130 ms) is then decrypted without a link to go
to, and the capture on the host's interface sees the decrypted copy. A
capture shows the gateway's ESP packet and, 19 µs later, the copy with the
same MAC addresses; nothing in clear text was sent or forwarded.

Fixed on 2026-12-23 (test only, no new package): the test waits until the
tunnel's packet counters have not changed for 2 s before it deletes the
link. The capture and the leak filters are unchanged. With it,
`vm-ikcert` passed in 15 of 15 valid runs (two sessions once used the host
at the same time; those failures are not counted), and `TestVMIKEv2` and
`TestVMIKEv2Overlap` pass. A real clear-text packet sent after the link is
deleted still fails the test.

Lab runs share the host too. `make itest` and `test/labcmd` delete every
`vclab-*` namespace and `vclab*` link when they start, also those of
another run. `test/ikspike` has its own `vcspike-*` namespaces, which a
second spike run deletes. It must not run during `make itest` either: two
of its tests compare the host state (`lab.HostState`: links, XFRM tables,
IKE ports) before and after, and `make itest` changes it. This comes from
reading the code; the overlap was not tried.

## Issue run (2026-11-28)

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| IPv6 lifetime refreshes in the host network watcher | `fix/ignore-addr-lifetime-refresh` | [#29](https://github.com/gallbotond/vpncell/pull/29) | merged |
| follow-up: `tunnel routes` logged on every connection | `fix/routes-log-per-connection` | [#42](https://github.com/gallbotond/vpncell/pull/42) | merged |
| popup compact and stable | `feat/popup-compact-ui` | [#33](https://github.com/gallbotond/vpncell/pull/33) | merged |
| follow-up: tests accept the VM's new IPv4 exit | `fix/test-vm-ipv4-egress` | [#43](https://github.com/gallbotond/vpncell/pull/43) | merged |
| #16 `import --replace` keeps settings, no stale secrets | `fix/import-replace-keeps-settings` | [#44](https://github.com/gallbotond/vpncell/pull/44) | merged |
| #31 OpenVPN reconnect signal only when connected | `fix/openvpn-signal-only-connected` | [#45](https://github.com/gallbotond/vpncell/pull/45) | merged |
| #30 host network watcher subscribes again | `fix/host-watch-resubscribe` | [#46](https://github.com/gallbotond/vpncell/pull/46) | merged |
| #19 warn on an identity used by an active NetworkManager VPN | `feat/nm-identity-warning` | [#47](https://github.com/gallbotond/vpncell/pull/47) | merged |
| #18 `import --from-nm` | `feat/import-from-nm` | [#48](https://github.com/gallbotond/vpncell/pull/48) | merged |
| #36 popup: exit IP under the state | `feat/popup-exit-ip` | [#49](https://github.com/gallbotond/vpncell/pull/49) | merged |
| #37 toolbar badge per tab | `feat/toolbar-badge` | [#50](https://github.com/gallbotond/vpncell/pull/50) | merged |
| #34 popup: Profiles and Containers sections | `feat/popup-sections` | [#51](https://github.com/gallbotond/vpncell/pull/51) | merged |
| #35 popup: current tab first | `feat/popup-current-tab` | [#52](https://github.com/gallbotond/vpncell/pull/52) | merged |
| #38 popup: dark mode | `feat/popup-dark-mode` | [#53](https://github.com/gallbotond/vpncell/pull/53) | merged |
| #39 popup: container icons | `feat/popup-container-icons` | [#54](https://github.com/gallbotond/vpncell/pull/54) | merged |
| #40 popup: status header, note as a tooltip | `feat/popup-header` | [#55](https://github.com/gallbotond/vpncell/pull/55) | merged |
| follow-up: snap Firefox portal ID in the tests and README | `fix/snap-geckodriver-permission` | [#57](https://github.com/gallbotond/vpncell/pull/57) | merged |
| review of #57: portal ID check, session bus, browser user | `fix/snap-portal-check-review` | [#65](https://github.com/gallbotond/vpncell/pull/65) | merged |

### PR #29 (package 0.9.14)

- The address watcher keeps a set of host addresses (seeded from
  `AddrList` after subscribing) and fires only when an address appears or
  goes away; router-advertisement lifetime refreshes no longer send
  OpenVPN `SIGUSR1`. Rebased onto `main`; no code changes in review.
- Tests: unit test `TestAddrSetIgnoresLifetimeRefresh`. No integration
  test changes host addresses (hard limit). Against 0.9.14: `TestUpDown`,
  `TestIsolationOverlap`, `TestVMExitIP`, `TestFailClosedShell`,
  `TestOpenVPNReasonWrongKey`, `TestOpenVPNReasonRevokedCert`,
  `TestDaemonRestartShell`, `TestVMFailClosedAndDNS`,
  `TestNoSecretsInJournal`, `TestVMOpenVPNConfigAsDownloaded` pass.
  `TestReachVMOpenVPN` fails when `TestVMExitIP` runs before it (also on
  `main`): the daemon logs `tunnel routes` only when they change and never
  forgets them on `down`. Fixed separately (next row).

### Routes log per connection (PR #42, package 0.9.15)

- `downLocked` clears the remembered routes and pushed DNS, so each
  connection logs `tunnel routes` (and rewrites pushed DNS) even when they
  are the same as the last connection's.
- `TestReachVMOpenVPN` now brings `vm-ovpn` up first and checks the log of
  the reconnect, so it no longer depends on test order. It failed against
  0.9.14 and passes against 0.9.15 with `TestVMExitIP`,
  `TestReachSplitWireGuard`, `TestReachNoDNS`, `TestUpDown`,
  `TestVMFailClosedAndDNS`, `TestDaemonRestartShell`. Unit test
  `TestNoteRoutes`.

### PR #33 (extension only)

- Popup: state pills, long route lists collapsed into a count with an
  expandable list, DNS warning chips, mapped containers first, inline
  errors instead of `alert()`, and a redraw that no longer closes an open
  dropdown. The earlier review points were addressed on the branch;
  rebased onto `main`. `make extension` now creates `bin/` (it failed in a
  fresh worktree).
- Tests: extension unit tests (8/8), `make build && make test`, extension
  build. Checked in the tarball Firefox (headless, temporary profile, real
  daemon): mapped rows show `up` pills, `sonrisa` shows "only 44 IPv4
  networks" collapsed with a "DNS unreachable" chip, direct rows dimmed.

### VM IPv4 egress in the tests (PR #43, test only)

- The test VM now has IPv4 egress, so Firefox and SOCKS clients in
  `TestBrowserContainers` and `TestVMSocks` saw the VM's IPv4 address
  instead of its IPv6 endpoint. `isVMExit` accepts both; the IPv4 address
  is learned with `curl -4` through `vm-wg` and must differ from the host's
  own IPv4 exit. DESIGN.md §15.1 notes the change. Against 0.9.15:
  `TestBrowserContainers/tarball`, `TestVMSocks`, `TestVMExitIP` pass.

### #16 (PR #44, package 0.9.16)

- `import --replace` keeps `autostart`, `[access]`, `[dns]` (same backend
  only; a warning shows both when the new config's DNS differs),
  `[routing]`, `[socks]`, `[status]`, `[security]` unless a flag is
  given; the CLI no longer turns `$SUDO_USER` into an explicit `--user`
  (sent as `default_user`, used for new profiles). Output lists kept
  settings and removed files. Old comments are not kept (the file is
  regenerated from the parsed values; chosen over text editing).
- Secrets are staged in `secrets/.NAME.new` and swapped in after the
  profile validates; if writing the profile file fails, the old folder is
  restored. `WriteAtomic` now removes its temp file when the rename fails.
- Tests: unit tests `TestProfileText*`, `TestSwapSecrets`; integration
  `TestImportReplace` (lab OpenVPN, `t-repl`: kept settings, `tls-auth.pem`
  removed, `--autostart` wins, `chattr +i` on the profile file makes the
  replace fail and the old profile still connects). It failed against
  0.9.15. Against 0.9.16 it passes with `TestImportTLSAuthOption`,
  `TestImportSafety*`, `TestReach*`, `TestRemove*`, `TestUpDown`,
  `TestAccessControlExec`.

### #31 (PR #45, package 0.9.17)

- `OnHostNetworkChange` asks openvpn for `state` and sends `SIGUSR1` only
  when it is `CONNECTED` (the option the issue proposed). DESIGN.md §4.4
  and §12 item 37.
- Tests: unit tests against a fake management socket
  (`TestReconnectOnlyWhenConnected` for CONNECTED, WAIT, RECONNECTING,
  TCP_CONNECT, AUTH, GET_CONFIG, ASSIGN_IP and no state;
  `TestReconnectNoManagement`). A host network change cannot be caused in
  an integration test without changing the host (hard limit). Against
  0.9.17: `TestUpDown`, `TestIsolationOverlap`, `TestOpenVPNReason*`,
  `TestDaemonRestartShell`, `TestVMExitIP`, `TestReachVMOpenVPN`,
  `TestVMOpenVPNConfigAsDownloaded`, `TestFailClosedShell`, `TestPingVM`
  pass.

### #30 (PR #46, package 0.9.19)

- `keepSubscribed` runs the address and route subscriptions: library
  errors are logged through `ErrorCallback`; a closed channel or failed
  subscribe is logged and retried (2 s, doubling to 1 min); after a new
  subscription the address set is seeded again and one `notify()` is sent
  (the issue's proposal). `done` is closed after each subscription, so the
  socket is released. Errors from closing it on shutdown are not logged
  (0.9.18 logged `resource temporarily unavailable` on every stop; fixed
  in 0.9.19). Also gofmt of `openvpn.go` from PR #45. DESIGN.md §12 item 38.
- Tests: unit tests with fake subscriptions (`TestAddressWatchResubscribes`,
  `TestRouteWatchResubscribes`, `TestWatchErrorQuietAfterDone`, run with
  `-race`). Against 0.9.19: `TestUpDown`, `TestIsolationOverlap`,
  `TestDaemonRestartShell`, `TestVMExitIP`, `TestReachVMOpenVPN`,
  `TestSocksDaemonRestart`, `TestFailClosedShell`,
  `TestRestartDeletedProfile` pass, and the journal had no watch lines.

### #19 (PR #47, package 0.9.20)

- New `internal/conflict`: active NM VPN/WireGuard connections over D-Bus
  (read-only), host WireGuard devices (wgctrl). Match on the client
  certificate's SHA-256 (CN: weaker warning) and on the WireGuard public
  key (derived; private keys never kept or logged). Warnings in `up`,
  `import` and `status` (not while down); the CLI wraps them. Without
  NetworkManager the check is skipped. README "The same VPN in
  NetworkManager", DESIGN.md §12 item 39. The popup does not show them
  (not asked in the issue).
- Choice: match on the certificate, CN only as a weaker hint (as the
  issue proposed). Other `openvpn` processes on the host are not checked
  (optional in the issue).
- Tests: unit tests (`TestOpenVPNIdentity`, `TestWireGuardIdentity`,
  `TestCheck`, `TestReadRegular` incl. a FIFO, `TestActiveNM` and
  `TestActiveNMAbsent` against a fake NetworkManager on a private
  `dbus-daemon`; certificates and keys generated at runtime). Integration:
  `TestNMActiveConnectionsReadable` (real NetworkManager, compared with
  nmcli), `TestNMIdentityInactiveNoWarning` (an inactive NM connection
  `t-nmcheck` with `t-ovpn1`'s certificate gives no warning; created with
  autoconnect off, never activated, deleted afterwards). A positive test
  with the real NetworkManager would need an active connection (not
  allowed).
- Found on the way: `TestImportReplace` (PR #44) brought up `t-repl` with
  `t-ovpn1`'s certificate on the same lab server, which dropped `t-ovpn1`
  (`Inactivity timeout` 30 s later) and broke `TestDaemonRestartShell`
  after it. The test now takes `t-ovpn1` down first.
- Against 0.9.20: `TestNM*`, `TestUpDown`, `TestImportReplace`,
  `TestImportSafetyOpenVPN`, `TestImportSafetyWireGuard`, `TestVMExitIP`,
  `TestReachVMOpenVPN`, `TestNoSecretsInJournal`,
  `TestDaemonRestartShell` pass.

### #18 (PR #48, package 0.9.21)

- `sudo vpncell import --from-nm [<connection> <name>]` (by name or UUID;
  without arguments it lists). New `internal/nmimport`: OpenVPN `vpn.data`
  mapped key by key (not `nmcli connection export`, which drops `auth`);
  unknown keys, `tap`, proxies, static-key, PKCS#11 fail with the reason.
  Files get fixed names (`ca.pem`, …) in the generated config, read from
  NetworkManager's paths by the CLI (paths with spaces would otherwise be
  rejected by the importer, and home paths stay out of the stored config).
  WireGuard connections become a wg-quick file. The daemon is unchanged.
- Secrets: read with `GetSecrets` only when stored in the connection
  (flags 0): the OpenVPN password, the WireGuard private and preshared
  keys. Keyring secrets: OpenVPN asks for `--auth-file`, WireGuard says to
  import a wg-quick file. `--tls-auth` is refused with `--from-nm`.
  Nothing is printed from them.
- Tests: unit tests (`TestOpenVPNConfigGolden`: generated config and a
  hand-written `.ovpn` give the same stored config through the real
  importer, including `auth SHA256`; `TestOpenVPNConfigVariants`,
  `TestOpenVPNConfigRefuses`, `TestFind`, `TestReadFromFakeNM` against a
  fake NetworkManager on a private bus, incl. `GetSecrets`). Integration:
  `TestImportFromNMOpenVPN` (inactive `t-nmovpn` from the lab ovpn1
  client: list, import, profile connects, connection unchanged; `t-nmtap`
  refused; `t-nmpass` with `password-flags 1` asks for `--auth-file`),
  `TestImportFromNMWireGuard` (inactive `t-nmwg` added over D-Bus with
  autoconnect off: import, DNS taken over, profile connects). All `t-`
  connections are deleted afterwards and were never activated.
- Real-world check: the host's inactive NM connections `vpn-lab-openvpn`
  and `vpn-lab-wg` (test VM) imported into throwaway profiles `t-nmreal`,
  `t-nmrealwg` without connecting them (same identities as
  `demo-openvpn`/`demo-wireguard`), then removed: no unknown keys,
  `auth SHA512` and `tls-auth` kept.
- Against 0.9.21: `TestImportFromNM*`, `TestNM*`, `TestUpDown`,
  `TestIsolationOverlap`, `TestImportReplace`, `TestImportSafety*`,
  `TestImportTLSAuthOption`, `TestDaemonRestartShell` pass.
- **Full suite against 0.9.21** (last daemon/CLI PR of the run, tarball
  and snap Firefox): 129 passes. The 14 FAIL lines are the 7 known snap
  browser subtests (portal permission, open item 1) and their 7 parent
  tests, which fail only because of them; every tarball subtest passes.
  `TestPackageUpgradeAndRemove` skips (this host has real profiles).
### #36 (PR #49, extension only)

- The exit IP column is gone; the IP shows under the state pill when the
  daemon probed one, and the pill of a connected profile without one has a
  tooltip naming `[status] exit_ip_url` (the issue's proposal plus its
  optional tooltip). New `extension/src/view.ts` for pure popup helpers.
- Tests: `exitIPView` unit test; `make test`, extension build; checked in
  the tarball Firefox (no column; no profile here sets `exit_ip_url`).

### #37 (PR #50, extension only)

- Per-tab toolbar badge from the tab's container (`badgeFor`): none for
  direct tabs, profile initial in green (up), amber (connecting), grey
  (down, comes up on use), red `!` when blocked or failed; tooltip with
  profile and state. Updated on tab activation, update (navigation resets
  it), creation and state changes. The global `!` badge is replaced by
  the per-tab one (the issue's colours; grey for down, amber for
  connecting). DESIGN.md §12 item 42, README "Firefox".
- Tests: `badgeFor` unit test (direct, private, up, down, connecting,
  unknown, failed, manual down, daemon down). Tarball Firefox: tabs on
  `about:blank` in a container mapped to `demo-wireguard` showed a green
  `D`, one mapped to an unknown profile a red `!`, direct tabs none (read
  with `browserAction.getBadgeText`).

### #34 (PR #51, extension only)

- Popup split into **Profiles** (one card per profile: state pill, exit
  IP, why, reach and DNS chips, Up/Down, "Used by" containers; profiles
  in use first) and **Containers** (name and dropdown only; a mapping to
  an unavailable profile shows "blocked" in its row). All visible
  profiles get a card, so a profile no container uses can still be
  brought up or down. Up/Down errors and expanded route lists are kept
  per profile.
- Tests: `profileUsers`/`profileOrder` unit test; `make test`, extension
  build; tarball Firefox with three containers mapped to two profiles
  ("Used by: Work, Banking").

### #35 (PR #52, extension only)

- "This tab" line at the top (container → profile with its state pill, or
  "connects directly" for default tabs and private windows, also for a
  mapped container's tab in a private window); the current container's
  row first in Containers, highlighted with a "this tab" tag.
- Tests: `orderContainers`/`thisTab` unit test; tarball Firefox with the
  popup opened in a container tab ("This tab: Work → sonrisa up") and in a
  default tab ("This tab connects directly").

### #38 (PR #53, extension only)

- Colours moved to CSS variables on `:root` with a dark palette under
  `prefers-color-scheme: dark`; `color-scheme: light dark`; `body` has an
  explicit background and colour; the footer's inline colour became a
  class.
- Tests: `popup-css.test.mjs` (both palettes define the same variables,
  no hex colours outside them, every `var()` defined); tarball Firefox
  with `ui.systemUsesDarkTheme` set: dark panel, readable pills, chips and
  buttons.

### #39 (PR #54, extension only)

- Container icons next to the names (rows and the "This tab" line),
  tinted with the container colour. Checked in Firefox first: the
  `resource://usercontext-content/<icon>.svg` URL loads in the extension
  page, but as an `<img>` it renders black (no `context-fill`), so the
  icon is a CSS mask over the colour; non-Firefox URLs give a colour dot.
  No SVGs bundled.
- Also: PR #50 committed my local `extension/node_modules` symlink
  (`node_modules/` in `.gitignore` matches only directories). Removed from
  git; the pattern is now `node_modules`.
- Tests: `containerIcon` unit test (only Firefox's URLs, colour checked);
  tarball Firefox: briefcase, cart, fingerprint and dollar icons in their
  colours.

### #40 (PR #55, extension only)

- Header bar with a status dot ("vpncelld connected"; a red bar with "not
  reachable — mapped containers are blocked"); the containers-only note
  is an ⓘ tooltip in it (also `aria-label`) and stays visible only in the
  empty state. The footer is gone.
- Tests: `headerView` unit test; tarball Firefox light and dark.

### Snap Firefox portal ID (PR #57, test and docs only)

- Cause of the snap browser failures since step 4: the tests start the
  snap Firefox through `/snap/bin/geckodriver`, so it runs as
  `snap.firefox.geckodriver`; Ubuntu's portal patch "snap: Use per-sub-app
  permissions ID" stores that as `snap.firefox_geckodriver`. The stored
  `snap.firefox` grant did not apply, the portal tried its dialog, and a
  headless window may not show one ("Only the focused app is allowed to
  show a system access dialog").
- The user granted `webextensions/vpncell` for `snap.firefox_geckodriver`.
  The harness checks that ID (and the browser user's own session bus
  instead of uid 1000) and prints the exact command; README "Snap
  Firefox" explains both IDs.
- Against 0.9.21: all 7 `TestBrowser*` tests pass, tarball and snap.

### Review of PR #57 (PR #65, test and docs only)

- The pre-check accepts `snap.firefox_geckodriver` (Ubuntu's patched
  portal) or `snap.firefox` (upstream and unpatched portals, which use it
  for every app of the snap). With only `snap.firefox`, the snap tests
  run, and an "extension connected" timeout names the sub-app ID and the
  grant command.
- A permission store that cannot be asked (no session bus, nobody logged
  in) is reported as that, not as a missing grant; `NotFound` still means
  "not granted".
- The desktop user is `VPNCELL_TEST_BROWSER_USER`, else `SUDO_USER`, else
  `botond`; the other hard-coded `botond`/uid 1000 uses in the tests
  (profile import, `TestDownOtherUsersSessions`, `TestDesktopPrograms`,
  `TestImportReplace`) use it too.
- This status paragraph no longer calls the snap failures known.

## Issue run (2026-11-26)

| Issue(s) | Branch | PR | State |
|---|---|---|---|
| #8 hang on stopped daemon, #9 group message | `fix/client-dial-timeout` | [#20](https://github.com/gallbotond/vpncell/pull/20) | merged |
| #14 OpenVPN failure reason | `fix/openvpn-reconnect-reason` | [#21](https://github.com/gallbotond/vpncell/pull/21) | merged |
| #10 ping in sessions | `fix/ping` | [#22](https://github.com/gallbotond/vpncell/pull/22) | merged |
| #15 split-tunnel information | `fix/split-tunnel-info` | [#23](https://github.com/gallbotond/vpncell/pull/23) | merged |
| follow-up: test key generated at runtime | `fix/test-key-runtime` | [#24](https://github.com/gallbotond/vpncell/pull/24) | merged |
| #13 tls-crypt on the VM, `import --tls-auth` | `feat/tls-auth-import` | [#25](https://github.com/gallbotond/vpncell/pull/25) | merged |
| #12 session identity (session 1–3, profile 1–2) | `feat/session-identity` | [#26](https://github.com/gallbotond/vpncell/pull/26) | merged |
| #17 `vpncell remove`, no orphaned profiles | `feat/remove-profile` | [#27](https://github.com/gallbotond/vpncell/pull/27) | merged |

### #8 + #9 (PR #20, package 0.9.2)

- `client.Dial`: 2 s → "waiting for vpncelld…" and a unit-state check;
  stopped unit (seen twice, not `auto-restart`) fails at once with a
  `systemctl start` hint; otherwise 30 s limit. EACCES tells "in the group
  database but not in this session" (newgrp/sg) from "not a member".
- Tests: unit tests in `internal/client`; `TestClientDaemonStopped`,
  `TestClientGroupMessages`.
- Full suite against 0.9.2: all pass with the tarball Firefox. All snap
  browser subtests fail (see open item 1). `TestVMExitIP/vm-ovpn` failed
  once (curl to 172.30.0.80 timed out) and passed on rerun.

### #14 (PR #21, package 0.9.5)

- OpenVPN status reads openvpn's state history (`state all`) and, after a
  TLS error with a server reply, its log history. Reasons: `no-reply`,
  `stalled-after-server-cert`, `tls-error`, `auth-failure`,
  `ping-restart`, `restart`; retry count and time; `trying since` instead
  of `connected` when not up; `vpncell up` exits 3 (OpenVPN only) with
  the reason and journalctl command; reason + hint in the Firefox popup.
- Finding: openvpn's management log history has no `VERIFY OK` /
  `Initial packet` lines, so the certificate stall is detected as "server
  replied (AUTH) and the only error is the handshake timeout".
- Tests: `TestOpenVPNReasonWrongKey` (VM, ~60 s), `TestOpenVPNReasonRevokedCert`
  (lab CRL). Full suite against 0.9.5: 106 passes, only `/snap` browser
  subtests fail (open item 1).

### #10 (PR #22, package 0.9.6)

- `ping_group_range` copied from the host into each profile namespace (up
  and adoption); `/usr/bin/ping` bind-mounted onto itself `nosuid` in the
  session mount namespace, so it runs without its file capability.
  Decision in DECISIONS.md. Nothing left in "Known limitations" for ping.
- Tests: `TestPingLab`, `TestPingVM` (IPv4+IPv6), `TestPingAdoptedNamespace`.
  Full suite against 0.9.6: 112 passes, only `/snap` browser subtests fail.

### #15 (PR #23, package 0.9.8)

- Import warnings (WireGuard AllowedIPs/DNS, OpenVPN redirect-gateway),
  `reaches:` / `server routes:` / DNS notes in status, JSON and the
  Firefox popup, `tunnel routes` in the daemon log, README troubleshooting.
  No fallback to the host connection.
- OpenVPN route info needs a reconnect for tunnels connected before 0.9.8
  (older hook); until then status shows none (by design, no wrong claims).
- Tests: `TestReachSplitWireGuard`, `TestReachNoDNS`, `TestReachVMOpenVPN`
  + unit tests. Full suite against 0.9.8: 115 passes, only `/snap` fail.
- Note for the user: the `work` profile gets pushed DNS 8.8.8.8 /
  8.8.4.4 but only private routes, so name lookups in it probably fail;
  after its next reconnect `vpncell status work` will flag this. Set
  `[dns] servers` (your internal resolver) if needed.

### #13 (PR #25, package 0.9.9)

- Test VM: OpenVPN server switched to `tls-crypt pki/ta.key` (server.conf
  and openvpn-ui DB; backups `*.bak-vpncell-20261126072854`; README "Test
  VM changes" item 4). Fetch script no longer rewrites; `vm-ovpn.ovpn`
  re-fetched (old copy kept as `vm-ovpn.ovpn.bak-20261126072854`).
- Local `demo-openvpn` switched to tls-crypt (same key; backup
  `/etc/vpncell/secrets/demo-openvpn/client.ovpn.bak-vpncell-20261126072854`),
  brought up again with `down --force` + `up`; your session in it survived.
- `vpncell import --tls-auth` (explicit only).
- Tests: `TestVMOpenVPNConfigAsDownloaded`, `TestImportTLSAuthOption`.
  Full suite against 0.9.9: 117 passes, only `/snap` fail.

### #12 (PR #26, package 0.9.11)

- `VPNCELL_SESSION`, parent tracking, status marks, `vpncell current`
  (session from the scope cgroup, network from `/proc/<pid>/ns/net` read
  with the caller's fsuid; no new capability), shell banner and terminal
  title (`VPNCELL_QUIET=1` turns them off). DESIGN.md §12 items 31–34.
- Left in the issue (comment there; the PR closed it): session idea 4,
  profile ideas 4–6.
- Tests: `TestSessionIdentity`, `TestShellBannerAndTitle`. Full suite
  against 0.9.11: 119 passes, only `/snap` browser subtests fail.

### #17 (PR #27, package 0.9.13)

- `sudo vpncell remove [--force|--kill] NAME`: refuses while up or with
  sessions; deletes `profiles.d/NAME.toml` and `secrets/NAME/`; names
  config files outside `secrets/NAME/` instead of deleting them.
- `reload`: a profile whose file is gone while in use is taken down
  (`--force` semantics); a file that is there but does not load keeps the
  running version (journal error). Index and SOCKS port of vanished
  profiles are pruned on every load (also after a daemon restart).
- Daemon start: a namespace without a profile gets its OpenVPN unit
  stopped and its links deleted; sessions are adopted before that sweep
  (they were adopted after it, so their namespace was deleted).
- Namespaces of removed profiles that sessions still use are deleted by
  the supervisor after the last session ends.
- DESIGN.md §12 item 35, protocol table; README "Removing a profile".
- Tests: `TestRemoveProfile`, `TestRemoveOpenVPN`,
  `TestReloadDeletedProfile`, `TestReloadBrokenProfile`,
  `TestRestartDeletedProfile`; unit tests `TestWithin`, `TestStatePrune`.
  The first run against 0.9.12 found that a restart kept the deleted
  profile's index and port (fixed in 0.9.13). Full suite against 0.9.13:
  124 passes, only the 7 `/snap` browser subtests fail (open item 1).

### State of this host (end of the run)

`vpncell` 0.9.13 is installed (versions 0.9.2–0.9.13 were test builds of
this run; `bin/vpncell_0.9.*.deb`). Your profiles `work`,
`demo-openvpn` (now tls-crypt) and `demo-wireguard` are up; your session
in `demo-openvpn` was never stopped. Sessions opened before 0.9.6 do not
have the ping fix; new ones do.

## Open items for the user

1. ~~Snap Firefox still cannot start the native host~~ **Solved
   (2026-11-28):** the tests' snap Firefox runs as the snap's
   `geckodriver` app (AppArmor label `snap.firefox.geckodriver`), and
   Ubuntu's xdg-desktop-portal 1.21.1 keeps that sub-app's permission
   under `snap.firefox_geckodriver`, not `snap.firefox`. You granted it
   (README "Snap Firefox"); since then all 7 browser tests pass with the
   tarball and the snap Firefox. The harness now checks that ID (PR #57).
2. AMO signing (`packaging/amo-sign.sh` with your keys) — unchanged.
3. Review README "Test VM changes" — unchanged.
4. **GitGuardian incident 40980131** (PR #23, `internal/importer/reach_test.go`):
   the example `PrivateKey` from the `wg(8)` man page in a test. Not a real
   secret; PR #24 replaced it with keys generated at runtime. Please mark
   the incident as a false positive. (I merged #23 before reading the
   failed check; later PRs wait for the check to pass.)
5. **`proxmox-test` OpenVPN client** (on your Proxmox machine) still has a
   `<tls-auth>` config and cannot connect since the VM server uses
   tls-crypt (#13). Download it again from openvpn-ui
   (`http://free-vm:18080/certificates/proxmox-test`) on that machine.
6. **`work` DNS** (found during #15): the work server pushes DNS
   `8.8.8.8`/`8.8.4.4` but only private routes and no redirect-gateway, so
   name lookups inside `work` probably fail. After its next reconnect
   `vpncell status work` shows this. If needed, set `[dns] servers` to
   your internal resolver in `/etc/vpncell/profiles.d/work.toml` and
   `sudo vpncell reload`. (I did not touch the profile.)
7. Issue #12 was closed by its PR; reopen it if you want the remaining
   ideas (session 4, profile 4–6) tracked there.
8. **GitGuardian incident 41925434** (PR #48,
   `internal/nmimport/nmimport_test.go`): a made-up test password
   (`pw-from-nm`) for a fake NetworkManager, never a real secret. The
   commit was amended before the merge (the test now generates it at
   runtime), so it is not in `main`; please mark the incident as a false
   positive / resolved.
9. **`import --from-nm`** (#18) can rebuild a profile from a working
   NetworkManager connection, e.g. `sudo vpncell down sonrisa && sudo
   vpncell import --replace --from-nm sonrisa sonrisa` (keeps its settings,
   #16). I did not touch your profiles. While both are active, `vpncell
   status` now warns when NetworkManager's `sonrisa` and the vpncell
   profile use the same certificate (#19).
10. **Homelab VMs for interop tests** (#63, DESIGN.md §15.5): `lab-idp`
    (Keycloak) exists since 2026-11-29 (`test/lab/README.md`); give it a
    DHCP reservation. `cisco-asav` and `win-ikev2` (optional) remain. Sizes
    and sources are in the shopping list. Create them when convenient and
    keep their addresses and test accounts outside the repository. The
    gcloud vendor checks in #64 cost money; decide case by case.
11. **Stray charon on the host during IK1 (2026-11-29, my mistake,
    repaired).** `charon-systemd --version` started a charon with the
    system configuration in the host namespace for 10 minutes. I restored
    `xfrm_acq_expires` (30) and removed `/run/charon.*`; your OpenVPN
    profiles `demo-openvpn` and `sonrisa` reconnected once. Details:
    "#92 IK1". Nothing for you to do unless you saw a problem with
    `sonrisa` around 13:31.
12. **IK2 needs the strongSwan lab responder reachable from the host
    namespace** (vpncell's charon runs there). Proposed: a host-loopback
    UDP forwarder (NAT-T), like ocserv's in OC1. **Decided 2026-11-29:
    approved** (DESIGN.md 4.6.10 item 6). It must relay both 500 and
    4500, and the test asserts `encap espinudp` on the SAs (review of
    #105).
13. **GitGuardian incident 42434253** (PR #122,
    `internal/daemon/openconnect_test.go`): a made-up test password for
    the OpenConnect import test, never a real secret. The branch was
    rewritten before the merge (the test now generates it at runtime), so
    it is not in `main`; please mark the incident as a false positive.
14. **Test VM changes for OC4 (2026-12-06), please review** (README "Test
    VM changes" 5–7): an ocserv container on `free-vm` (`/opt/vpn-lab/docker-compose.ocserv.yml`
    next to the unchanged compose file; remove it with
    `test/scripts/vm-ocserv-setup.sh remove`); the GCP firewall rule
    `allow-vpn-lab-ocserv-v6` (tcp and udp 443 from `::/0`, which you
    approved; delete it with `gcloud compute firewall-rules delete`); and
    separate wg-easy clients per machine, `vpncell-test-linux` for this host,
    `vpncell-test-win11` for the Windows track (the shared `vpncell-test`
    is unused now and can be deleted in the wg-easy UI).
15. **Two machines on one VPN identity lock each other out.** A WireGuard
    server accepts a handshake only with a newer timestamp than the last
    one from that key, and OpenVPN keeps one connection per certificate.
    The Windows track's script copied this host's `vm-wg.conf`, so both
    machines used one key; that is fixed for WireGuard (PR #129 uses its
    own client). **`vm-ovpn.ovpn` is still one certificate for both
    machines:** run `vm-ovpn` tests from only one at a time, or create an
    own openvpn-ui client for `lab-win11` (its script uses
    `vm-ovpn-win11.ovpn` if that file exists).
16. **The lab's Dex is built with a one-line patch** (`typ: JWT` in ID token
    headers): ocserv 1.6.0 refuses Dex's tokens without it, so the design's
    Dex + ocserv pairing could not log in as built. Only the lab is
    affected (`test/scripts/lab-setup.sh`; `--check` verifies it).
    Keycloak (OC9) sends `typ: JWT`. Newer ocserv or Dex releases may make
    the patch unnecessary: check when `lab-setup.sh` moves versions.
17. **SSO: the login URL from the gateway reaches the browser unfiltered**
    (DESIGN.md §4.5.8). The gateway is pinned and chosen by the user, so
    this needs a hostile gateway; a small wrapper that only passes
    `http(s)://` URLs and ends option parsing would remove it. Not built;
    your call. SSO also needs the IPv6 loopback (`[::1]`, openconnect's
    callback address) and port 29786 (one SSO login at a time).
18. **The shared integration harness needs more tools since OC2:** ocserv,
    openconnect, openssl and oathtool on the test host, and, for the VM
    tests, `/var/lib/vpncell-test/vm/vm-oc.env` (made by
    `test/scripts/vm-ocserv-setup.sh`). `VPNCELL_TEST_OC=0` turns the
    OpenConnect lab off (for the WSL2 distro). The package numbers:
    the Windows track also built a `0.9.29`; this track continued with
    0.9.30–0.9.39 (different builds, different machines).
19. **Test hygiene found on the way:** after an interrupted `make itest`,
    lab `openvpn` processes under `/run/vpncell-lab/servers` (test
    processes) can stay and print "read from TUN/TAP" without end (one
    log reached 1 GB): kill them and run `bin/vpncell-lab -cleanup`. Do not
    use `pkill -f` with a pattern that is in your own command line. I
    stopped my own `make itest` run once to free the VM for the Windows
    session (their request); no profile of yours was touched at any time.
20. **`login = "sso"` is AnyConnect-only (OC8).** GlobalProtect, Pulse and the
    other protocols' SAML logins do not use openconnect's
    `--external-browser` (verified for GlobalProtect with the fake server:
    openconnect prints the SAML URL and wants the cookie via a form field), so
    the import and the profile refuse `sso` with them and point to `interactive`.
    Real GlobalProtect deployments with SAML are common: supporting them
    needs a design (e.g. a wrapper that does what gp-saml-gui does). Your call.
21. **Only AnyConnect is tested end to end; the other protocols not at all
    against real gateways.** README and DESIGN.md §4.5.12 say which vendor
    was tested how. Pulse and Array have no fake server. The F5, Fortinet and
    Juniper fake servers only run through a Werkzeug shim in the lab (the
    upstream scripts crash on Ubuntu 26.04's Werkzeug 3.1). A real
    GlobalProtect, F5 or Fortinet gateway (volunteer or a paid cloud VM,
    #64) is the next evidence.
22. **AppArmor change on this host (IK2, 2026-12-06).** vpncell's postinst
    added one line, `#include "/usr/share/vpncell/apparmor/charon-systemd"`,
    to `/etc/apparmor.d/local/usr.sbin.charon-systemd` and reloaded
    charon-systemd's profile (complain mode). `postrm` removes only that line.
    The profile's rules are in `/usr/share/vpncell/apparmor/charon-systemd`.
23. **vpncell's watcher no longer reacts to IPv6 link-local changes (IK2).**
    Before the fix, every IKEv2 start (charon's `xfrmi-test-*` probe) made
    vpncelld reconnect your `demo-openvpn` and `sonrisa` three times during
    my first runs (each about 12–25 s in "connecting", 14:30–14:33 on
    2026-12-06; `demo-wireguard` was not affected). No such event since;
    every IKEv2 test now fails if one of your profiles changes state.
24. **`vpncell-charon.service` runs without `NoNewPrivileges` (IK2),** as you
    approved: charon drops its capabilities and the hook needs
    `CAP_SYS_ADMIN` for `setns`. The bounding set (four capabilities) is the
    limit.
25. **The popup shows the login command but has no login button (OC7).**
    The login needs a terminal (password, OTP) or the user's browser (SSO);
    the extension would have to ask the daemon to start it. DESIGN.md does
    not say so, so I only show and copy the command. A button that runs
    `vpncell login` through the native host is a design question for you.
26. **EAP-MSCHAPv2 gateways that send no EAP identity request (IK3).**
    vpncell cannot check their certificate before charon needs the
    password, so it does not connect (`password-withheld`). A profile key
    that loads the password early would make them work, but then something
    that answers in the gateway's place gets an MSCHAPv2 response to attack
    offline. Other strongSwan clients have that weakness. Your decision;
    not built.
27. **Windows Server for IKEv2 (IK5, #63).** Nobody has tested vpncell
    against RRAS. It needs the VM `win-ikev2` on the homelab (Windows Server
    2025 evaluation), which you create, or allow an agent to create. Then
    run `test/lab/win-ikev2.md`. Test W3 there also shows whether item 26
    matters for Windows.

28. **Import of a real NetworkManager strongSwan connection (IK6).** Tested
    with fixtures and a stand-in for NetworkManager only, because a
    strongSwan connection in this host's NetworkManager could change its
    routes and DNS. If you have such a connection on another computer, try
    `sudo vpncell import --from-nm` there.

## Final report

### Pull requests

| Step | PR | Result |
|---|---|---|
| 1. Daemon + WireGuard + namespace | [#1](https://github.com/gallbotond/vpncell/pull/1) | all step tests pass |
| 2. Terminal sessions | [#2](https://github.com/gallbotond/vpncell/pull/2) | all pass |
| 3. SOCKS5 proxy | [#3](https://github.com/gallbotond/vpncell/pull/3) | all pass (25 tests) |
| 4. Native host + Firefox extension | [#4](https://github.com/gallbotond/vpncell/pull/4) | tarball Firefox passes; 2 known failures at the time (snap portal permission; HTTPS-First DNS lookup without the policy — since fixed by the policy, [#7](https://github.com/gallbotond/vpncell/pull/7)) |
| 5. OpenVPN backend | [#5](https://github.com/gallbotond/vpncell/pull/5) | all scenarios pass with WireGuard, OpenVPN and mixed sets; same 2 known failures |
| 6. Packaging, README | [#6](https://github.com/gallbotond/vpncell/pull/6) | lifecycle test passes; full suite against the installed .deb passes except the 2 known failures |
| Follow-up: Firefox policy by default | [#7](https://github.com/gallbotond/vpncell/pull/7) | HTTPS-First DNS failure fixed; only the snap portal failure remains |

No test was skipped, weakened or deleted. No run found a leak in vpncell's
own code paths after the fixes listed in DESIGN.md §12 (items 22, 25, 26
are leaks the tests found in Firefox's behaviour; 25 is fixed in the
extension, 26 is fixed by the Firefox policy the package installs).

### Known limitations

All are in README "Known limitations". The ones that matter most:

1. Firefox: `http://` hostnames in mapped containers reach the host
   resolver (HTTPS-First's HTTPS-record lookup) if an admin opts out of
   the vpncell Firefox policy (the package installs it by default).
2. Firefox: a disabled, crashed or updating extension means mapped
   containers connect directly (no extension can prevent this).
3. AppArmor-confined programs (snap apps, `notify-send`, …) cannot reach
   host path sockets from a profile shell.
4. `resolvectl` and other D-Bus clients of systemd-resolved resolve through
   the host from a profile shell.
5. Established SOCKS connections are cut by a daemon restart (new ones
   wait and succeed); sessions and tunnels are not affected.

### What I need from you

1. ~~Decide on the Firefox policy~~ **Done (2026-11-24):** the `.deb`
   installs it by default (first install; an admin opt-out survives
   upgrades; removal takes it out). `TestBrowserHTTPNameNoHostDNS` and
   `TestPackageUpgradeAndRemove` pass against the package.
2. ~~Allow the snap Firefox once~~ **Done (2026-11-28):** the tests need
   the grant for `snap.firefox_geckodriver` (see "Open items for the
   user", item 1); all snap browser tests pass.
3. **AMO signing:** `AMO_JWT_ISSUER=… AMO_JWT_SECRET=… packaging/amo-sign.sh`
   (unlisted) to get a signed `.xpi` for release Firefox.
4. Review the test-VM changes listed in README "Test VM changes".

### State of this host

The `vpncell` 0.9.1 package is installed (from the final test run); the
dev build's runtime units were removed by `test/scripts/package-test.sh`.
Test users `vctest1..3` exist. Lab namespaces are removed after each run.
