# Windows progress

No Windows platform code yet. The design for profile isolation on Windows
and macOS is [#69](https://github.com/gallbotond/vpncell/issues/69);
packaging, services and signing are
[#70](https://github.com/gallbotond/vpncell/issues/70). Platform code starts
only after the approved design for #69 (PR #99) is merged; it was
merged on 2026-11-29.

**Current step (2026-12-15):** W9 (#119) is done. NAT mode works and is
supported, with two limits (DESIGN.md §17.4 item 6, §17.8). There is no
IPv6. And a Windows process that binds a profile's port first (while WSL is
stopped) receives all connections to it: the daemon listens in the distro
without a conflict and `wslrelay.exe` cannot take the port. Firefox's
container requests, with the SOCKS login, reached such a process. While the
distro runs, a squatter gets none (`SO_REUSEADDR`, `0.0.0.0` and `[::1]`
binds succeed but the first listener keeps the connections). Mirrored mode
has no such hole (the daemon refuses to listen). `windows-setup` now says
this in NAT mode. The integration suite passes in NAT mode on `lab-win11`
and in CI (`wsl-nat` on `windows-latest`, about 25 minutes, no `free-vm`)
apart from the SOCKS restart flake of #145 (PR #146). Four leak tests had
failed in NAT mode for a test-harness reason: the distro's NAT subnet is
inside the lab's `172.30.0.0/16`. Next: W10 (#120), docs, interop checks
and the first release.

W5 runs (2026-12-06): `internal/wslrelay` tests pass on Linux (also with
`-race`), on Windows with the fake `wsl.exe` (`windows-latest` job
`windows-relay`, and `lab-win11`), and through the real `wsl.exe` on
`lab-win11` (`test/lab/win11/relay-test.sh`).

W4 run (mirrored mode, `0.9.49`, free-vm included, 2026-12-06): 84 pass,
7 fail (`TestBrowser*`, W7), 6 skip (NetworkManager ×4, strongSwan, package
lifecycle). Unchanged Linux tests: `TestDNSIsolationShell` passes on the
dev host.

W3 runs (2026-12-06): Linux suite on `0.9.47`: 91 pass, 0 fail. On
`lab-win11` with `VPNCELL_TEST_VM=0`: the new `TestWSL*` tests pass; the
other failures are the known ones (browser ×7 for W7, DNS host check for
W4, `TestSocksDaemonRestart` from #145 until #146 merges) plus the lab
gap: the distro lacks `/opt/vpncell-lab` from `test/scripts/lab-setup.sh`,
which `TestLabFakeServers` and the OpenConnect SSO and vendor tests
(OC6, OC8) need. Fixed after W3: `itest-distro.sh` now sets up the lab
(`lab-setup.sh --check`, the full install only if a check fails); the
seven lab tests pass on `lab-win11` (`0.9.48`, `VPNCELL_TEST_VM=0`).

After W2 (mirrored mode, `0.9.41`, 2026-12-06): 71 pass, 11 fail, 6 skip.

| Test(s) | Result | Layer |
|---|---|---|
| `TestImportFromNM*` (2), `TestNMActiveConnectionsReadable`, `TestNMIdentityInactiveNoWarning` | skip: no NetworkManager in the distro; `TestNMAbsentOnWSL` passes instead | W2, done |
| `TestLabStrongSwan` | skip: no `CONFIG_XFRM_INTERFACE` (DESIGN.md §17.6.1) | W2, done |
| `TestBrowser*` (7) | fail: snap Firefox, no desktop portal in the distro | W7 #117 decides whether Linux Firefox in WSL is supported; DESIGN.md §17.4 says WSLg Firefox "also works" |
| `TestDNSIsolationShell` | fail: host-side check only (`/mnt/wsl/resolv.conf`) | W4 #114, done |
| `TestOpenConnectSSO`, `TestOpenConnectSSOPort`, `TestOpenConnectSSOExpiry` | fail: the distro lacks the `test/scripts/lab-setup.sh` lab (ocserv 1.6.0, Dex) | test harness: fixed, `itest-distro.sh` runs `lab-setup.sh` (table below) |
| `TestVMSocks/vm-ovpn`, `TestVMOpenVPNConfigAsDownloaded`, `TestSocksDaemonRestart/oc+wireguard` | failed in the full run, pass on a rerun. The OpenVPN ones: the dev host's `vm-ovpn` test profile was still up with the shared certificate; take it down first (`lab-win11` has no OpenVPN certificate of its own). The SOCKS one: 1 of 65 requests failed across daemon restarts | harness note; the restart failure is intermittent on Linux too |

W1 baseline (mirrored mode, `0.9.29`, 2026-12-06):

| Test(s) | Failure | Layer |
|---|---|---|
| `TestBrowser*` (7) | The WSL image has the snap Firefox, but no desktop portal on the user's session bus, so the snap cannot start `vpncell-native` | W2 #112 item 4 (no portal/snap Firefox in the distro); Windows Firefox is W7 #117 |
| `TestImportFromNMOpenVPN`, `TestImportFromNMWireGuard`, `TestNMActiveConnectionsReadable`, `TestNMIdentityInactiveNoWarning` | No NetworkManager (`nmcli` missing) | W2 #112 item 4 |
| `TestLabStrongSwan` | XFRM interface: operation not supported (no `CONFIG_XFRM_INTERFACE`) | W2 #112: IKEv2 is not available on WSL2 (DESIGN.md §17.6.1) |
| `TestDNSIsolationShell` | Only the host check: `/etc/resolv.conf` links to `/mnt/wsl/resolv.conf` (`10.255.255.254`), not to the systemd-resolved stub; the profile side passes | W4 #114 |
| Lab WireGuard tests (18 in the first run, from `TestUpDown` to `TestSocksStress`) | Mirrored mode sends UDP to `127.0.0.1` to Windows; kernel WireGuard sockets get nothing back | Fixed in W1 (test harness, `ip rule` for the lab ports); product note on W2 #112 |
| Leak checks with `VPNCELL_TEST_VM=0` | `tcpdump` filter `host  and …` without a VM endpoint (also on Linux) | Fixed in W1 |

Found on `lab-win11` (WSL kernel 6.18.58.1, x64): `CONFIG_XFRM_INTERFACE`
is not set, so IKEv2 does not run in WSL2 (DESIGN.md §17.6.1). WireGuard
and tun load as modules; systemd runs.

Only the Windows track edits this file. Add one row per merged PR.

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| #70 (test hosts) | `feat/win-test-vm` | [#107](https://github.com/gallbotond/vpncell/pull/107) | `lab-win11` test VM; AGENTS.md Windows rules; helpers `test/lab/win11/` |
| §17.4 item 6 (first spike) | `feat/win-spike-mirrored-wg` | [#109](https://github.com/gallbotond/vpncell/pull/109) | kernel WireGuard in mirrored mode works; NAT mode has no IPv6 |
| #110 (layer plan) | `chore/win-issue-plan` | [#121](https://github.com/gallbotond/vpncell/pull/121) | issues #110–#120 linked from the progress files |
| #111 (W1 baseline) | `feat/win-w1-baseline` | [#128](https://github.com/gallbotond/vpncell/pull/128) | suite runs in the distro (`test/lab/win11/itest.sh`); 53 pass, 13 fail (W2/W4), 1 skip |
| #111 follow-up | `fix/win-itest-own-wg-client` | [#129](https://github.com/gallbotond/vpncell/pull/129) | `itest.sh` uses lab-win11's own free-vm WireGuard client `vpncell-test-win11` |
| review follow-up (#107, #109, #128) | `fix/win-review-findings` | [#140](https://github.com/gallbotond/vpncell/pull/140) | `wsl.sh` sends scripts on stdin, not argv; `lab-setup.ps1` sets key-only sshd; spike docs say IPv6 endpoint only, IPv4 check open |
| #112 (W2) | `feat/win-w2-wsl-detection` | [#143](https://github.com/gallbotond/vpncell/pull/143) | WSL detection, networking mode, module check, clock-jump resume, status warnings, NM/IKEv2 handling on WSL; `itest.sh` sends `vm-oc.env` |
| #113 (W3) | `feat/win-w3-interop-block` | [#147](https://github.com/gallbotond/vpncell/pull/147) | `/run/WSL` hidden and `WSL_INTEROP` dropped in sessions; seccomp denies `socket(AF_VSOCK)`; shell banner note; `TestWSL*` integration tests |
| test lab in the distro | `fix/win-itest-lab-setup` | [#148](https://github.com/gallbotond/vpncell/pull/148) | `itest-distro.sh` runs `lab-setup.sh --check` and installs the lab when a check fails; `lab-setup.sh` adds `libcrypt-dev` and retries reset downloads; `TestLabFakeServers`, `TestOpenConnectSSO*` (3), `TestOpenConnectVendor*` (2), `TestOpenConnectGlobalProtectGateway` pass on `lab-win11` |
| #114 (W4) | `feat/win-w4-session-dns` | [#149](https://github.com/gallbotond/vpncell/pull/149) | verified: session DNS files are private on WSL (no code change); `TestWSLSessionDNSFilesPrivate`, DNS isolation test compares with the host before the session; Debian as second distro |
| #115 (W5) | `feat/win-w5-relay` | [#150](https://github.com/gallbotond/vpncell/pull/150) | relay `vpncell-native-wsl.exe` (`internal/wslrelay`), shipped in the `.deb`; job object; tests incl. `windows-relay` CI job and `relay-test.sh` |
| #116 (W6) | `feat/win-w6-setup` | [#151](https://github.com/gallbotond/vpncell/pull/151) | `vpncell windows-setup [--strict\|--remove]`, `vpncell env [--powershell]`; policy commands for HKLM; refusals |
| #117 (W7) | `feat/win-w7-firefox` | [#153](https://github.com/gallbotond/vpncell/pull/153) | `test/winbrowser`, `browser-test.sh`; extension: Windows grace/target (`0.0.0.0:1`), no failover to the browser proxy (all platforms), Linux test `TestBrowserNoFailoverToBrowserProxy`; Firefox + geckodriver on lab-win11 |
| #118 (W8) | `feat/win-w8-lifetime` | [#154](https://github.com/gallbotond/vpncell/pull/154) | `windows-setup --keep-alive`/`--no-keep-alive`, relay `--keep-alive` mode; lifetime measurements; `TestWinLifetime*`, `TestWinSystemdFdStoreAndScopes` |
| #119 (W9) | `feat/win-w9-nat` | [#155](https://github.com/gallbotond/vpncell/pull/155) | NAT mode supported (limits measured), NAT tests (`nat_windows_test.go`), capture filter for WSL's NAT subnet, `windows-setup` NAT note, CI job `wsl-nat` on `windows-latest` (`test/ci/wsl-nat.ps1`) |
| post-merge review of #153/#146 | `fix/win-extension-stale-socks` | [#157](https://github.com/gallbotond/vpncell/pull/157) | extension: on Windows, drop cached SOCKS credentials when the daemon goes away and count it up only after refetching (`onDaemonUp`); `refresh()` no longer marks the daemon up after the native host went away; `TestWinPortTakenAcrossRestart` loads pages during the reconnect; full `test/winbrowser` suite pass on lab-win11 (exit-IP skip: no IPv6 route) |
