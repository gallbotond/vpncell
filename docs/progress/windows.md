# Windows progress

On Windows, vpncell runs the Ubuntu package inside an Ubuntu 26.04 WSL2
distribution (DESIGN.md §17.4, layer plan
[#110](https://github.com/gallbotond/vpncell/issues/110), W1–W10 done). The
user documentation is the README's "Windows 11 (WSL2)" section. The native
fallback and macOS packaging are
[#70](https://github.com/gallbotond/vpncell/issues/70), not started.

**Current step (2026-12-16):** W10 (#120) is done. The README has a Windows
section (install, mirrored mode, the `.deb`, `windows-setup`, the elevated
policy line, keep-alive, `vpncell env --powershell`, uninstall, limits) and a
per-OS support matrix. The release candidate is package **`0.9.60`**, built
from commit `400b0e7` (`main` with #157 and #159; the README copy inside
it is a draft of this layer's README). It is tested on
`lab-win11` from a fresh rollback to `clean-setup`, through the README steps
only (`test/lab/win11/readme-run.sh`): **23 of 23 checks pass**, including a
confined shell, a Windows Firefox container through the profile
(`TestWinReadmeSetup`), the keep-alive and the uninstall. The release is
**not published**: that is the user's step (see "First release" below).

W10 results (2026-12-16, `lab-win11`, mirrored mode, WSL 3.0.5, Firefox
162.0.1):

- **README run, `0.9.60`, from `clean-setup`:** 23 pass, 0 fail. The test
  server is a local lab WireGuard server in the distro (the home network's
  IPv6 was down, so `free-vm`, which is IPv6-only, could not be used). The
  extension is installed as a temporary add-on, because release Firefox
  installs only a signed one and no signed `.xpi` of this version exists.
  WSL and Ubuntu 26.04 were already installed in `clean-setup`, so README
  step 1 was checked, not done.
- **The first README run, `0.9.59`, found a bug:** after the keep-alive had
  run, `windows-setup --remove` left `%LOCALAPPDATA%\vpncell` (with
  `keep-alive.log`) and exited 1. Fixed in #159; the `0.9.60` run passes it.
- **OpenConnect in the distro (§17.6.1):** all 26 `TestOpenConnect*`
  integration tests pass (`0.9.59`, mirrored mode, `VPNCELL_TEST_VM=0`,
  against the lab's ocserv 1.6.0 and openconnect's fake vendor servers).
  Not tested: a real vendor gateway, NAT mode.
- **IKEv2 on arm64:** not tested. There is no arm64 Windows host, and the
  `.deb` is amd64 only.
- **Windows Firefox suite (`test/winbrowser`), `0.9.60`:** 10 pass, 0 fail, 4 skip:
  `TestWinContainerExitIP` (no `free-vm`: IPv6 down, not a pass), the two
  NAT-mode tests (the VM is in mirrored mode), `TestWinReadmeSetup` (it runs
  only from `readme-run.sh`, where it passed).
- **Distro integration suite, `0.9.60`, `VPNCELL_TEST_VM=0`:** 79 pass, 8 fail, 22 skip. The 8 failures are the known
  `TestBrowser*` tests with Linux Firefox inside the distro (snap Firefox,
  no desktop portal; not supported, README "Limits on Windows"). Skips:
  NetworkManager ×4, IKEv2 and strongSwan ×10 (no XFRM), `free-vm` tests
  ×7 (`VPNCELL_TEST_VM=0`, IPv6 down), package lifecycle ×1.
- **Version clash:** another agent built a different `0.9.59` (worktree
  `oc7-popup-nm-import`, 7 minutes after this track's) and installed it on
  the dev host. This track's `0.9.59` ran only on `lab-win11`.

### First release (prepared, not published)

The release workflow is merged
([#141](https://github.com/gallbotond/vpncell/pull/141), with the review fix:
a hyphenated tag gives a `.deb` version with `~`). Pushing a tag `vX.Y.Z`
runs the tests, builds `vpncell_X.Y.Z_amd64.deb` and the unsigned `.xpi`
from the tagged commit, and creates a GitHub release with `SHA256SUMS`. It
does not sign. It has not run on GitHub yet (the first tag is its first
run). The only release so far is `v0.1.0` (2026-11-26).

The tested build is `0.9.60` from commit `400b0e7`. `main` has moved since
(for example #142, OpenConnect popup and NetworkManager import), and a tag
must point to a commit that has `release.yml`. So a release from `main` is
not the tested build. Also, a tag `v0.9.60` would make a second, different
package with the number `0.9.60`.

Files from the tested build, on the dev host, in this track's worktree
`../vpnns-w10/bin/release-0.9.60/`: `vpncell_0.9.60_amd64.deb`,
`vpncell-0.9.60-unsigned.xpi`, `SHA256SUMS`, `RELEASE-NOTES.md`.

Steps for the user:

1. **The extension's version.** It is still `0.1.0`
   (`extension/package.json`), which `v0.1.0` already signed on AMO. AMO
   signs a version only once. Choose a new number and merge the change.
2. **Choose the release commit and version.** Take the next free `0.9.N` at
   that time. Build it (`packaging/build-deb.sh 0.9.N`) and run
   `test/lab/win11/readme-run.sh bin/vpncell_0.9.N_amd64.deb` on `lab-win11`
   after a rollback to `clean-setup` (about 20 minutes, IPv6 not needed).
3. **Sign** the extension of that commit (`packaging/amo-sign.sh`, your AMO
   keys). Release Firefox on Windows installs only a signed extension.
4. **Tag and push:** `git tag v0.9.N <commit>` and
   `git push origin v0.9.N`. The workflow creates the release. Then add
   the signed `.xpi` with `gh release upload v0.9.N bin/signed/<file>.xpi`
   and, if you like, the prepared notes with
   `gh release edit v0.9.N --notes-file <notes>` (the workflow generates
   notes from the PR titles).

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
| #120 (W10, bug found by the README run) | `fix/win-remove-keepalive-log` | [#159](https://github.com/gallbotond/vpncell/pull/159) | `windows-setup --remove` also deletes `keep-alive.log`; before, it left `%LOCALAPPDATA%\vpncell` and exited 1 after a keep-alive had run |
| #120 (W10) | `docs/win-w10-readme` | [#160](https://github.com/gallbotond/vpncell/pull/160) | README Windows section and support matrix; `readme-run.sh` (23/23 on `0.9.60` from `clean-setup`), `TestWinReadmeSetup`; OpenConnect in WSL2 tested (26 pass); IKEv2 arm64 not tested; release `0.9.60` prepared, not published |
| #120 follow-up (release steps) | `docs/win-w10-release` | [#161](https://github.com/gallbotond/vpncell/pull/161) | "First release" rewritten for the merged release workflow (#141): bump the extension version, build and test the next `0.9.N` with `readme-run.sh`, sign, tag |
