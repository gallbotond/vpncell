# Windows progress

No Windows platform code yet. The design for profile isolation on Windows
and macOS is [#69](https://github.com/gallbotond/vpncell/issues/69);
packaging, services and signing are
[#70](https://github.com/gallbotond/vpncell/issues/70). Platform code starts
only after the approved design for #69 (PR #99) is merged; it was
merged on 2026-11-29.

**Current step (2026-12-06):** W1 (#111) is done: the unchanged `0.9.29`
`.deb` runs inside the `Ubuntu-26.04` distro on `lab-win11` in mirrored
mode, and `test/lab/win11/itest.sh` runs the integration suite there.
Result: 53 pass, 13 fail, 1 skip (package lifecycle, by design). Kernel
WireGuard and OpenVPN profiles against `free-vm` come up through `vpncell
up`, confined shells reach `free-vm`'s whoami, and SOCKS works. Each
failure has a layer (table below). Next: W2 (#112), WSL detection and
daemon behaviour.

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
