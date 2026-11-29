# Windows progress

No Windows platform code yet. The design for profile isolation on Windows
and macOS is [#69](https://github.com/gallbotond/vpncell/issues/69);
packaging, services and signing are
[#70](https://github.com/gallbotond/vpncell/issues/70). Platform code starts
only after the approved design for #69 (PR #99) is merged; it was
merged on 2026-11-29.

**Current step (2026-11-29):** the user approved the design for #69 and
#70 (PR #99; DESIGN.md §17, decisions in §17.13;
DECISIONS.md "Supported platform"). The spike behind it is
`test/spikes/wgnetstack`. The test host `lab-win11` (Windows 11 + WSL2
in mirrored mode, Proxmox VMID 134) is set up; AGENTS.md "Windows" has
its rules and test/lab/README.md "lab-win11" its details. The first
spike passed: kernel WireGuard handshake replies reach the distro in
mirrored mode (`test/spikes/wslwg`; DESIGN.md §17.4 item 6), so
mirrored mode comes first with kernel WireGuard. The WSL2 work is
planned as layers W1–W10 in [#110](https://github.com/gallbotond/vpncell/issues/110)
(#111–#120, created 2026-11-29). Next: W1 (#111), the baseline run of
the `.deb` and the integration suite inside the distro.

Found on `lab-win11` (WSL kernel 6.18.58.1, x64): `CONFIG_XFRM_INTERFACE`
is not set, so IKEv2 does not run in WSL2 (DESIGN.md §17.6.1). WireGuard
and tun load as modules; systemd runs.

Only the Windows track edits this file. Add one row per merged PR.

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| #70 (test hosts) | `feat/win-test-vm` | [#107](https://github.com/gallbotond/vpncell/pull/107) | `lab-win11` test VM; AGENTS.md Windows rules; helpers `test/lab/win11/` |
| §17.4 item 6 (first spike) | `feat/win-spike-mirrored-wg` | [#109](https://github.com/gallbotond/vpncell/pull/109) | kernel WireGuard in mirrored mode works; NAT mode has no IPv6 |
| #110 (layer plan) | `chore/win-issue-plan` | [#121](https://github.com/gallbotond/vpncell/pull/121) | issues #110–#120 linked from the progress files |
