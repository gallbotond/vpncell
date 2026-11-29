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
its rules and test/lab/README.md "lab-win11" its details. Next: the
first spike on it, kernel WireGuard handshake replies in mirrored mode
(DESIGN.md §17.4 item 6).

Found on `lab-win11` (WSL kernel 6.18.58.1, x64): `CONFIG_XFRM_INTERFACE`
is not set, so IKEv2 does not run in WSL2 (DESIGN.md §17.6.1). WireGuard
and tun load as modules; systemd runs.

Only the Windows track edits this file. Add one row per merged PR.

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| #70 (test hosts) | `feat/win-test-vm` | [#107](https://github.com/gallbotond/vpncell/pull/107) | `lab-win11` test VM; AGENTS.md Windows rules; helpers `test/lab/win11/` |
