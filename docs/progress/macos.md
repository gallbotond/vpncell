# macOS progress

No macOS platform code yet. The design for profile isolation on Windows
and macOS is [#69](https://github.com/gallbotond/vpncell/issues/69);
packaging, services and signing are
[#70](https://github.com/gallbotond/vpncell/issues/70). Platform code starts
only after the approved design for #69 (PR #99) is merged; it was
merged on 2026-11-29.

**Current step (2026-11-29):** the user approved the design for #69 and
#70 (PR #99; DESIGN.md §17, decisions in §17.13;
DECISIONS.md "Supported platform"). The spike behind it is
`test/spikes/wgnetstack`.

Only the macOS track edits this file. Add one row per merged PR.

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
| [#124](https://github.com/gallbotond/vpncell/issues/124) Spike: vpncell inside a Linux VM on macOS (Lima / Virtualization.framework). Does not change the approved plan (§17.13 item 1). | `feat/mac-spike-linux-vm` | – | Not started. Blocked: needs a Mac or a runner that can run a VM (DESIGN.md §17.12) |

Temporary test line, never merge.
