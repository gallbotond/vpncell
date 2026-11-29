# Windows progress

No Windows platform code yet. The design for profile isolation on Windows
and macOS is [#69](https://github.com/gallbotond/vpncell/issues/69);
packaging, services and signing are
[#70](https://github.com/gallbotond/vpncell/issues/70). Platform code starts
only after the approved design for #69 (PR #99) is merged.

**Current step (2026-11-29):** the user approved the design for #69 and
#70 (DESIGN.md §17, decisions in §17.13; DECISIONS.md "Supported
platform"). PR #99 is not merged yet; platform code starts once it is.
The spike behind it is `test/spikes/wgnetstack`.

Only the Windows track edits this file. Add one row per merged PR.

| Issue(s) / PR | Branch | PR | State |
|---|---|---|---|
