---
status: in force
owner_decided: lessence may be up to 17% slower than v0.9.0 until the next release (2026-12-01)
open: whether the next release accepts it
evidence: scripts/gate.sh
---

# Slower than v0.9.0 by 16.25%, accepted until the next release

The per-commit gate measures CPU instructions on the distilled kubelet corpus
against the newest release tag and refuses past 2% (`GATE_PERF_RELEASE_MAX`).
On 2026-12-01 the committed code (19420c6) measured slower than v0.9.0 by
16.25%, gathered by the changes since that release, so every change under
`src/` was refused, whatever it cost on its own.

## Decided by the owner

1. The 16.25% is accepted until the next release: the gate's limit against
   v0.9.0 is 17% (2026-12-01). The per-commit limit of 1% against the
   previous commit is unchanged.
2. At the next release the owner decides again, on the measurement
   `make release-check` gives.

## How it is enforced

`scripts/gate.sh` uses 17% only while the newest tag is v0.9.0. A new tag
brings back the 2% budget without an edit.
