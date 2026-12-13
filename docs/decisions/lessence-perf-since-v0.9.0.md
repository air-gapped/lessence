---
status: superseded
---

# Slower than v0.9.0, accepted until the next release

Superseded on 2026-12-13 by `lessence-perf-floor-v0.9.0.md`: the owner
retired the allowance (bead cos-azqf), and the gate now fails on any change
that leaves lessence slower than v0.9.0. Kept as the record of what was
decided on 2026-12-01 and 2026-12-03.

The per-commit gate measures CPU instructions on the distilled kubelet corpus
against the newest release tag and refuses past 2% (`GATE_PERF_RELEASE_MAX`).
On 2026-12-01 the committed code measured slower than v0.9.0 by 16.25% on one
copy of that corpus and by 17.40% on the copy the committed code is tested
with (the same code, two copies of the test log), gathered by the changes
since the release. Every change under `src/` was refused, whatever it cost on
its own.

## Decided by the owner

1. Up to 25% slower than v0.9.0 is accepted until the next release
   (2026-12-01 at 20%, raised to 25% on 2026-12-03 with 18.9% used). The
   room is for fixes that make the map truer or more useful, not a budget
   to spend: a change that costs speed without such a reason is still
   refused. The per-commit limit of 1% against the previous commit is
   unchanged.
2. At the next release the owner decides again, on the measurement
   `make release-check` gives.

## How it is enforced

`scripts/gate.sh` used 25% only while the newest tag was v0.9.0. A new tag
would have brought back the 2% budget without an edit.
