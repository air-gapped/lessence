---
status: in force
owner_decided: lessence may be up to 25% slower than v0.9.0 until the next release (2026-12-01, raised from 20% on 2026-12-03); being slower is never a goal
open: whether the next release accepts it
evidence: scripts/gate.sh
---

# Slower than v0.9.0, accepted until the next release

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

`scripts/gate.sh` uses 25% only while the newest tag is v0.9.0. A new tag
brings back the 2% budget without an edit.
