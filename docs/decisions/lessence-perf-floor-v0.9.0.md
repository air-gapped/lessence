---
status: in force
owner_decided: no change may leave lessence slower than v0.9.0 on the gate's measurement (bead cos-azqf, 2026-12-13); this retires the 25% allowance of 2026-12-01/03
open: what the floor is after the next release (the gate goes back to 2% against the newest tag until the owner says otherwise); whether a truth fix (lessence-3115) may still pass this floor (the gate keeps that exception until the owner says otherwise)
evidence: scripts/gate.sh scripts/gate-measure.sh scripts/gate-selftest.sh
---

# Not slower than v0.9.0

Supersedes `lessence-perf-since-v0.9.0.md` (up to 25% slower than v0.9.0,
accepted until the next release).

## Decided by the owner

On 2026-12-13 (bead cos-azqf) the owner retired the 25% allowance. From now
on the gate fails when a change makes lessence slower than v0.9.0: CPU
instructions on distilled kubelet, single thread, one pinned core, the
default run, the measurement the gate already makes.

The allowance had done its job. The performance series that landed in
ab87f5a took distilled kubelet from 994,582,221 instructions (main before
the series, +19.7% over v0.9.0) to 793,955,853, against 830,801,069 for
v0.9.0 built from d29f354: 4.43% faster than v0.9.0, measured on a server by
the merger (merge report, 2026-12-13; numbers copied into the roadmap's
State 2026-12-13 paragraph). So main passes the floor on the day it is set.

The per-commit limit of 1% against the previous commit is unchanged.

## How it is enforced

`release_budget` in `scripts/gate-measure.sh` gives the default
`GATE_PERF_RELEASE_MAX`: 0.0 when the release the gate measures against is
v0.9.0, 2.0 for any other release. Two commits count as v0.9.0: the one the
tag `v0.9.0` points at, and the version bump before it (d29f354, "chore:
release 0.9.0"). A clone without tags gets the same floor with
`RELEASE_BASE=d29f354`; without it such a clone skips the release
measurement and says so. A newer tag brings
back the 2% budget against that tag without an edit; whether the floor
should then stay at v0.9.0 is open. `scripts/gate-selftest.sh` checks both
budgets and the commit.

Setting `GATE_PERF_RELEASE_MAX` by hand overrides the floor. Only the
owner may use it: the gate's message says so.
