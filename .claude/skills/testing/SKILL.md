---
name: testing
description: >-
  Testing patterns for lessence. Covers running tests, writing tests,
  fuzzing (cargo-fuzz), mutation testing (cargo-mutants), code coverage
  (cargo-llvm-cov), property-based testing (proptest), ReDoS security
  tests, flaky test diagnosis, and performance regression detection.
  Use when: "add tests", "run tests", "test coverage", "mutation testing",
  "fuzz", "flaky test", "ReDoS", "evil pattern", "scaling test", and before
  fixing a fold: "find folding failures", "over-fold", "plant-probe",
  "failing test first".
---

# Testing lessence

## Fold fixes: failing tests first

A fold fix starts from tests that fail on the build it changes, made from real
logs by code. The order, each step done before the next:

1. **Find.** `scripts/plant-probe.py` on the current build (about 5 minutes, all
   82 originals): it plants a changed copy of each pattern into the real log and
   reports the hidden plants by cause. `--judge` sends slots of many words to
   the decision model. Try a new or changed script on 2 logs first.
2. **Red.** `scripts/plant-cases.py RESULTS.json OUT.log` with `LESSENCE_BIN`
   set to a build of the current main, never the fix's build: a test that
   cannot fail proves nothing. A gate baseline in `target/gate/base-<sha>`
   whose `src/` and `Cargo.lock` equal HEAD's is such a build. A worker adds
   the blocks to `tests/fixtures/fold_regressions.log` as `##TODO <bead>`;
   value-hunt and fold-hunt (`--cases`) write blocks the same way.
3. **Fix.** The code changes until the blocks pass. A worker checks its own
   edits with `scripts/bounded.sh cargo check --all-targets` and the blocks
   with `scripts/bounded.sh cargo nextest run -E 'test(fold_regressions)'`
   before it reports, so compile errors never cost a round.
4. **Green.** `make ci` (`known_open_defects`) refuses a passing `##TODO`
   until it is promoted to `##CASE`; `make gate` checks that each new
   `##CASE` fails on the base build.
5. **Prove.** `scripts/plant-probe.py` again: the hidden count of the fixed
   cause falls. What stays hidden goes back to step 1.

Keep the measuring script unchanged between the before and after runs, or the
two counts measure different things.

## Running Tests

```bash
cargo test --lib              # Unit tests only (fast, <2s)
cargo nextest run             # Full suite on the test profile (what CI runs)
make ci                       # Full CI pipeline (fmt + clippy + doc + test + deny)
```

`make ci` runs automatically via `.githooks/pre-push` before every
push — blocks the push on failure. A PostToolUse hook in
`.claude/settings.json` also auto-runs `cargo fmt --all` after any
`.rs` Edit/Write from Claude Code, so fmt drift never accumulates
between commits during a Claude session. These two layers mean
CI rarely fails on lint or fmt unless someone explicitly bypasses
the hooks with `--no-verify`.

## Test Speed Rules

Tests must be fast. Slow tests break mutation testing, annoy developers,
and hide behind CI where no one watches them.

1. Never use absolute wall-clock assertions (`< 100ms`). Use scaling-ratio
   tests instead — measure at input size N and 4N, assert ratio < 8.0.
   This tests algorithmic complexity and is immune to CPU contention.
2. Skip expensive operations in debug builds via `cfg!(debug_assertions)`.
   Processing 70k lines through a debug binary takes 50s vs 2s in release.
   The compression ratio is identical — only speed differs.
3. Spawn the binary with `crate::common::lessence()` (it wraps
   `env!("CARGO_BIN_EXE_lessence")`), never `./target/release/lessence` or a
   bare `Command::new`. The hardcoded path breaks under cargo-mutants and
   ties tests to a build profile; a bare `Command` escapes the test
   environment the wrapper sets up.
4. Timing-sensitive tests run in a nextest serial group (`.config/nextest.toml`)
   with `max-threads = 1` to eliminate CPU contention flakes.

## Writing Tests

### Unit Tests (in src/)

Private functions need tests inside `#[cfg(test)] mod tests` in the same file.
Use the `make_line` / `make_group` helpers in `src/folder/tests.rs` to build synthetic
`PatternGroup` values for rollup and folding tests.

### Integration Tests (in tests/)

Spawn the binary through `tests/common` (every barrel declares
`mod common;`), which points its saved reports at `target/test-reports/`;
`crate::common::command(program)` does the same for a wrapper whose child
is lessence:

```rust
let output = crate::common::lessence()
    .args(["--no-stats", "--threads", "1"])
    .stdin(std::fs::File::open("tests/fixtures/nginx_sample.log").unwrap())
    .output()
    .expect("failed to run lessence");
```

Tests use a **barrel pattern**. `tests/` has 5 barrel files
(`unit.rs`, `integration.rs`, `contract.rs`, `security.rs`,
`misc.rs`), each of which imports submodules from its same-named
subdirectory via `mod foo;` declarations. Adding a new test means
dropping a `.rs` file into the right subdirectory and adding a
`mod your_test_name;` line to the barrel — not adding a new
`[[test]]` entry to `Cargo.toml`. A separate `[[test]]` entry
creates a separate test binary (one link step per file), which
is exactly the compile-time cost the barrel pattern exists to
avoid. See the comment on the `[[test]]` blocks in `Cargo.toml`.

### Folding Tests

Use 4+ similar lines to verify compression (min-collapse default is 3).
Assert on the presence of `"similar"` in output, not specific line counts.

### ReDoS / Security Tests (scaling-ratio pattern)

Test algorithmic complexity, not absolute speed:

```rust
fn assert_linear_scaling(label: &str, make_input: impl Fn(usize) -> String) {
    let small = make_input(1);
    let large = make_input(4);
    let iters = 2000;
    let time_small = measure(&small, iters);
    let time_large = measure(&large, iters);
    let ratio = time_large.as_nanos() as f64 / time_small.as_nanos().max(1) as f64;
    assert!(ratio < 8.0,
        "{label}: ratio {ratio:.1}x for 4x input (quadratic would be ~16.0)");
}
```

Linear (O(n)) → ratio ≈ 4.0. Quadratic (ReDoS) → ratio ≈ 16.0.
Threshold 8.0 gives 2x headroom for noise.

### Synthetic Log Generator

`tests/fixtures/log_generator.rs` generates deterministic kubelet-style logs
at configurable sizes. Use it to test scaling and speed. It is not
evidence about real logs: behaviour claims are checked on the distilled
corpora, and a missing corpus fails the test rather than passing it:

```rust
#[path = "../fixtures/log_generator.rs"]
mod log_generator;

let input = log_generator::generate_log(1000); // 98.5% compression
```

## Heavy Testing (Local Only)

These run outside CI. See `make help` for all targets.

```bash
make fuzz                     # Fuzz normalizer (nightly, 5 min default)
make fuzz FUZZ_WORKERS=8      # Parallel fuzzing on 8 cores
make fuzz-fold                # Fuzz full folding pipeline
make mutants                  # Mutation testing, unit tests via -C --lib (~12 min)
make mutants-full             # Mutation testing, full suite including integration (~38 min)
make coverage                 # HTML code coverage report
```

### Fuzzing (cargo-fuzz)

Requires nightly: `rustup toolchain install nightly && cargo install cargo-fuzz`.
Two fuzz targets in `fuzz/fuzz_targets/`: `fuzz_normalize` (pattern detectors)
and `fuzz_fold` (full pipeline). Corpus persists between runs.

### Mutation Testing (cargo-mutants)

`make mutants`, `make mutants-full` and `make release-check` all run
through `scripts/mutants.sh`, which sizes the run to the machine as it
is now: the memory budget is MemAvailable minus a 16 GiB reserve, set
as `MemoryHigh` (over it the kernel throttles, it does not kill) with
`MemoryMax` 2 GiB above; the job count is that budget divided by what
one busy worker took last run (`target/gate/mutants-mem`, anonymous
peak, plus a quarter; 4 GiB when there is no record), capped at cores
and 8. Overrides, on the `make` line or in the environment:

- `MUTANTS_RESERVE_GIB` (default `16`) — memory left for everything else
- `MUTANTS_MEM_MAX` — the budget itself, e.g. `20G`
- `MUTANTS_JOBS` — parallel mutant jobs
- `MUTANTS_TIMEOUT_MULT` (default `3`) — timeout multiplier (NOT
  an absolute seconds value; cargo-mutants times a baseline test
  run and uses `baseline × multiplier` as the per-mutant timeout)

Interpret results: "missed" means a mutant survived — either no test
covers that code path, or the test doesn't assert tightly enough.
With `-C --lib` (what `make mutants` uses), integration-only code
shows as missed — that's expected, use `make mutants-full` to
include it.

**Structurally equivalent mutants** — mutations that can't change
observable behavior because of an earlier guard or redundant check
— live in `.cargo/mutants.toml` under `exclude_re`, each with its proof
in a comment. An entry names the mutant by description and function
(`... in <fn>$`) when that is unique in the function; otherwise it also
pins `file:line:col`, which fails safe (after a drift it matches nothing
and the mutant reappears as missed). Re-derive pins from
`cargo mutants --list --no-config` — never leave a bare `file.rs:NNN`
prefix, which after a drift silently excludes whatever real mutant
moved onto that line.

If cargo-mutants reports a "missed" mutant that one of those proofs
covers, re-pin the entry; don't try to kill it. Add an entry only for a
new equivalent, with its proof.

### A test that can fail

Each test asserts a specific value that changes when the code under it is
mutated; a test that only shows "no panic" passes for every mutation.

- `||` / `&&` chains: one test per condition, with the other conditions false.
- `>` vs `>=`: test at the exact boundary value and at one beside it.
- A function that prints: move its logic into a pure helper and test the helper.
- A bead citing old missed-mutant counts: confirm them with a fresh run before
  writing tests.
- Mutation runs go through `scripts/mutants.sh` only, never `--in-place` (one
  mutant at a time, 65+ minutes) and never a fixed job count (a fixed `-j 8`
  once ran the machine out of memory).
- `.cargo/mutants.toml` uses `test_tool = "nextest"`; whether nextest is faster
  for mutants is unmeasured.

### Code Coverage (cargo-llvm-cov)

```bash
make coverage    # HTML report at target/llvm-cov/html/index.html
```

Uses `--no-fail-fast` so timing test failures under instrumentation
don't block the report.

## Test Organization

```
tests/
  unit.rs              # Barrel — pulls in unit/ submodules
  unit/                # Pattern detector unit tests
  integration.rs       # Barrel — pulls in integration/ submodules
  integration/         # CLI and end-to-end tests
  contract.rs          # Barrel — pulls in contract/ submodules
  contract/            # API contract tests
  security.rs          # Barrel — pulls in security/ submodules
  security/            # ReDoS scaling + evil-pattern tests
  misc.rs              # Barrel — pulls in misc/ submodules
  misc/                # Perf/property/snapshot/PII/limits/email tests
  common/mod.rs        # Shared test helpers (imported by barrels)
  fixtures/            # Test data + log_generator.rs
  property/            # Proptest regressions (auto-generated; do not commit)
  snapshot/snapshots/  # Insta snapshot files (committed, reviewed via `insta review`)
.config/nextest.toml   # Serial group + retries for timing tests
.cargo/mutants.toml    # Mutants config + exclude_re for equivalents
```

## Nextest Configuration

`.config/nextest.toml` defines a `serial-timing` test group that runs
timing-sensitive tests with `max-threads = 1`. Filter pattern:

```
test(redos) | test(scales_linearly) | test(performance) | test(timeout)
| test(allocation_consistency) | test(backward_compatibility)
| test(unix_timestamp_penalty)
```

This eliminates flakes from CPU contention in parallel test runs.

Tests in that group also retry up to 2 times with exponential backoff
(500ms → 5s max). Rationale: noise-induced flakes on a busy machine
pass on retry; genuine regressions (e.g. quadratic scaling) fail all
three attempts. If a test is intermittently failing but always passing
on retry, that's noise — leave it. If it fails all three runs, investigate.

The `slow` profile (wall-clock tests) is excluded from `cargo nextest run`
by `default-filter`; run it with `cargo nextest run --release --profile
slow`; `make release-check` does.
