---
status: in force
---

# The saved report is opt-in

A default run saves no file. It prints the same map as before, read back
from a temporary file in the system temp directory that is removed before
the run exits, and its `map:` and `report:` lines say
`no report saved; --report DIR keeps one` instead of a path. `--report DIR`
keeps the report under DIR, names it and adds the jq recipes; `--report-dir`
stays as an alias of it. `LESSENCE_REPORT_DIR` and the
`$XDG_STATE_HOME/lessence/reports` default are gone. `--no-report` is still
accepted and still streams the folded text for live sources.

Why: a report file nobody asked for fills HOME, one run directory per run,
and nothing prunes it. And an isolated agent HOME on tmpfs broke the default
run, because the report refused memory-backed storage it had not been told
to accept.

Correction, 2026-12-13 (owner agent): "still streams the folded text for
live sources" was never true. `--no-report` prints the folded text, but
only after the input ends, like every other mode; a `tail -f` pipe prints
nothing. The decision above stands; only that description was wrong. The
help, README and skill now recommend a finite snapshot, and
`no_report_guidance_explains_when_folded_output_appears` in
`tests/doc_contract.rs` checks that they do. A live mode is not decided.

Evidence: bead lessence-q9k0; tests
`a_default_run_saves_no_report_and_its_map_names_no_path` and
`a_default_run_works_with_home_and_the_temp_dir_on_tmpfs_or_unwritable` in
`tests/integration/test_report.rs`.
