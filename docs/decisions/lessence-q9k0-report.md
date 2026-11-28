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

Evidence: bead lessence-q9k0; tests
`a_default_run_saves_no_report_and_its_map_names_no_path` and
`a_default_run_works_with_home_and_the_temp_dir_on_tmpfs_or_unwritable` in
`tests/integration/test_report.rs`.
