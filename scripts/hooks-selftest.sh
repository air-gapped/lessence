#!/usr/bin/env bash
# Checks that the edit and stop guards deny and allow what they should.
# Part of `make ci`.
#
#   scripts/hooks-selftest.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# The scratch repositories below are the selftest's own. Run from a pre-push hook in a
# worktree, the inherited GIT_DIR made "git -C <scratch> init" re-initialise the real
# repository and set core.bare=true in its shared config (2026-12-07). So no git setting
# of the caller reaches them, as in gate-selftest.sh, HOME and every mktemp go to one
# scratch directory removed at exit, and the run fails if the real config changed.
real_config="$(git rev-parse --path-format=absolute --git-common-dir)/config"
real_config_before=$(cat "$real_config")
# shellcheck disable=SC2046
unset $(git rev-parse --local-env-vars 2>/dev/null)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
scratch=$(mktemp -d)
export TMPDIR="$scratch" HOME="$scratch"
finish() {
    local rc=$?
    rm -rf "$scratch"
    if [ "$(cat "$real_config")" != "$real_config_before" ]; then
        echo "hooks selftest: FAIL the real repository's config changed during the run:" >&2
        diff <(printf '%s\n' "$real_config_before") "$real_config" >&2 || true
        exit 1
    fi
    exit "$rc"
}
trap finish EXIT
cases=0

edit_case() { # name expect(deny|allow) json
    local out
    out=$(printf '%s' "$3" | .claude/hooks/edit-guard.sh)
    cases=$((cases + 1))
    if [ "$2" = deny ] && ! printf '%s' "$out" | grep -q '"permissionDecision": *"deny"'; then
        echo "hooks selftest: FAIL edit-guard should deny: $1" >&2; exit 1
    fi
    if [ "$2" = allow ] && [ -n "$out" ]; then
        echo "hooks selftest: FAIL edit-guard should allow: $1" >&2; exit 1
    fi
}

stop_case() { # name expect(block|allow) json
    local out
    out=$(printf '%s' "$3" | .claude/hooks/stop-guard.sh)
    cases=$((cases + 1))
    if [ "$2" = block ] && ! printf '%s' "$out" | grep -q '"decision": *"block"'; then
        echo "hooks selftest: FAIL stop-guard should block: $1" >&2; exit 1
    fi
    if [ "$2" = allow ] && [ -n "$out" ]; then
        echo "hooks selftest: FAIL stop-guard should allow: $1" >&2; exit 1
    fi
}

edit_json() { jq -nc --arg f "$1" --arg a "${2:-}" '{tool_name: "Edit", tool_input: {file_path: $f}} + (if $a == "" then {} else {agent_id: $a, agent_type: "general-purpose"} end)'; }

for f in "$ROOT/src/x.rs" "$ROOT/tests/y.rs" src/x.rs tests/y.rs; do
    edit_case "main $f" deny "$(edit_json "$f")"
    edit_case "worker $f" allow "$(edit_json "$f" a1)"
done
edit_case "main README.md" allow "$(edit_json "$ROOT/README.md")"
edit_case "main scripts/a.sh" allow "$(edit_json scripts/a.sh)"
edit_case "main outside repo" allow "$(edit_json /tmp/src/x.rs)"

stop_json() { jq -nc --arg m "$1" --argjson extra "${2:-{\}}" '{last_assistant_message: $m} + $extra'; }

announce="Done with the first half, pushed as abc. Next I go on with the type changes."
stop_case "next I go on" block "$(stop_json "$announce")"
stop_case "I'll now run" block "$(stop_json "I'll now run the gate.")"
stop_case "quoted announcement" allow "$(stop_json $'I kept ending turns on "next I will fix it" and you asked for a check.\n\nNothing needed from you.')"
stop_case "backticked announcement" allow "$(stop_json $'The guard matches `I will now run` in a final message.\n\nNothing needed from you.')"
stop_case "quote then real announcement" block "$(stop_json 'You said "stop". Next I go on with the types.')"
stop_case "finished" allow "$(stop_json $'All four are fixed and pushed.\n\nNothing needed from you.')"
stop_case "action line" allow "$(stop_json $'The tag is ready.\n\n**Action for you:** say go and the release starts.')"
stop_case "no closing line" block "$(stop_json "All four are fixed and pushed.")"
stop_case "open work, nothing needed" block "$(stop_json $'Item 8 is done. Items 1 and 3 are still open.\n\nNothing needed from you.')"
stop_case "open work with a reason" allow "$(stop_json $'Two beads are still open.\nNot doing now: you asked only for the list.\n\nNothing needed from you.')"
stop_case "offer, nothing needed" block "$(stop_json $'I would delete those seven; say the word and I will do it.\n\nNothing needed from you.')"
stop_case "stop_hook_active" allow "$(stop_json "$announce" '{"stop_hook_active":true}')"
stop_case "background task" allow "$(stop_json "$announce" '{"background_tasks":[{"id":"x"}]}')"

# pgrep is stubbed to report a build in progress, so a command the guard
# wrongly takes for a build is refused whatever runs on this machine.
busy_dir=$(mktemp -d)
printf '#!/bin/sh\necho "4242 cargo build"\n' > "$busy_dir/pgrep"; chmod +x "$busy_dir/pgrep"
build_case() { # name expect(deny|allow) command
    local out
    out=$(jq -nc --arg c "$3" '{tool_input: {command: $c}}' | PATH="$busy_dir:$PATH" .claude/hooks/build-guard.sh)
    cases=$((cases + 1))
    if [ "$2" = deny ] && ! printf '%s' "$out" | grep -q 'hides its progress'; then
        echo "hooks selftest: FAIL build-guard should refuse: $1" >&2; exit 1
    fi
    if [ "$2" = allow ] && [ -n "$out" ]; then
        echo "hooks selftest: FAIL build-guard should allow: $1" >&2; exit 1
    fi
}
build_case "release-check through tail" deny "make release-check 2>&1 | tail -60"
build_case "mutants script through head" deny "scripts/mutants.sh -f src/x.rs | head -5"
build_case "a listing through tail" allow "ls scripts | tail -3"
build_case "long run with an env prefix through tail" deny "RELEASE_BASE=v1 make release-check 2>&1 | tail -5"
build_case "long run named in text, then head elsewhere" allow $'echo "run make release-check at handoff"\nls scripts | head -3'

# Every build entry point meets the resource checks. The memory floor is
# set out of reach and pgrep stubbed to find nothing, so the refusal is the
# memory one whatever runs on this machine.
probe_dir=$(mktemp -d)
printf '#!/bin/sh\nexit 1\n' > "$probe_dir/pgrep"; chmod +x "$probe_dir/pgrep"
heavy_case() { # name expect(deny|allow) command
    local out
    out=$(jq -nc --arg c "$3" '{tool_input: {command: $c}}' | PATH="$probe_dir:$PATH" LESSENCE_BUILD_MIN_AVAILABLE_GB=1000000 .claude/hooks/build-guard.sh)
    cases=$((cases + 1))
    if [ "$2" = deny ] && ! printf '%s' "$out" | grep -q 'of memory is available'; then
        echo "hooks selftest: FAIL build-guard should check resources for: $1" >&2; exit 1
    fi
    if [ "$2" = allow ] && [ -n "$out" ]; then
        echo "hooks selftest: FAIL build-guard should allow: $1" >&2; exit 1
    fi
}
heavy_case "make build" deny "make build"
heavy_case "make mutants" deny "make mutants"
heavy_case "make mutants-full" deny "make mutants-full"
heavy_case "mutants script" deny "scripts/mutants.sh -f src/x.rs"
heavy_case "dot-slash gate script" deny "./scripts/gate.sh"
heavy_case "dot-slash release-check script" deny "./scripts/release-check.sh"
heavy_case "cargo build" deny "cargo build --release"
heavy_case "a listing" allow "ls scripts"
heavy_case "after cd and &&" deny "cd /x && make gate"
heavy_case "with an env prefix" deny "GATE_BLESS_SIZE=1 make gate"
heavy_case "in a subshell" deny "(make ci)"
heavy_case "after a newline" deny $'git status\ncargo test --lib'
heavy_case "a script named in a quoted description" allow 'br create "gate fix" --description "run scripts/gate.sh, then make gate again"'
heavy_case "scripts named as arguments" allow "ocr scan scripts/gate.sh scripts/release-check.sh"
heavy_case "a build named in single quotes" allow "git commit -m 'make ci passes'"
rm -rf "$probe_dir" "$busy_dir"

# A worker builds only through scripts/bounded.sh; the main session is unchanged.
free_dir=$(mktemp -d)
printf '#!/bin/sh\nexit 1\n' > "$free_dir/pgrep"; chmod +x "$free_dir/pgrep"
worker_case() { # name expect(deny|allow) command
    local out
    out=$(jq -nc --arg c "$3" '{agent_id: "w1", tool_input: {command: $c}}' | PATH="$free_dir:$PATH" LESSENCE_BUILD_MIN_AVAILABLE_GB=0 .claude/hooks/build-guard.sh)
    cases=$((cases + 1))
    if [ "$2" = deny ] && [ -z "$out" ]; then echo "hooks selftest: FAIL build-guard should refuse the worker: $1" >&2; exit 1; fi
    if [ "$2" = allow ] && [ -n "$out" ]; then echo "hooks selftest: FAIL build-guard should allow the worker: $1" >&2; exit 1; fi
}
worker_case "bare cargo check" deny "cargo check --all-targets"
worker_case "bounded cargo check" allow "scripts/bounded.sh cargo check --all-targets"
worker_case "bounded nextest with a memory prefix" allow "BOUND_MEM=8G scripts/bounded.sh cargo nextest run -E 'test(fold)'"
worker_case "bounded gate" deny "scripts/bounded.sh make gate"
worker_case "a worker reading files" allow "grep -n fold src/folder/mod.rs"
main_out=$(jq -nc '{tool_input: {command: "cargo check"}}' | PATH="$free_dir:$PATH" LESSENCE_BUILD_MIN_AVAILABLE_GB=0 .claude/hooks/build-guard.sh)
cases=$((cases + 1))
[ -z "$main_out" ] || { echo "hooks selftest: FAIL build-guard should allow the main session a bare cargo check" >&2; exit 1; }
rm -rf "$free_dir"

review_guard_case() { # name expect(deny|allow) json
    local out
    out=$(printf '%s' "$3" | .claude/hooks/build-guard.sh)
    cases=$((cases + 1))
    if [ "$2" = deny ] && ! printf '%s' "$out" | grep -q 'does not record its own review'; then
        echo "hooks selftest: FAIL build-guard should refuse: $1" >&2; exit 1
    fi
    if [ "$2" = allow ] && [ -n "$out" ]; then
        echo "hooks selftest: FAIL build-guard should allow: $1" >&2; exit 1
    fi
}
review_guard_case "main session records a review" deny '{"tool_input":{"command":"scripts/record-review.sh pass ok"}}'
review_guard_case "main session mentions the script" allow '{"tool_input":{"command":"git commit -m \"the reviewer runs `scripts/record-review.sh` itself\""}}'
review_guard_case "reviewer records a review" allow '{"agent_id":"a1","agent_type":"fold-reviewer","tool_input":{"command":"scripts/record-review.sh pass ok"}}'

review_dir=$(mktemp -d)
review_case() { # name expect(pass|fail) gate-json review-json-or-empty
    printf '%s' "$3" > "$review_dir/gate.json"
    [ ! -e "$review_dir/review.json" ] || mv "$review_dir/review.json" "$review_dir/previous.json"
    [ -z "$4" ] || printf '%s' "$4" > "$review_dir/review.json"
    cases=$((cases + 1))
    if scripts/check-fold-review.sh "$review_dir/gate.json" "$review_dir/review.json" >/dev/null 2>&1; then got=pass; else got=fail; fi
    if [ "$got" != "$2" ]; then
        echo "hooks selftest: FAIL fold review should $2: $1" >&2; exit 1
    fi
}
quiet='{"staged_diff_sha256":"aa","golden":[{"corpus":"k","added":[],"removed":[],"recounted":[]}]}'
moved='{"staged_diff_sha256":"aa","golden":[{"corpus":"k","added":["x"],"removed":[],"recounted":[]}]}'
review_case "no golden changed" pass "$quiet" ""
review_case "golden changed, no review" fail "$moved" ""
review_case "golden changed, review passes" pass "$moved" '{"staged_diff_sha256":"aa","verdict":"pass","summary":"k ok"}'
review_case "review for another change" fail "$moved" '{"staged_diff_sha256":"bb","verdict":"pass","summary":"k ok"}'
review_case "reviewer found a defect" fail "$moved" '{"staged_diff_sha256":"aa","verdict":"fail","summary":"k: a folds with b"}'

# A truth fix passes the speed limits only when all three conditions hold
# (scripts/gate-truth-fix.sh conditions, called by scripts/gate.sh).
truth_case() { # name expect(pass|fail) new_failing_on_base review-json bead-json
    printf '%s' "$4" > "$review_dir/tf-review.json"
    printf '%s' "$5" > "$review_dir/tf-bead.json"
    cases=$((cases + 1))
    if scripts/gate-truth-fix.sh conditions lessence-t1 "$3" aa "$review_dir/tf-review.json" "$review_dir/tf-bead.json" >/dev/null 2>&1; then got=pass; else got=fail; fi
    if [ "$got" != "$2" ]; then
        echo "hooks selftest: FAIL truth fix should $2: $1" >&2; exit 1
    fi
}
tf_pass='{"staged_diff_sha256":"aa","verdict":"pass","summary":"k ok"}'
tf_bead='[{"id":"lessence-t1","description":"Splits two events.","comments":[{"text":"False line: [42] x <VARIES> done"}]}]'
truth_case "all three hold" pass 1 "$tf_pass" "$tf_bead"
truth_case "marker in the description" pass 2 "$tf_pass" '{"id":"lessence-t1","description":"a\nfalse LINE: [3] y"}'
truth_case "no new case fails on HEAD" fail 0 "$tf_pass" "$tf_bead"
truth_case "review for another change" fail 1 '{"staged_diff_sha256":"bb","verdict":"pass","summary":"k ok"}' "$tf_bead"
truth_case "review found a defect" fail 1 '{"staged_diff_sha256":"aa","verdict":"fail","summary":"k: a with b"}' "$tf_bead"
truth_case "bead names no false line" fail 1 "$tf_pass" '[{"id":"lessence-t1","description":"False line:","comments":[]}]'
truth_case "another bead" fail 1 "$tf_pass" '[{"id":"lessence-t2","description":"False line: [42] x"}]'

# The commit message of an applied truth fix states its cost
# (scripts/gate-truth-fix.sh message, called by the commit-msg hook).
truth_msg_case() { # name expect(pass|fail) gate-json message
    printf '%s' "$3" > "$review_dir/tf-gate.json"
    printf '%s\n' "$4" > "$review_dir/tf-msg"
    cases=$((cases + 1))
    if scripts/gate-truth-fix.sh message "$review_dir/tf-msg" "$review_dir/tf-gate.json" aa >/dev/null 2>&1; then got=pass; else got=fail; fi
    if [ "$got" != "$2" ]; then
        echo "hooks selftest: FAIL truth-fix message should $2: $1" >&2; exit 1
    fi
}
tf_applied='{"staged_diff_sha256":"aa","truth_fix":{"bead":"lessence-t1","slower_by_pct":1.40,"applied":true}}'
truth_msg_case "applied, cost stated" pass "$tf_applied" $'fix: split x from y\n\nslower by 1.40%, as a truth fix.'
truth_msg_case "applied, no cost" fail "$tf_applied" $'fix: split x from y\n\nA truth fix.'
truth_msg_case "applied for another change" pass '{"staged_diff_sha256":"bb","truth_fix":{"applied":true}}' "fix: y"
truth_msg_case "not declared" pass '{"staged_diff_sha256":"aa","truth_fix":null}' "fix: y"

# check-public-text.sh in a scratch repository with its own lists.
# PUBLIC_TEXT_SCRIPT and GITLEAKS_CONFIG select the files under test.
public_text_script="${PUBLIC_TEXT_SCRIPT:-$ROOT/scripts/check-public-text.sh}"
pt_dir=$(mktemp -d)
pt_git() { git -C "$pt_dir" -c core.hooksPath=/dev/null -c commit.gpgsign=false -c user.name=t -c user.email=t@example.invalid "$@"; }
pt_git init -q -b main
mkdir -p "$pt_dir/scripts"
cp "$public_text_script" "$pt_dir/scripts/check-public-text.sh"
cp "$ROOT/scripts/outgoing-commits.sh" "$pt_dir/scripts/outgoing-commits.sh"
cp "$ROOT/scripts/private-strings.py" "$ROOT/scripts/script_limits.py" "$ROOT/scripts/beads-added-text.py" "$pt_dir/scripts/"
export SCRUB_FORBID="$pt_dir/.words"
printf 'oakhost' > "$pt_dir/.words"
printf 'placeholder-name-q7\n' > "$pt_dir/.private-names"
printf 'listed-host-q7\n' > "$pt_dir/.blocklist"
printf '/.private-names\n/.blocklist\n/.private-values\n/.words*\n/scripts/\n' > "$pt_dir/.git/info/exclude"
echo base > "$pt_dir/base.txt"; pt_git add base.txt; pt_git commit -qm base
public_text_case() { # name expect(pass|fail) args...
    local name="$1" expect="$2" got; shift 2
    cases=$((cases + 1))
    if (cd "$pt_dir" && scripts/check-public-text.sh "$@" < "${pt_stdin:-/dev/null}") >/dev/null 2>&1; then got=pass; else got=fail; fi
    if [ "$got" != "$expect" ]; then
        echo "hooks selftest: FAIL check-public-text should $expect: $name" >&2; exit 1
    fi
}

printf '++ placeholder-name-q7\n' > "$pt_dir/plus.rs"; pt_git add plus.rs
public_text_case "an added line that starts with ++ is read" fail --staged
pt_git rm -q --cached plus.rs; rm "$pt_dir/plus.rs"

ln -s base.txt "$pt_dir/link.md"; pt_git add link.md; pt_git commit -qm link
rm "$pt_dir/link.md"; printf 'placeholder-name-q7\n' > "$pt_dir/link.md"; pt_git add link.md
public_text_case "a symlink replaced by a file is read" fail --staged
pt_git reset -q --hard

printf 'listed-host-q7\n' > "$pt_dir/old.txt"; pt_git add old.txt
OWNER_APPROVED_PUBLIC_SECURITY_TEXT=1 pt_git commit -qm old
echo more >> "$pt_dir/old.txt"; pt_git add old.txt
public_text_case "a staged file's whole content is read against .blocklist" fail --staged
pt_git reset -q --hard; pt_git rm -q old.txt; pt_git commit -qm drop

{ printf 'listed-host-q7\n'; head -c 300000 /dev/zero | tr '\0' 'x'; printf '\n'; } > "$pt_dir/big.txt"
pt_git add big.txt; OWNER_APPROVED_PUBLIC_SECURITY_TEXT=1 pt_git commit -qm big
echo more >> "$pt_dir/big.txt"; pt_git add big.txt
public_text_case "a match at the start of a large staged file is found" fail --staged
pt_git reset -q --hard; pt_git rm -q big.txt; pt_git commit -qm dropbig

printf 'placeholder-name-q7\n' > "$pt_dir/locked.txt"; pt_git add locked.txt
chmod 000 "$pt_dir/.private-names"
public_text_case "an unreadable list refuses" fail --staged
chmod 644 "$pt_dir/.private-names"
pt_git rm -q --cached locked.txt; rm "$pt_dir/locked.txt"

printf 'a note\n# placeholder-name-q7\n' > "$pt_dir/msg"
public_text_case "a # line of a message is read" fail --message "$pt_dir/msg"
printf 'a note\n# ------------------------ >8 ------------------------\n+placeholder-name-q7\n' > "$pt_dir/msg2"
public_text_case "what follows the scissors line is not read" pass --message "$pt_dir/msg2"
pt_git commit -q --allow-empty --cleanup=verbatim -F "$pt_dir/msg"
public_text_case "a # line of a committed message is read" fail --commit HEAD
pt_git reset -q --hard HEAD~1

echo plain > "$pt_dir/own.txt"; pt_git add own.txt
mv "$pt_dir/.words" "$pt_dir/.words-away"
public_text_case "without the word list nothing is committed" fail --staged
cases=$((cases + 1))
said=$(cd "$pt_dir" && scripts/check-public-text.sh --staged 2>&1) || true
case "$said" in
    *"STOPPED. The word list is missing"*) ;;
    *) echo "hooks selftest: FAIL check-public-text should say that the word list is missing" >&2; exit 1 ;;
esac
pt_git config lessence.noWordList true
public_text_case "a machine that declared it has no private words can commit" pass --staged
pt_git config --unset lessence.noWordList
mv "$pt_dir/.words-away" "$pt_dir/.words"
printf '192.168.1.77\n' > "$pt_dir/.private-values"
own_case() { # line expect
    printf '%s\n' "$1" > "$pt_dir/own.txt"; pt_git add own.txt
    public_text_case "own strings: $1" "$2" --staged
}
own_case "peer oakhost up" fail
own_case "peer oakhosts up" fail
own_case "peer ash up" pass
own_case "dial 10.""9.8.7:443" fail
own_case "dial 172.""20.3.4" fail
own_case "dial 192.168.1.77" fail
own_case "dial 192.168.1.78 or 10.0.0.12" pass
own_case "dial 192.0.2.17, 198.51.100.4, 203.0.113.9 or 2001:db8::7" pass
own_case "version 10.""9.8.7.6 and 8.8.8.8" pass
own_case "mac 3c:7c:3f"":1e:0a:42 seen" fail
own_case "mac 3C-7C-3F""-1E-0A-42 seen" fail
own_case "mac 3c7c.3f1e"".0a42 seen" fail
own_case "mac 00:00:5e:00:53:1f seen" pass
own_case "3c:7c:3f"":1e:0a:42: Host unreachable" fail
own_case "from mac:3c:7c:3f"":1e:0a:42" fail
own_case "MAC=00:00:5e:00:53:01:3c:7c:3f"":1e:0a:43:08:00" fail
own_case "MAC=00:00:5e:00:53:01:00:00:5e:00:53:02:08:00" pass
own_case "key 3c:7c:3f"":1e:0a:42:9d:11:5b:c0" pass
own_case "span 12:34:56 to 12:35:01" pass
printf 'ash\n' > "$pt_dir/own.txt"; pt_git add own.txt
for private in "dial 10.""9.8.7" "mac 3c:7c:3f"":1e:0a:42" "peer oakhost"; do
    printf '%s\n' "$private" > "$pt_dir/msg3"
    public_text_case "in a message: $private" fail --message "$pt_dir/msg3"
    printf '%s\n' "$private" > "$pt_dir/own.txt"; pt_git add own.txt; pt_git commit -qm own
    public_text_case "at the push: $private" fail --commit HEAD
    printf 'peer ash\n' > "$pt_dir/own.txt"; pt_git add own.txt
    public_text_case "a commit that takes it out: $private" pass --staged
    if [ "$private" != "peer oakhost" ]; then
        public_text_case "in CI, without a list: $private" fail --addresses HEAD~1 HEAD
    fi
    pt_git reset -q --hard HEAD~1
done
printf '203.0.113.7\n00:00:5e:00:53:07\n' > "$pt_dir/.private-values"
own_case "example 203.0.113.7 at 00:00:5e:00:53:07" pass
rm "$pt_dir/.private-values"
pt_git commit -q --allow-empty --author "me <me@oakhost.example>" -m elm
public_text_case "a word in the author's address" fail --commit HEAD
pt_git update-ref refs/remotes/origin/main HEAD
public_text_case "an author that origin/main already shows" pass --commit HEAD
pt_git update-ref -d refs/remotes/origin/main
pt_git reset -q --hard HEAD~1
pt_git config user.email me@oakhost.example
cases=$((cases + 1))
echo elm > "$pt_dir/own.txt"; pt_git add own.txt
if (cd "$pt_dir" && scripts/check-public-text.sh --staged) > /dev/null 2>&1; then
    echo "hooks selftest: FAIL a word in the committer's address should fail at the commit" >&2; exit 1
fi
pt_git config --unset user.email
own_case "peer OAKHOST up" fail
own_case "at fd12"":3456:789a::1" fail
own_case "listen fd12""::1" fail
own_case "at fe80::3e7c:3f""ff:fe1e:a42" fail
own_case "at fe80::1 or 2001:db8:0:1::5" pass
own_case $'peer oak\e[31mhost up' fail
printf 'peer oakhost up\n' | iconv -t UTF-16 > "$pt_dir/own.txt"; pt_git add own.txt
public_text_case "a word in UTF-16 text" fail --staged
printf 'peer oakhost\0up\n' > "$pt_dir/own.txt"; pt_git add own.txt; pt_git commit -qm binary
public_text_case "a word in a binary file at the push" fail --commit HEAD
pt_git reset -q --hard HEAD~1
echo x > "$pt_dir/oakhost.txt"; pt_git add oakhost.txt
public_text_case "a word in a file name" fail --staged
pt_git commit -qm name
public_text_case "a word in a file name at the push" fail --commit HEAD
pt_git reset -q --hard HEAD~1; echo x > "$pt_dir/oakhost.txt"; pt_git add oakhost.txt
pt_git rm -q --cached oakhost.txt; rm "$pt_dir/oakhost.txt"
printf 'oakhöst' > "$pt_dir/.words"; echo x > "$pt_dir/oakhöst.txt"; pt_git add "oakhöst.txt"
public_text_case "a word with other letters in a file name" fail --staged
pt_git rm -q --cached "oakhöst.txt"; rm "$pt_dir/oakhöst.txt"
printf 'peer ash\n' > "$pt_dir/own.txt"; pt_git add own.txt
printf 'oakhost\nelmhost\n' > "$pt_dir/.words"
public_text_case "a word list that would match nothing" fail --staged
printf 'oakhost' > "$pt_dir/.words"
printf 'peer oakhost\n' > "$pt_dir/own.txt"; pt_git add own.txt
pt_git config color.ui always
public_text_case "with colours always on, at the commit" fail --staged
pt_git commit -qm own
public_text_case "with colours always on, at the push" fail --commit HEAD
pt_git config --unset color.ui
pt_git reset -q --hard HEAD~1
push_case() { # name expect ref sha remote-sha
    printf '%s %s refs/heads/x %s\n' "$3" "$4" "$5" > "$pt_dir/push2"
    pt_stdin="$pt_dir/push2" public_text_case "$1" "$2" --outgoing public
}
pt_head=$(pt_git rev-parse HEAD)
push_case "nothing new" pass refs/heads/x "$pt_head" "$pt_head"
push_case "a remote tip this clone does not have" fail refs/heads/x "$pt_head" 1234567812345678123456781234567812345678
push_case "a word in a branch name" fail refs/heads/oakhost "$pt_head" "$pt_head"
pt_git tag -a t1 -m "seen on oakhost"
push_case "a word in a tag message" fail refs/tags/t1 "$(pt_git rev-parse t1)" "$pt_head"
pt_git -c advice.nestedTag=false tag -a t2 -m elm t1
push_case "a word in a tag of a tag" fail refs/tags/t2 "$(pt_git rev-parse t2)" "$pt_head"
pt_git tag -d t1 t2 > /dev/null
printf '(delete) %040d refs/heads/oakhost %s\n' 0 "$pt_head" > "$pt_dir/push2"
pt_stdin="$pt_dir/push2" public_text_case "taking away a branch with a word in its name" pass --outgoing public
public_text_case "a commit that does not exist" fail --commit 1234567812345678123456781234567812345678

pt_git checkout -qb side
printf 'placeholder-name-q7\n' > "$pt_dir/side.txt"; pt_git add side.txt; pt_git commit -qm side
pt_git checkout -q main
echo other > "$pt_dir/main.txt"; pt_git add main.txt; pt_git commit -qm main
pt_git merge -q --no-ff -m merge side
public_text_case "a merge is read against each parent" fail --commit HEAD
pt_git reset -q --hard HEAD~1; pt_git branch -qD side
pt_git checkout -qb side; echo y > "$pt_dir/side.txt"; pt_git add side.txt; pt_git commit -qm side
pt_git checkout -q main; pt_git merge -q --no-ff --no-commit side > /dev/null
printf 'peer oakhost\n' >> "$pt_dir/base.txt"; pt_git add base.txt; pt_git commit -qm merge
public_text_case "a word written in the merge itself" fail --commit HEAD
pt_git reset -q --hard HEAD~1; pt_git branch -qD side

printf 'placeholder-name-q7\n' > "$pt_dir/far.txt"; pt_git add far.txt; pt_git commit -qm far
pt_git remote add public /dev/null; pt_git remote add mirror /dev/null
pt_git update-ref refs/remotes/mirror/main HEAD
printf 'refs/heads/main %s refs/heads/main %040d\n' "$(pt_git rev-parse HEAD)" 0 > "$pt_dir/push"
pt_stdin="$pt_dir/push" public_text_case "a new ref is read back to the destination's own refs" fail --outgoing public
pt_git update-ref refs/remotes/public/main HEAD
pt_stdin="$pt_dir/push" public_text_case "history the destination already holds is not read again" pass --outgoing public
pt_git remote set-url --push public /nonexistent-push-target
pt_stdin="$pt_dir/push" public_text_case "a remote that pushes elsewhere than it fetches is read whole" fail --outgoing public
pt_git remote set-url --push --delete public /nonexistent-push-target

mkdir -p "$pt_dir/.beads"
printf '{"id":"t-1","created_by":"oakhost","comments":[{"author":"oakhost","text":"elm"}]}\n' > "$pt_dir/.beads/issues.jsonl"
pt_git add -f .beads/issues.jsonl
public_text_case "the author of a new bead comment is not its text" pass --staged
printf '{"id":"t-1","comments":[{"author":"elm","text":"on oakhost"}]}\n' > "$pt_dir/.beads/issues.jsonl"
pt_git add -f .beads/issues.jsonl
public_text_case "a listed word in a new bead comment" fail --staged
pt_git rm -q -f --cached .beads/issues.jsonl

ci_case() { # path expect(run|light|skip)
    mkdir -p "$pt_dir/$(dirname "$1")"; echo x >> "$pt_dir/$1"
    pt_git add -f -- "$1"; OWNER_APPROVED_PUBLIC_SECURITY_TEXT=1 pt_git commit -qm "touch $1"
    cases=$((cases + 1))
    local got rc=0
    pt_git rev-parse HEAD | (cd "$pt_dir" && "$ROOT/scripts/push-needs-ci.sh") || rc=$?
    case $rc in 0) got=run ;; 2) got=light ;; *) got=skip ;; esac
    if [ "$got" != "$2" ]; then
        echo "hooks selftest: FAIL pre-push should $2 make ci for a push touching $1" >&2; exit 1
    fi
}
for p in src/a.rs tests/b.rs Cargo.toml Cargo.lock build.rs \
    .claude/skills/lessence/SKILL.md .claude/skills/lessence/references/flags.md; do
    ci_case "$p" run
done
for p in scripts/c.sh .githooks/pre-push Makefile .claude/hooks/x.sh; do
    ci_case "$p" light
done
for p in docs/ROADMAP.md README.md .claude/settings.json .beads/issues.jsonl .claude/skills/lessence/references/reading.md; do
    ci_case "$p" skip
done

roadmap_case() { # name expect(pass|fail) state-date path-to-touch
    mkdir -p "$pt_dir/docs" "$pt_dir/$(dirname "$4")"
    printf '# Roadmap\n\nState %s: test.\n' "$3" > "$pt_dir/docs/ROADMAP.md"
    echo y >> "$pt_dir/$4"
    pt_git add -f docs/ROADMAP.md "$4"; OWNER_APPROVED_PUBLIC_SECURITY_TEXT=1 pt_git commit -qm "roadmap case $1"
    cases=$((cases + 1))
    local got=fail
    if pt_git rev-parse HEAD | (cd "$pt_dir" && "$ROOT/scripts/check-roadmap-state.sh") 2>/dev/null; then got=pass; fi
    if [ "$got" != "$2" ]; then
        echo "hooks selftest: FAIL roadmap State check should $2: $1" >&2; exit 1
    fi
}
today=$(date +%F)
roadmap_case "a src change with an old State line" fail 2000-01-01 src/r.rs
roadmap_case "a decision with an old State line" fail 2000-01-01 docs/decisions/x.md
roadmap_case "a src change with today's State line" pass "$today" src/r.rs
roadmap_case "a README change with an old State line" pass 2000-01-01 README.md

# The pre-commit hook takes the gate's verdict: a perf FAIL with no truth fix
# applied is refused, a PASS that a truth fix gave is accepted.
cp "$ROOT/scripts/gate-diff-hash.sh" "$ROOT/scripts/check-fold-review.sh" "$pt_dir/scripts/"
printf '/target/\n' >> "$pt_dir/.git/info/exclude"
mkdir -p "$pt_dir/target/gate"
pt_git rm -rqf .beads; OWNER_APPROVED_PUBLIC_SECURITY_TEXT=1 pt_git commit -qm "no beads"
echo truth >> "$pt_dir/src/a.rs"; pt_git add src/a.rs
pt_sha=$(cd "$pt_dir" && scripts/gate-diff-hash.sh)
pt_head=$(pt_git rev-parse HEAD)
pc_out=$(mktemp)
precommit_case() { # name expect(pass|fail) verdict truth-fix-json
    jq -n --arg v "$3" --arg s "$pt_sha" --arg h "$pt_head" --argjson tf "$4" \
        '{verdict: $v, staged_diff_sha256: $s, git_head: $h, golden: [], truth_fix: $tf}' > "$pt_dir/target/gate/gate.json"
    cases=$((cases + 1))
    if (cd "$pt_dir" && "$ROOT/.githooks/pre-commit") >"$pc_out" 2>&1; then got=pass; else got=fail; fi
    if [ "$got" != "$2" ] || { [ "$2" = fail ] && ! grep -q "verdict is '$3'" "$pc_out"; }; then
        echo "hooks selftest: FAIL pre-commit should $2 on the gate verdict: $1" >&2; cat "$pc_out" >&2; exit 1
    fi
}
precommit_case "perf over the limit, truth fix not applied" fail FAIL '{"bead":"lessence-t1","applied":false}'
precommit_case "perf over the limit, truth fix applied" pass PASS '{"bead":"lessence-t1","applied":true}'
pt_git reset -q --hard; rm -f "$pc_out"
rm -rf "$pt_dir"

if command -v gitleaks >/dev/null 2>&1; then
    gl_dir=$(mktemp -d)
    mkdir -p "$gl_dir/docs"
    gl_value=$(printf '%s' Zx8Kq2Lm N4pR7sT1 vW3yB6cD 9fG0hJ5k)
    printf 'api_%s = "%s"\n' key "$gl_value" > "$gl_dir/docs/a.md"
    cases=$((cases + 1))
    gl_config="${GITLEAKS_CONFIG:-$ROOT/.gitleaks.toml}"
    if (cd "$gl_dir" && gitleaks dir --no-banner -c "$gl_config" .) >/dev/null 2>&1; then
        echo "hooks selftest: FAIL gitleaks should report a non-UUID key in docs/" >&2; exit 1
    fi
    rm -rf "$gl_dir"
fi

# release-check skips a musl target, by name, when no musl C compiler is
# present, and checks it when one is.
tc_dir=$(mktemp -d)
cases=$((cases + 1))
if ! out=$(env -u CC_x86_64_unknown_linux_musl PATH="$tc_dir" "$BASH" "$ROOT/scripts/target-cc-missing.sh" x86_64-unknown-linux-musl) \
    || [[ "$out" != *"no musl C compiler"* ]]; then
    echo "hooks selftest: FAIL target-cc-missing should report a musl target without a musl C compiler" >&2; exit 1
fi
printf '#!/bin/sh\n' > "$tc_dir/musl-gcc"; chmod +x "$tc_dir/musl-gcc"
cases=$((cases + 1))
if env -u CC_x86_64_unknown_linux_musl PATH="$tc_dir" "$BASH" "$ROOT/scripts/target-cc-missing.sh" x86_64-unknown-linux-musl >/dev/null; then
    echo "hooks selftest: FAIL target-cc-missing should check a musl target when musl-gcc is present" >&2; exit 1
fi
cases=$((cases + 1))
if PATH="$tc_dir" "$BASH" "$ROOT/scripts/target-cc-missing.sh" aarch64-apple-darwin >/dev/null; then
    echo "hooks selftest: FAIL target-cc-missing should never skip a target that builds no C" >&2; exit 1
fi
rm -rf "$tc_dir"

# install-hooks.sh: an old branch without the check, and one with an old hook
# that lets everything through, still meet the check of origin/main.
sh_dir=$(mktemp -d)
sh_git() { git -C "$sh_dir/repo" -c commit.gpgsign=false -c user.name=t -c user.email=t@example.invalid "$@"; }
git init -q -b main "$sh_dir/repo"; git init -q --bare "$sh_dir/far.git"
printf 'oakhost' > "$sh_dir/words"
echo old > "$sh_dir/repo/a.txt"; sh_git add a.txt; sh_git commit -qm old; sh_git branch old
mkdir -p "$sh_dir/repo/scripts"
cp "$ROOT"/scripts/{check-public-text.sh,private-strings.py,script_limits.py,beads-added-text.py,outgoing-commits.sh,install-hooks.sh} "$sh_dir/repo/scripts/"
sh_git add scripts; sh_git commit -qm check
sh_git remote add origin "$sh_dir/far.git"; sh_git push -q origin main
sh_git worktree add -q "$sh_dir/linked" -b linked old
(cd "$sh_dir/repo" && SCRUB_FORBID="$sh_dir/words" scripts/install-hooks.sh > /dev/null)
sh_git checkout -q old
shared_case() { # name expect(pass|fail) checkout command...
    local name="$1" expect="$2" at="$3" got=fail; shift 3
    cases=$((cases + 1))
    if (cd "$sh_dir/$at" && SCRUB_FORBID="${sh_words:-$sh_dir/words}" git -c commit.gpgsign=false -c user.name=t -c user.email=t@example.invalid "$@") > /dev/null 2>&1; then got=pass; fi
    if [ "$got" != "$expect" ]; then
        echo "hooks selftest: FAIL shared hooks should $expect: $name" >&2; exit 1
    fi
}
for at in repo linked; do
    echo oakhost > "$sh_dir/$at/b.txt"; git -C "$sh_dir/$at" add b.txt
    shared_case "a listed word on an old branch, $at" fail "$at" commit -qm b
    echo elm > "$sh_dir/$at/b.txt"; git -C "$sh_dir/$at" add b.txt
    shared_case "a listed word in the message, $at" fail "$at" commit -qm "on oakhost"
    sh_words=/nonexistent shared_case "no word list, $at" fail "$at" commit -qm b
    shared_case "an ordinary commit, $at" pass "$at" commit -qm b
    echo oakhost > "$sh_dir/$at/c.txt"; git -C "$sh_dir/$at" add c.txt
    shared_case "a commit without the hooks, $at" pass "$at" commit -q --no-verify -m c
    shared_case "its push, $at" fail "$at" push -q origin "HEAD:refs/heads/$at"
    git -C "$sh_dir/$at" reset -q --hard HEAD~1
    shared_case "an ordinary push, $at" pass "$at" push -q origin "HEAD:refs/heads/$at"
    mkdir -p "$sh_dir/$at/.githooks"
    printf '#!/bin/sh\nexit 0\n' > "$sh_dir/$at/.githooks/pre-commit"; chmod +x "$sh_dir/$at/.githooks/pre-commit"
    echo oakhost > "$sh_dir/$at/d.txt"; git -C "$sh_dir/$at" add d.txt
    shared_case "an old hook that allows all, $at" fail "$at" commit -qm d
    printf '#!/bin/sh\nexit 1\n' > "$sh_dir/$at/.githooks/pre-commit"
    echo elm > "$sh_dir/$at/d.txt"; git -C "$sh_dir/$at" add d.txt
    shared_case "the branch's own hook still decides, $at" fail "$at" commit -qm d
    rm "$sh_dir/$at/.githooks/pre-commit"
done
sh_git update-ref -d refs/remotes/origin/main
shared_case "origin/main unknown" fail repo commit -qm d
rm -rf "$sh_dir"

echo "hooks selftest: $cases cases pass"
