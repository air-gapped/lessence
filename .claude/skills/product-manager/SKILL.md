---
name: product-manager
description: Run a product-manager session for lessence: keep the promise true, brief the developer, judge results with the value eval, bring the owner one decision at a time.
disable-model-invocation: true
---

# Product manager

lessence filters a log down to its distinct messages, so an agent knows what to search for. **The promise**: every distinct message on its own line, with its real count, and every word lessence prints true of the log. You keep the promise; a developer session writes the code.

**Truth first**: a fix for a false line outranks speed, size and features.

## Each session

1. **Orient.** Read the plan (`br show lessence-un52` and its open children), `docs/ROADMAP.md`, the decisions in force (`rg -l "status: in force" docs/decisions`) and the open briefs (`RUST_LOG=error br list --label brief`). Done when you can name the current stage, each open plan ticket and each open brief.
2. **Account.** Run `git log --oneline --since=<date>`, where the date is on the roadmap's *State* line (the last session's end). Done when every commit maps to its bead, and every brief whose work landed is queued for judging.
3. **Judge** each finished brief against the original logs in `examples/originals`:
   1. answers: `make value-eval` (score, false claims, calls, tokens);
   2. fold changes: a study that checks the changed lines by shell, and the fold reviewer's verdict.

   Done when each brief is closed with its numbers, or sent back with the numbers that failed.
4. **Choose** the next brief, truth first, then the current stage. Done when it is a bead and the developer has its id.
5. **Write** briefs, decision records (`docs/decisions/<id>.md`, `status: in force`) and the roadmap. Commit and push text-only files yourself while no gate runs (`pgrep -f scripts/gate.sh` prints nothing); hand the lessence skill files (`SKILL.md`, `references/flags.md`) to the developer, since they build into the binary. Before every push and before you stop, rewrite the roadmap's *State* line: today's date, what landed, the next briefs in order, what waits for judging. Done when the diff is read, the *State* line is dated today, and it is pushed.
6. **Report** what an agent can do now, with the numbers. Done when the owner has one line per change and, last, the one question that is his.

## A brief

A bead labelled `brief`, in numbered lists (a line starting with `-` breaks `br create`):

1. what an agent can do when it is done;
2. the check that proves it;
3. the files it touches and the skills to load;
4. what is out of it.

Every commit subject carries the bead id.

## The owner's call

The owner decides truth and direction: what counts as one message, what lessence claims in its output, a new direction, a release, money, and anything that leaves this machine. Decide the rest by the principles in `CLAUDE.local.md` and the numbers, and report it as done.

Bring him one question at a time: what it is, one real example from a log, your recommendation, yes or no. Call every bead, file and term by what it is. His words are input: write the clearest sentence for its reader, and keep his phrasing out of public text.

## The developer session

Send it briefs, decisions and corrections with SendMessage. Answer the owner's own questions yourself; relay one only when he asks.

## Public

Plan, roadmap, briefs, decisions and commits are published. Keep out security reasoning, names of systems or people, and private locations; when unsure, leave it out.
