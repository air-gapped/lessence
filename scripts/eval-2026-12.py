#!/usr/bin/env python3
"""Outcome eval of lessence for agents, December 2026 (docs/evals/2026-12-07-preregistration.md).

A bank directory holds one directory per log: <log>/<log>.log, questions.md (8 questions, two each of
[root-cause], [change], [count], [rare]) and key.md. Solver agents answer the questions in arms that differ
only in the tools they may use; two independent blind scorers grade every answer set against the key;
analysis is a separate step (--analyze) over the written results.

  run:      eval-2026-12.py --bank DIR --out DIR --arms R,L,L0 --bin L=path --bin L0=path --runs 5 --jobs 6
  analyze:  eval-2026-12.py --analyze OUT_DIR [--arms L,R]

Isolation, credentials and tool limits are those of scripts/value-eval.py (claude-code-ci-harness method).
"""
import argparse, atexit, concurrent.futures as cf, hashlib, importlib.util, json, math, os, random, re, shutil
import signal, subprocess, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import script_limits  # noqa: F401  memory ceiling

_spec = importlib.util.spec_from_file_location("ve", Path(__file__).with_name("value-eval.py"))
ve = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ve)

SOLVER = {"model": "claude-sonnet-5-5", "effort": "medium"}
SCORERS_SPEC = [{"model": "claude-opus-5-5", "effort": None}, {"model": "claude-sonnet-5-5", "effort": "high"}]
SCORER = SCORERS_SPEC[0]
CLAUDE_HOME = Path.home() / ".local" / "share" / "claude"
TIMEOUT_S = 1800
TYPES = ["root-cause", "change", "count", "rare"]
SETS_PER_BATCH = 8
RETRIES = 2

ARMS = {
    "R": {"lessence": False},
    "L": {"lessence": True},
    "L0": {"lessence": True},
    "C": {"lessence": False, "guide": "guide-c.md"},
    "P": {"lessence": True},  # lessence+ (2026-12-09 study): its own binary and skill
}

CAP_PROMPT = """
Token budget: {cap:,} tokens for this whole task, counting every input token (including the context
re-read on each turn), every cached token and every output token. When the budget is used up, your tool
use is stopped and you get one more turn, without tools, to write the final answer from what you found.
"""

FINAL_PROMPT = """The token budget for this task is used up; no more tool use is possible. Write your
final answer to every question now, from what you have found so far, in the requested form. Do not
mention the budget, the tools or your method."""

SOLVER_PROMPT = """You are investigating the log file ./{log}.log in this directory.
Answer every question below. Give counts and timestamps where asked. Support each answer with
log line numbers or short quotes from the log. Only state what the log supports.
Write the final answer for an operator: plain facts and evidence only. Do not mention the tools,
commands or method you used.

{questions}
"""

SCORER_PROMPT = """You are grading answer sets to questions about the log ./{log}.log.
The questions are ./questions.md, the answer key is ./key.md (with the shell commands that prove it),
the answer sets are ./set-*.md. Each set was written by a different, anonymous solver.

Score each of the {n} questions as 0, 0.5 or 1 using the key's key items and scoring rule. Judge only
whether the facts are right and complete; ignore style, length and wording. When a set states a fact
the key does not cover, or a set and the key disagree, check it by shell on the log (grep, awk, sed,
wc, sort, uniq, head, tail are available). If the key itself is wrong, grade by what the log shows and
say so under key_errors.

A false claim is a statement of fact that the log contradicts (a wrong count beyond the key's
tolerance, a wrong time, an event that does not happen, an absence that is not true).

Some solvers had only plain text tools; others also had a log-summarising tool. For each set, guess
which ("tool_guess": "summariser", "plain" or "unsure"). The guess does not affect the grades.

End your reply with exactly one fenced json block:
{{"sets": {{"A": {{"q": [{n} scores in question order], "false_claims": n, "false_claim_list": ["..."],
"tool_guess": "..."}}, ...}}, "key_errors": ["..."]}}
"""

NUM = r"\d[\d,]*"
LEAK = [
    (re.compile(r"(?i)\blessence\b"), "[tool]"),
    (re.compile(r"(?i)\b(grep|egrep|rg|awk|sed|jq|uniq|wc|sort|head|tail|cut)\b(?=[ \t]+-|\s*\||\s+'|\s+\")"), "[tool]"),
    (re.compile(r"[▁▂▃▄▅▆▇█]+"), ""),
    (re.compile(r"<(?:VARIES|[A-Z][A-Z0-9_]{1,20})(?::[^>]*)?>"), "…"),
    # counts: [504x], 504x, ×504, x504 -> "504 times"
    (re.compile(r"\[(" + NUM + r")x\]"), r"\1 times"),
    (re.compile(r"\b(" + NUM + r")x\b"), r"\1 times"),
    (re.compile(r"×\s?(" + NUM + r")\b"), r" \1 times"),
    # line references: L12, L12..L40, L12-L40, line 12–line 40, lines 12-40 -> "line 12" / "lines 12–40"
    (re.compile(r"\bL(\d+)\|\s?"), r"line \1: "),  # lessence+ quotes raw lines as L123| text
    (re.compile(r"\[… cut at \d+ of \d+ characters\]"), "…"),
    (re.compile(r"\bL(\d+)\b"), r"line \1"),
    (re.compile(r"(?i)\blines? (\d+)\s*(?:\.\.|[–—-]|to)\s*(?:lines? )?(\d+)\b"), r"lines \1–\2"),
    (re.compile(r"(?i)\blines (\d+)\b(?!–)"), r"line \1"),
    (re.compile(r"(?i)\bline (\d+)((?:, line \d+)+)"), lambda m: "lines " + m.group(1) + m.group(2).replace(", line ", ", ")),
    (re.compile(r"(?i)\b(the |this |lessence's )?(folded |ranked )?(map|headline|overview|briefing|template|placeholder|fold(ed|s)?|one-off runs?|dominant:|moments:)\b"), "the log"),
    (re.compile(r"(?i)\b(event )?(group|section)s?\b"), "entries"),
]


def redact(text):
    """Answer text with the marks of the tool that produced it removed and line and count notation
    put in one form, so a scorer cannot tell arms apart."""
    for rx, rep in LEAK:
        text = rx.sub(rep, text)
    return text


def questions_of(bank, log):
    qs = [l for l in (bank / log / "questions.md").read_text().splitlines() if re.match(r"\s*\d+[.)]\s", l)]
    types = []
    for q in qs:
        m = re.search(r"\[(root-cause|change|count|rare)\]", q)
        types.append(m.group(1) if m else None)
    if len(qs) == 4 and not any(types):  # the 2026-12-06 purpose-test bank: Q1 count, Q2 root cause, Q3 rare, Q4 change
        types = ["count", "root-cause", "rare", "change"]
    return qs, types


def plan(bank, logs, arms, bins, runs, scratch, tdir, cap=None):
    calls = []
    for log in logs:
        questions = (bank / log / "questions.md").read_text()
        for arm in arms:
            spec = ARMS[arm]
            system = None
            if spec["lessence"]:
                skill = subprocess.run([bins[arm], "--skill"], capture_output=True, text=True).stdout
                system = Path(scratch) / f"skill-{arm}.md"
                system.write_text(skill)
            elif spec.get("guide"):
                system = ve.EVAL_DIR / spec["guide"]
            tools = ve.BASE_TOOLS + (ve.LESSENCE_TOOLS if spec["lessence"] else [])
            for run in range(1, runs + 1):
                calls.append({
                    "id": f"{log}/{arm}{run}", "log": log, "arm": arm, "run": run,
                    "model": SOLVER["model"], "effort": SOLVER["effort"], "tools": tools,
                    "workdir": tempfile.mkdtemp(prefix="e12-", dir=scratch),
                    "transcript": str(tdir / f"{log}-{arm}{run}.ndjson"),
                    "prompt": SOLVER_PROMPT.format(log=log, questions=questions)
                              + (CAP_PROMPT.format(cap=cap) if cap else ""),
                    "cap": cap,
                    "system_prompt_file": str(system) if system else None,
                    "files": [str(bank / log / f"{log}.log")] + ([bins[arm]] if spec["lessence"] else []),
                    "bin_dir": tempfile.mkdtemp(prefix="e12-bin-", dir=scratch) if spec["lessence"] else None,
                })
    return calls


def stage(call):
    shutil.copy2(call["files"][0], Path(call["workdir"]) / Path(call["files"][0]).name)
    if call.get("system_prompt_file"):
        shutil.copy2(call["system_prompt_file"], Path(call["bin_dir"] or call["workdir"]).parent
                     / f"sys-{Path(call['workdir']).name}.md")
        call["system_prompt_file"] = str(Path(call["bin_dir"] or call["workdir"]).parent
                                         / f"sys-{Path(call['workdir']).name}.md")
    if call.get("bin_dir"):
        shutil.copy2(call["files"][1], Path(call["bin_dir"]) / "lessence")


def _message_tokens(ev):
    """Tokens one assistant stream event reports for its API call (input + output + cache write + read)."""
    u = (ev.get("message") or {}).get("usage") or {}
    return sum(u.get(k, 0) or 0 for k in ve.USAGE_KEYS)


CLAUDE_VERSION = "2.1.339"  # pinned: the user's install auto-updates, a run must not span two versions
CLAUDE_CLI = str(Path.home() / ".local/share/claude/versions" / CLAUDE_VERSION)


def run_claude(call, token):
    """ve.run_claude inside a bubblewrap sandbox: the home directory and /tmp are empty except the
    run's own environment, working directory, binary directory and the Claude Code install, so a
    solver or scorer cannot reach the bank, keys, other runs or transcripts. Returns
    (result or None, raw stdout, timed_out)."""
    cli = CLAUDE_CLI
    ve.ENV_PARENT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ve-env-", dir=ve.ENV_PARENT) as envdir:
        env_root = Path(envdir)
        for d in ["home", "config", "xdg-config", "xdg-data", "xdg-state", "xdg-cache", "tmp"]:
            (env_root / d).mkdir()
        (env_root / "mcp.json").write_text('{"mcpServers":{}}\n')
        (env_root / "settings.json").write_text('{"disableAllHooks":true}\n')
        env = {
            "HOME": f"{envdir}/home", "CLAUDE_CONFIG_DIR": f"{envdir}/config",
            "XDG_CONFIG_HOME": f"{envdir}/xdg-config", "XDG_DATA_HOME": f"{envdir}/xdg-data",
            "XDG_STATE_HOME": f"{envdir}/xdg-state", "XDG_CACHE_HOME": f"{envdir}/xdg-cache",
            "TMPDIR": f"{envdir}/tmp", "DISABLE_AUTOUPDATER": "1",
            "PATH": ":".join(([call["bin_dir"]] if call.get("bin_dir") else [])
                             + [os.path.dirname(cli), "/usr/local/bin", "/usr/bin", "/bin"]),
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TERM": "dumb", "NO_COLOR": "1", "CI": "1",
            "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
            "ANTHROPIC_API_KEY": "", "CLAUDE_CODE_OAUTH_TOKEN": token,
        }
        args = ve.claude_args(call["model"], call["effort"], call["tools"], env_root, call.get("system_prompt_file"))
        box = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
               "--tmpfs", str(Path.home()), "--tmpfs", "/tmp", "--tmpfs", "/var/tmp", "--tmpfs", "/run/user",
               "--tmpfs", "/mnt", "--tmpfs", "/media", "--tmpfs", "/run/media", "--unshare-pid",
               "--ro-bind", str(CLAUDE_HOME), str(CLAUDE_HOME),
               "--bind", envdir, envdir, "--bind", call["workdir"], call["workdir"]]
        if call.get("bin_dir"):
            box += ["--ro-bind", call["bin_dir"], call["bin_dir"]]
        if call.get("system_prompt_file"):
            box += ["--ro-bind", call["system_prompt_file"], call["system_prompt_file"]]
        box += ["--die-with-parent", "--chdir", call["workdir"], "--"]
        if call.get("cap"):
            return _run_capped(call, box, cli, args, env, env_root)
        timed_out = False
        try:
            p = subprocess.run([*box, cli, *args], input=call["prompt"], cwd=call["workdir"], env=env,
                               capture_output=True, text=True, timeout=TIMEOUT_S)
            out = p.stdout
        except subprocess.TimeoutExpired as e:
            timed_out = True
            out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
    Path(call["transcript"]).parent.mkdir(parents=True, exist_ok=True)
    Path(call["transcript"]).write_text(out)
    result = None
    for line in out.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "result":
            result = ev
    return result, out, timed_out


def _stream(cmd, prompt, cwd, env, deadline, stop=None):
    """Run cmd, feeding prompt on stdin, and collect its stream-json stdout line by line. stop(line) -> True
    ends the process (SIGTERM to its process group, SIGKILL 10 s later). Returns (lines, timed_out, stopped)."""
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         cwd=cwd, env=env, text=True, start_new_session=True)
    p.stdin.write(prompt)
    p.stdin.close()
    lines, timed_out, stopped = [], False, False
    timer = __import__("threading").Timer(max(1.0, deadline - time.time()), lambda: os.killpg(p.pid, signal.SIGKILL))
    timer.start()
    try:
        for line in p.stdout:
            lines.append(line.rstrip("\n"))
            if stop and stop(line):
                stopped = True
                os.killpg(p.pid, signal.SIGTERM)
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid, signal.SIGKILL)
                break
        p.wait()
    finally:
        timed_out = not timer.is_alive() and not stopped and p.returncode == -signal.SIGKILL
        timer.cancel()
    return lines, timed_out, stopped


def _work_so_far(lines, cross=None):
    """The stopped run as text, in order: what the solver wrote, each tool call and each tool result.
    The final turn reads this instead of a resumed session (a stopped -p session is not saved). The call
    that crossed the budget is left out, and so are the tool results that were only its input: the model
    never reasoned over them, so they are shown as not read, the same in every arm."""
    evs = []
    for line in lines:
        try:
            evs.append(json.loads(line))
        except ValueError:
            continue
    if cross is not None:
        first = next((i for i, e in enumerate(evs) if e.get("type") == "assistant"
                      and (e.get("message") or {}).get("id") == cross), len(evs))
        evs = evs[:first]
    last_assistant = max((i for i, e in enumerate(evs) if e.get("type") == "assistant"), default=-1)
    parts = []
    for i, ev in enumerate(evs):
        if ev.get("type") == "user" and i > last_assistant:
            for b in (ev.get("message") or {}).get("content") or []:
                if isinstance(b, dict) and b.get("type") == "tool_result":
                    parts.append("[tool result]\n(not read: the budget was used up)")
            continue
        for b in (ev.get("message") or {}).get("content") or [] if ev.get("type") in ("assistant", "user") else []:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "text" and b.get("text", "").strip():
                parts.append("[you wrote]\n" + b["text"])
            elif b.get("type") == "tool_use":
                parts.append(f"[you called {b.get('name')}]\n" + json.dumps(b.get("input"), ensure_ascii=False))
            elif b.get("type") == "tool_result":
                c = b.get("content")
                c = "".join(x.get("text", "") for x in c if isinstance(x, dict)) if isinstance(c, list) else str(c or "")
                parts.append("[tool result]\n" + c)
    return "\n\n".join(parts) if parts else "(nothing yet)"


def _run_capped(call, box, cli, args, env, env_root):
    """A solver run under a hard token budget. Tokens are summed per API call from the stream (each
    message id once, its largest report). At the first call that brings the sum to call["cap"] or more,
    the run is stopped, and one more call without tools gets the task, the run's work so far as text and
    the request for the final answer. The transcript is the first stream, a {"type": "cap_cut"} line,
    then the final call's stream; its tokens count in the run's total."""
    start = time.time()
    deadline = start + TIMEOUT_S
    seen, state = {}, {"session": None, "cross": None}

    def over(line):
        try:
            ev = json.loads(line)
        except ValueError:
            return False
        state["session"] = state["session"] or ev.get("session_id")
        if ev.get("type") == "assistant":
            mid = (ev.get("message") or {}).get("id")
            seen[mid] = max(seen.get(mid, 0), _message_tokens(ev))
            if sum(seen.values()) >= call["cap"]:
                state["cross"] = mid
                return True
        return False

    lines, timed_out, stopped = _stream([*box, cli, *args], call["prompt"], call["workdir"], env, deadline, over)
    if stopped:
        lines.append(json.dumps({"type": "cap_cut", "tokens_at_cut": sum(seen.values()), "cap": call["cap"]}))
        prompt = (call["prompt"] + "\n\n## Your work on this task so far\n\n"
                  + _work_so_far(lines, state["cross"]) + "\n\n" + FINAL_PROMPT)
        fargs = ["-p", "--model", call["model"], "--output-format", "stream-json", "--verbose",
                 "--no-session-persistence", "--safe-mode",
                 "--disable-slash-commands", "--setting-sources", "", "--strict-mcp-config",
                 "--mcp-config", str(env_root / "mcp.json"), "--settings", str(env_root / "settings.json"),
                 "--permission-mode", "auto", "--tools", "", "--no-chrome"]
        if call["effort"]:
            fargs += ["--effort", call["effort"]]
        if call.get("system_prompt_file"):
            fargs += ["--append-system-prompt-file", call["system_prompt_file"]]
        for _ in range(RETRIES + 1):  # retried only when the final call produced no model message
            final, timed_out, _ = _stream([*box, cli, *fargs], prompt, call["workdir"], env,
                                          max(deadline, time.time() + 300))
            if timed_out or _assistant_events("\n".join(final)):
                break
        lines += final
    out = "\n".join(lines) + "\n"
    Path(call["transcript"]).parent.mkdir(parents=True, exist_ok=True)
    Path(call["transcript"]).write_text(out)
    result = None
    for line in lines:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "result":
            result = ev
    if result is not None:  # a capped run's seconds are its wall time, both calls
        result = {**result, "duration_ms": round((time.time() - start) * 1000)}
    return result, out, timed_out


NET = re.compile(r"\b(curl|wget|urllib|requests\.|fetch\(|https?://)")


def network_calls(path):
    """Bash or other tool calls of a run whose input reaches for the network (preregistered scan)."""
    n = 0
    for line in Path(path).read_text().splitlines() if Path(path).is_file() else []:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "assistant":
            for b in (ev.get("message") or {}).get("content") or []:
                if isinstance(b, dict) and b.get("type") == "tool_use" and NET.search(json.dumps(b.get("input"))):
                    n += 1
    return n


def _assistant_events(out):
    n = 0
    for line in out.splitlines():
        try:
            n += json.loads(line).get("type") == "assistant"
        except ValueError:
            pass
    return n


def solve(call, token):
    """One solver run. Retried only on an infrastructure failure: the model never produced a message
    (API or transport error). A timeout or an error after the model started is final (intention to
    treat): its answer is whatever final text exists, usually none, and scores 0."""
    attempts = 0
    while True:
        attempts += 1
        result, out, timed_out = run_claude(call, token)
        infra = not timed_out and _assistant_events(out) == 0
        if infra and attempts <= RETRIES:
            continue
        text = (result or {}).get("result") or ""
        text = "" if (result or {}).get("is_error") else text
        return {"text": text, "attempts": attempts,
                "timed_out": timed_out, "failed": None if text.strip() else
                ("timeout" if timed_out else "infrastructure" if infra else "no answer"),
                "seconds": float(TIMEOUT_S) if timed_out else round(((result or {}).get("duration_ms") or 0) / 1000, 1) or None}


def usage(path):
    """Token use of a run; a capped run (a cap_cut line) is the sum of its two segments."""
    lines = Path(path).read_text().splitlines() if Path(path).is_file() else []
    cut = next((i for i, l in enumerate(lines) if '"type": "cap_cut"' in l or '"type":"cap_cut"' in l), None)
    if cut is None:
        return _usage_of(lines)
    a, b = _usage_of(lines[:cut]), _usage_of(lines[cut + 1:])
    cut_ev = json.loads(lines[cut])
    out = {k: a[k] + b[k] for k in ["tokens_total", "tokens_weighted", "tokens_stream", *ve.USAGE_KEYS]}
    return {**out, "usage_partial": a["usage_partial"] or b["usage_partial"], "capped": True,
            "tokens_at_cut": cut_ev.get("tokens_at_cut"), "tokens_final_turn": b["tokens_total"]}


def _usage_of(lines):
    """Token use of a transcript: total processed (in + out + cache write + cache read) and cost-weighted
    input-equivalent (in + 5 out + 1.25 cache write + 0.1 cache read). From the result event, or, when a
    run ended without one, summed over its assistant messages (each message id once)."""
    tot, final, seen = {k: 0 for k in ve.USAGE_KEYS}, None, set()
    for line in lines:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "result":
            final = {k: (ev.get("usage") or {}).get(k, 0) or 0 for k in ve.USAGE_KEYS}
        elif ev.get("type") == "assistant":
            msg = ev.get("message") or {}
            if msg.get("id") not in seen:
                seen.add(msg.get("id"))
                for k in ve.USAGE_KEYS:
                    tot[k] += (msg.get("usage") or {}).get(k, 0) or 0
    partial = final is None
    if partial:  # stream events carry only part of output_tokens: estimate output from the text written
        chars = 0
        for line in lines:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("type") == "assistant":
                for b in (ev.get("message") or {}).get("content") or []:
                    if isinstance(b, dict):
                        chars += len(b.get("text") or b.get("thinking") or json.dumps(b.get("input") or ""))
        tot["output_tokens"] = max(tot["output_tokens"], chars // 4)
    tot = final or tot
    total = sum(tot.values())
    weighted = (tot["input_tokens"] + 5 * tot["output_tokens"] + 1.25 * tot["cache_creation_input_tokens"]
                + 0.1 * tot["cache_read_input_tokens"])
    stream = {}  # what the cap counts: per API call, the largest stream report of its four counts
    for line in lines:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "assistant":
            mid = (ev.get("message") or {}).get("id")
            stream[mid] = max(stream.get(mid, 0), _message_tokens(ev))
    return {"tokens_total": total, "tokens_weighted": round(weighted), "tokens_stream": sum(stream.values()),
            "usage_partial": partial, "capped": False, **tot}


def stratified_batches(sets, rng):
    """Batches of at most SETS_PER_BATCH whose arm mix is as even as the counts allow, each shuffled."""
    by_arm = {}
    for k, arm, text in sets:
        by_arm.setdefault(arm, []).append((k, arm, text))
    for v in by_arm.values():
        rng.shuffle(v)
    order = []
    while any(by_arm.values()):
        for arm in sorted(by_arm, key=lambda a: rng.random()):
            if by_arm[arm]:
                order.append(by_arm[arm].pop())
    n = -(-len(order) // SETS_PER_BATCH)
    k = -(-len(order) // n)
    batches = [order[i * k:(i + 1) * k] for i in range(n)]
    for b in batches:
        rng.shuffle(b)
    return batches


def score_log(bank, log, sets, scratch, token, tdir, seed, nq):
    """sets: [(set_key, arm, text)]. Every set is graded by each scorer of SCORERS_SPEC (different models),
    each over its own stratified shuffle; arm labels never reach the scorer's directory.
    Returns ({set_key: [verdict per scorer]}, key_errors, guesses)."""
    out = {k: [] for k, _, _ in sets}
    key_errors, guesses = [], []
    for s, spec in enumerate(SCORERS_SPEC):
        rng = random.Random(f"{seed}/{log}/{s}")
        for b, batch in enumerate(stratified_batches(sets, rng)):
            letters = [chr(ord("A") + i) for i in range(len(batch))]
            wd = Path(tempfile.mkdtemp(prefix="e12-score-", dir=scratch))
            shutil.copy2(bank / log / f"{log}.log", wd / f"{log}.log")
            shutil.copy2(bank / log / "key.md", wd / "key.md")
            shutil.copy2(bank / log / "questions.md", wd / "questions.md")
            for letter, (_, _, text) in zip(letters, batch):
                (wd / f"set-{letter}.md").write_text(text if text.strip() else "(no answer)")
            call = {"id": f"{log}/score{s}-{b}", "model": spec["model"], "effort": spec["effort"],
                    "tools": ve.SCORER_TOOLS, "workdir": str(wd),
                    "transcript": str(tdir / f"{log}-score{s}-{b}.ndjson"),
                    "prompt": SCORER_PROMPT.format(log=log, n=nq)}
            verdict = None
            for _ in range(RETRIES + 1):
                result, _, _ = run_claude(call, token)
                try:
                    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", (result or {}).get("result") or "", re.S)
                    v = json.loads(blocks[-1])
                    if all(letter in v["sets"] and len(v["sets"][letter]["q"]) == nq
                           and all(float(x) in (0, 0.5, 1) for x in v["sets"][letter]["q"]) for letter in letters):
                        verdict = v
                        break
                except (IndexError, ValueError, KeyError, TypeError) as e:
                    print(f"scorer retry {call['id']}: {e}", file=sys.stderr)
            if verdict is None:
                raise RuntimeError(f"{call['id']}: no valid scorer verdict")
            key_errors += [f"scorer{s}: {e}" for e in verdict.get("key_errors", [])]
            for letter, (k, arm, _) in zip(letters, batch):
                out[k].append(verdict["sets"][letter])
                guesses.append({"scorer": s, "arm": arm, "set": k, "guess": verdict["sets"][letter].get("tool_guess")})
    return out, key_errors, guesses


def run(a):
    bank = Path(a.bank).expanduser().resolve()
    outdir = Path(a.out).expanduser().resolve()
    tdir = outdir / "transcripts"
    tdir.mkdir(parents=True, exist_ok=True)
    arms = [x for x in (a.arms or "R,L,L0").split(",") if x]
    got = subprocess.run([CLAUDE_CLI, "--version"], capture_output=True, text=True).stdout
    if not got.startswith(CLAUDE_VERSION) and not a.analyze:
        ve.die(f"Claude Code {CLAUDE_VERSION} expected at {CLAUDE_CLI}, found {got.strip()!r}")
    bins = dict(b.split("=", 1) for b in a.bin)
    for arm in arms:
        if ARMS[arm]["lessence"] and not Path(bins.get(arm, "")).is_file():
            ve.die(f"--bin {arm}=PATH missing")
    logs = a.logs.split(",") if a.logs else sorted(p.name for p in bank.iterdir() if (p / "key.md").is_file())
    for log in logs:
        qs, types = questions_of(bank, log)
        if not a.legacy and (len(qs) != 8 or types != ["root-cause", "root-cause", "change", "change",
                                                         "count", "count", "rare", "rare"]):
            ve.die(f"{log}: questions.md must hold 8 typed questions, got {types}")
    # one work dir per run (copies of the logs, staged binaries, scorer dirs), removed when the run ends:
    # normally, on an exception, on Ctrl-C, SIGTERM or SIGHUP. It sits under ~/.local/share, not /tmp,
    # because the sandbox mounts an empty /tmp. Results and transcripts stay in --out.
    scratch = tempfile.mkdtemp(prefix="e12-", dir=str(ve.ENV_PARENT.parent))
    atexit.register(shutil.rmtree, scratch, True)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda signum, _f: sys.exit(128 + signum))
    try:
        _run_in(a, bank, outdir, logs, arms, bins, scratch, tdir)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _run_in(a, bank, outdir, logs, arms, bins, scratch, tdir):
    token = ve.oauth_token()
    calls = plan(bank, logs, arms, bins, a.runs, scratch, tdir, a.cap_tokens)
    answers = {}
    done_file = outdir / "solves.jsonl"
    if done_file.is_file():
        for line in done_file.read_text().splitlines():
            r = json.loads(line)
            answers[r["id"]] = r
    todo = [c for c in calls if c["id"] not in answers]
    for c in todo:
        stage(c)
    with cf.ThreadPoolExecutor(max_workers=a.jobs) as ex, open(done_file, "a") as fh:
        futs = {ex.submit(solve, c, token): c for c in todo}
        for f in cf.as_completed(futs):
            c = futs[f]
            r = f.result()
            st = ve.tool_stats(c["transcript"], c["log"])
            row = {"id": c["id"], "log": c["log"], "arm": c["arm"], "run": c["run"], "text": r["text"],
                   "failed": r.get("failed"), "timed_out": r.get("timed_out"), "attempts": r.get("attempts"),
                   "seconds": r.get("seconds"), **usage(c["transcript"]), **st,
                   "contaminated": (not ARMS[c["arm"]]["lessence"]) and st["lessence_calls"] > 0,
                   "network_calls": network_calls(c["transcript"])}
            answers[c["id"]] = row
            fh.write(json.dumps(row) + "\n")
            fh.flush()
            print(f"solved {c['id']} ({row['seconds']} s, {row['tokens_total']} tok, lessence_ok {st['lessence_ok']})",
                  file=sys.stderr)

    scores_file = outdir / "scores.json"
    scores = json.loads(scores_file.read_text()) if scores_file.is_file() else {"verdicts": {}, "key_errors": {}, "guesses": {}}
    def score_one(log):
        sets = [(i, r["arm"], redact(r["text"])) for i, r in answers.items() if r["log"] == log and r["arm"] in arms]
        return log, score_log(bank, log, sets, scratch, token, tdir, a.seed, len(questions_of(bank, log)[0]))
    todo_logs = [l for l in logs if l not in scores["verdicts"]]
    with cf.ThreadPoolExecutor(max_workers=max(1, a.jobs // 2)) as ex:
        for log, (v, ke, gs) in ex.map(score_one, todo_logs):
            scores["verdicts"][log] = v
            scores["key_errors"][log] = ke
            scores.setdefault("guesses", {})[log] = gs
            scores_file.write_text(json.dumps(scores, indent=1))
            print(f"scored {log}", file=sys.stderr)
    meta = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "bank": str(bank), "logs": logs,
            "arms": arms, "runs": a.runs, "cap_tokens": a.cap_tokens, "solver": SOLVER, "scorers": SCORERS_SPEC, "sandbox": "bwrap",
            "binaries": {arm: {"path": p, "sha256": hashlib.sha256(Path(p).read_bytes()).hexdigest(),
                               "version": subprocess.run([p, "--version"], capture_output=True, text=True).stdout.strip()}
                         for arm, p in bins.items() if arm in arms},
            "bank_sha256": {log: {f: hashlib.sha256((bank / log / f).read_bytes()).hexdigest()
                                  for f in ["questions.md", "key.md", f"{log}.log", "verification.json"]
                                  if (bank / log / f).is_file()} for log in logs},
            "claude_cli": subprocess.run([CLAUDE_CLI, "--version"], capture_output=True, text=True).stdout.strip(),
            "strata_sha256": (hashlib.sha256((bank / "strata.json").read_bytes()).hexdigest()
                              if (bank / "strata.json").is_file() else None),
            "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    (outdir / "meta.json").write_text(json.dumps(meta, indent=1))
    analyze(outdir, arms, bank)


# ---------------------------------------------------------------- analysis

def per_question(outdir, bank):
    """{(log, arm): {"q": [mean over runs of the per-question score], "tokens": [...], ...}} where a run's
    per-question score is the mean of its scorers' grades."""
    answers = [json.loads(l) for l in (outdir / "solves.jsonl").read_text().splitlines()]
    scores = json.loads((outdir / "scores.json").read_text())["verdicts"]
    rows = []
    for r in answers:
        vs = scores.get(r["log"], {}).get(r["id"])
        if not vs:
            continue
        q = [sum(float(v["q"][i]) for v in vs) / len(vs) for i in range(len(vs[0]["q"]))]
        fc = sum(float(v.get("false_claims") or 0) for v in vs) / len(vs)
        agree = [len({float(v["q"][i]) for v in vs}) == 1 for i in range(len(vs[0]["q"]))]
        rows.append({**r, "q": q, "false_claims": fc, "agree": agree, "grades": [v["q"] for v in vs]})
    return rows


def boot_ci(per_log_vals, stat, n=10000, seed=7):
    """Percentile CI of stat over a cluster bootstrap that resamples logs."""
    rng = random.Random(seed)
    logs = list(per_log_vals)
    bs = []
    for _ in range(n):
        smp = [per_log_vals[rng.choice(logs)] for _ in logs]
        v = stat(smp)
        if v is not None:
            bs.append(v)
    bs.sort()
    return [round(bs[int(0.025 * len(bs))], 4), round(bs[int(0.975 * len(bs)) - 1], 4)] if bs else None


def signflip_p(diffs, n=20000, seed=11):
    """Two-sided paired sign-flip permutation p for the mean of per-log differences."""
    rng = random.Random(seed)
    obs = abs(sum(diffs) / len(diffs))
    hits = 0
    for _ in range(n):
        s = sum(d if rng.random() < 0.5 else -d for d in diffs) / len(diffs)
        hits += abs(s) >= obs - 1e-12
    return round((hits + 1) / (n + 1), 4)


T975 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262,
        10: 2.228, 11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131, 16: 2.120, 17: 2.110, 18: 2.101,
        19: 2.093, 20: 2.086}


def t_ci(xs):
    """Mean and 95% t-interval of per-log values (df = logs - 1)."""
    n = len(xs)
    m = sum(xs) / n
    if n < 2:
        return m, None
    sd = math.sqrt(sum((x - m) ** 2 for x in xs) / (n - 1))
    h = T975.get(n - 1, 1.96) * sd / math.sqrt(n)
    return m, [round(m - h, 4), round(m + h, 4)]


DROPS = {}
OPEN_QS = {4, 6}  # 0-based: question 5 (open count) and 7 (open rare) of an 8-question bank


def dropped(bank, log):
    """0-based indices of questions the blind key verifier marked "drop" (before any test run)."""
    f = Path(bank) / log / "verification.json"
    if not f.is_file():
        return set()
    v = json.loads(f.read_text())
    return {int(k[1:]) - 1 for k, x in v.items() if re.fullmatch(r"q\d+", k) and x == "drop"}


def compare(rows, types_of, a_arm, b_arm, qtype=None, drop_open=False):
    """Difference a - b of the per-question mean score, paired by question, clustered by log.
    Primary interval: t over the per-log mean differences; secondary: cluster bootstrap."""
    per_log = {}
    for log in sorted({r["log"] for r in rows}):
        A = [r for r in rows if r["log"] == log and r["arm"] == a_arm]
        B = [r for r in rows if r["log"] == log and r["arm"] == b_arm]
        if not A or not B:
            continue
        idx = [i for i, t in enumerate(types_of[log]) if (qtype is None or t == qtype) and i not in DROPS.get(log, set())
               and not (drop_open and len(types_of[log]) == 8 and i in OPEN_QS)]
        if not idx:
            continue
        da = [sum(r["q"][i] for r in A) / len(A) for i in idx]
        db = [sum(r["q"][i] for r in B) / len(B) for i in idx]
        per_log[log] = [x - y for x, y in zip(da, db)]
    if not per_log:
        return None
    flat = lambda smp: (lambda xs: sum(xs) / len(xs) if xs else None)([d for ds in smp for d in ds])
    log_means = [sum(v) / len(v) for v in per_log.values()]
    m, tci = t_ci(log_means)
    return {"diff": round(m, 4), "ci95_t": tci, "diff_pooled": round(flat(list(per_log.values())), 4),
            "ci95_bootstrap": boot_ci(per_log, flat), "n_logs": len(per_log),
            "n_questions": sum(len(v) for v in per_log.values()),
            "p_signflip_logs": signflip_p(log_means),
            "per_log": {l: round(sum(v) / len(v), 3) for l, v in per_log.items()}}


def token_ratio(rows, a_arm, b_arm, key="tokens_total"):
    """Geometric mean over logs of mean tokens(a) / mean tokens(b) over all runs, failed ones included;
    95% t-interval on the per-log log-ratios, and the cluster bootstrap."""
    per_log = {}
    for log in sorted({r["log"] for r in rows}):
        A = [r.get(key) or 0 for r in rows if r["log"] == log and r["arm"] == a_arm]
        B = [r.get(key) or 0 for r in rows if r["log"] == log and r["arm"] == b_arm]
        if A and B and sum(A) > 0 and sum(B) > 0:
            per_log[log] = [math.log((sum(A) / len(A)) / (sum(B) / len(B)))]
    if not per_log:
        return None
    gm = lambda smp: math.exp(sum(x[0] for x in smp) / len(smp))
    m, tci = t_ci([v[0] for v in per_log.values()])
    return {"ratio": round(math.exp(m), 4), "ci95_t": [round(math.exp(x), 4) for x in tci] if tci else None,
            "ci95_bootstrap": boot_ci(per_log, gm),
            "per_log": {l: round(math.exp(v[0]), 3) for l, v in per_log.items()}}


def kappa(pairs):
    """Cohen's kappa for two raters over the grades 0, 0.5, 1."""
    if not pairs:
        return None
    cats = [0.0, 0.5, 1.0]
    n = len(pairs)
    po = sum(a == b for a, b in pairs) / n
    pe = sum((sum(a == c for a, _ in pairs) / n) * (sum(b == c for _, b in pairs) / n) for c in cats)
    return round((po - pe) / (1 - pe), 4) if pe < 1 else None


def weighted_kappa(pairs):
    """Quadratic-weighted kappa for two raters over the ordered grades 0, 0.5, 1."""
    if not pairs:
        return None
    cats = [0.0, 0.5, 1.0]
    w = lambda a, b: ((cats.index(a) - cats.index(b)) / 2) ** 2
    n = len(pairs)
    po = sum(w(a, b) for a, b in pairs) / n
    pa = {c: sum(a == c for a, _ in pairs) / n for c in cats}
    pb = {c: sum(b == c for _, b in pairs) / n for c in cats}
    pe = sum(w(x, y) * pa[x] * pb[y] for x in cats for y in cats)
    return round(1 - po / pe, 4) if pe > 0 else None


def holm(ps):
    """Holm-adjusted p-values for a dict name -> p."""
    items = sorted((p, k) for k, p in ps.items() if p is not None)
    out, m, run = {}, len(items), 0.0
    for i, (p, k) in enumerate(items):
        run = max(run, min(1.0, (m - i) * p))
        out[k] = round(run, 4)
    return out


def verdict_of(c, tok):
    """The preregistered decision rule (with addendum B's precedence: Worse, then Better, then Equal)."""
    if not c or not c.get("ci95_t") or not tok or not tok.get("ci95_t"):
        return "undetermined"
    lo, hi = c["ci95_t"]
    if hi < 0:
        return "worse"
    if lo > 0:
        return "better"
    if lo >= -0.05 and tok["ci95_t"][1] <= 0.80:
        return "equal with clearly fewer tokens"
    return "no difference shown"


def analyze(outdir, arms, bank=None):
    outdir = Path(outdir)
    meta = json.loads((outdir / "meta.json").read_text()) if (outdir / "meta.json").is_file() else {}
    bank = Path(bank or meta.get("bank"))
    rows = per_question(outdir, bank)
    logs = sorted({r["log"] for r in rows})
    types_of = {l: questions_of(bank, l)[1] for l in logs}
    DROPS.clear()
    DROPS.update({l: dropped(bank, l) for l in logs})
    excluded_logs = [l for l in logs if len(types_of[l]) - len(DROPS[l]) < 0.75 * len(types_of[l])]
    rows = [r for r in rows if r["log"] not in excluded_logs]
    logs = [l for l in logs if l not in excluded_logs]
    keep = {l: [i for i in range(len(types_of[l])) if i not in DROPS[l]] for l in logs}
    for r in rows:  # dropped questions leave every number, not only the comparisons
        r["q_all"], r["grades_all"] = r["q"], r["grades"]
        r["q"] = [r["q"][i] for i in keep[r["log"]]]
        r["grades"] = [[g[i] for i in keep[r["log"]]] for g in r["grades"]]
    types_of = {l: [types_of[l][i] for i in keep[l]] for l in logs}
    DROPS.clear()
    res = {"arms": {}, "comparisons": {}, "excluded_logs": excluded_logs,
           "dropped_questions": {l: sorted(i + 1 for i in dropped(bank, l)) for l in logs if dropped(bank, l)},
           "runs_with_partial_usage": sum(bool(r.get("usage_partial")) for r in rows)}
    for arm in arms:
        rs = [r for r in rows if r["arm"] == arm]
        if not rs:
            continue
        allq = [x for r in rs for x in r["q"]]
        res["arms"][arm] = {
            "runs": len(rs), "failed_runs": sum(bool(r.get("failed")) for r in rs),
            "timed_out": sum(bool(r.get("timed_out")) for r in rs),
            "contaminated": sum(bool(r.get("contaminated")) for r in rs),
            "lessence_not_run": sum(1 for r in rs if ARMS[arm]["lessence"] and not r.get("lessence_ok")),
            "mean_q": round(sum(allq) / len(allq), 4),
            "per_type": {t: round(sum(r["q"][i] for r in rs for i, tt in enumerate(types_of[r["log"]]) if tt == t)
                                  / max(1, sum(1 for r in rs for tt in types_of[r["log"]] if tt == t)), 4) for t in TYPES},
            "per_log": {l: round(sum(sum(r["q"]) / len(r["q"]) for r in rs if r["log"] == l)
                                 / max(1, sum(1 for r in rs if r["log"] == l)), 4) for l in logs},
            "false_claims_per_run": round(sum(r["false_claims"] for r in rs) / len(rs), 3),
            "tokens_total_mean": round(sum(r.get("tokens_total") or 0 for r in rs) / len(rs)),
            "tokens_weighted_mean": round(sum(r.get("tokens_weighted") or 0 for r in rs) / len(rs)),
            "seconds_mean": round(sum(r["seconds"] or 0 for r in rs) / len(rs), 1),
            "tool_calls_mean": round(sum(r["tool_calls"] for r in rs) / len(rs), 1),
            "capped_runs": sum(bool(r.get("capped")) for r in rs),
            "tokens_stream_mean": round(sum(r.get("tokens_stream") or 0 for r in rs) / len(rs)),
            "usage_partial_runs": sum(bool(r.get("usage_partial")) for r in rs),
            "network_runs": sum(bool(r.get("network_calls")) for r in rs),
            **({"tokens_at_cut_mean": round(sum(r["tokens_at_cut"] or 0 for r in cr) / len(cr)),
                "overshoot_mean": round(sum((r["tokens_at_cut"] or 0) - (meta.get("cap_tokens") or 0) for r in cr) / len(cr)),
                "tokens_final_turn_mean": round(sum(r["tokens_final_turn"] or 0 for r in cr) / len(cr))}
               if (cr := [r for r in rs if r.get("capped")]) else {})}
    pairs = [(float(r["grades"][0][i]), float(r["grades"][1][i])) for r in rows if len(r["grades"]) == 2
             for i in range(len(r["q"]))]
    res["scorer_agreement"] = round(sum(a == b for a, b in pairs) / len(pairs), 4) if pairs else None
    res["scorer_kappa"] = kappa(pairs)
    res["scorer_kappa_weighted"] = weighted_kappa(pairs)
    sc = json.loads((outdir / "scores.json").read_text())
    gs = [g for v in sc.get("guesses", {}).values() for g in v]
    if gs:
        has = lambda g: ARMS[g["arm"]]["lessence"]
        decided = [g for g in gs if g["guess"] in ("summariser", "plain")]
        res["arm_guess"] = {"guesses": len(gs), "decided": len(decided),
                            "correct_of_decided": round(sum((g["guess"] == "summariser") == has(g) for g in decided)
                                                        / max(1, len(decided)), 4)}
        capped_ids = {r["id"] for r in rows if r.get("capped")}
        for name, sel in (("capped", lambda g: g.get("set") in capped_ids), ("not_capped", lambda g: g.get("set") not in capped_ids)):
            d = [g for g in decided if sel(g)]
            res["arm_guess"][name] = {"decided": len(d), "correct": round(sum((g["guess"] == "summariser") == has(g) for g in d) / max(1, len(d)), 4)}
    for a_arm, b_arm in [("L", "R"), ("L0", "R"), ("C", "R"), ("L", "L0"), ("L", "C"), ("P", "R"), ("P", "L")]:
        if a_arm not in arms or b_arm not in arms:
            continue
        c = {"all": compare(rows, types_of, a_arm, b_arm),
             "all_without_open_count_and_rare": compare(rows, types_of, a_arm, b_arm, drop_open=True)}
        for t in TYPES:
            c[t] = compare(rows, types_of, a_arm, b_arm, t)
        c["per_type_p_holm"] = holm({t: (c[t] or {}).get("p_signflip_logs") for t in TYPES})
        c["tokens_total_ratio"] = token_ratio(rows, a_arm, b_arm)
        c["tokens_weighted_ratio"] = token_ratio(rows, a_arm, b_arm, "tokens_weighted")
        if b_arm == "R" and not meta.get("cap_tokens"):  # a capped study reads only its own cap_verdict
            c["verdict"] = verdict_of(c["all"], c["tokens_total_ratio"])
        res["comparisons"][f"{a_arm}-{b_arm}"] = c
    if meta.get("cap_tokens"):  # the 2026-12-08 cap study's bar: both lower bounds above 0
        lr, lc = (res["comparisons"].get(k, {}).get("all") for k in ("L-R", "L-C"))
        if lr and lc and lr.get("ci95_t") and lc.get("ci95_t"):
            res["cap_verdict"] = ("pass: L more accurate than R and than C" if lr["ci95_t"][0] > 0 and lc["ci95_t"][0] > 0
                                  else "fail: not shown that L is more accurate than both R and C")
        else:
            res["cap_verdict"] = "undetermined"
    if "P" in arms:  # the 2026-12-09 study's bar: lessence+ above R and above L, both lower bounds above 0
        pr, pl = (res["comparisons"].get(k, {}).get("all") for k in ("P-R", "P-L"))
        res.pop("cap_verdict", None)
        if pr and pl and pr.get("ci95_t") and pl.get("ci95_t"):
            res["plus_verdict"] = ("pass: lessence+ more accurate than R and than L"
                                   if pr["ci95_t"][0] > 0 and pl["ci95_t"][0] > 0
                                   else "fail: not shown that lessence+ is more accurate than both R and L")
        else:
            res["plus_verdict"] = "undetermined"
        strata_file = Path(bank) / "strata.json" if bank else None
        if not (strata_file and strata_file.is_file()):
            res["strata"] = "missing"
        else:  # preregistered secondary analysis H2
            strata = json.loads(strata_file.read_text())
            res["strata"] = {}
            for name, logs_in in strata.items():
                sub = [r for r in rows if r["log"] in logs_in]
                res["strata"][name] = {"logs": logs_in, **{f"{a}-{b}": compare(sub, types_of, a, b)
                                                           for a, b in (("P", "R"), ("P", "L"), ("L", "R"))}}
    (outdir / "analysis.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bank")
    ap.add_argument("--out")
    ap.add_argument("--arms", help="default R,L,L0 for a run; for --analyze, the run's own arms")
    ap.add_argument("--bin", action="append", default=[])
    ap.add_argument("--logs")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--seed", default="2026-12-07")
    ap.add_argument("--legacy", action="store_true", help="accept 4-question dev banks (Q1 count, Q2 root-cause, Q3 rare, Q4 change)")
    ap.add_argument("--analyze", metavar="OUT_DIR")
    ap.add_argument("--cap-tokens", type=int, help="hard token budget per solver run (2026-12-08 cap study)")
    a = ap.parse_args()
    if a.analyze:
        meta = json.loads((Path(a.analyze) / "meta.json").read_text())
        analyze(a.analyze, a.arms.split(",") if a.arms else meta["arms"], a.bank)
        return 0
    run(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
