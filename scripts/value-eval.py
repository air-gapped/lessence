#!/usr/bin/env python3
"""Value eval: does lessence help an agent understand a log? (beads lessence-q9k0, lessence-w690)

Per log in examples/value-eval/<log>/ (questions.md, key.md; the list is read
at run time) and examples/originals/<log>.log: solver runs per arm (see ARMS:
R shell only, C shell plus a method guide, S lessence plus the skill, D
lessence with no skill, and the S format arms), then blind scorers per log and
solver model over shuffled answer sets. Writes target/gate/value.json, prints
a table per arm and the bar of docs/decisions/lessence-w690.md. --preview
lists every call with a cost estimate and spends no tokens.

Every claude call is isolated per the claude-code-ci-harness method: env -i,
fresh HOME and empty CLAUDE_CONFIG_DIR, --safe-mode, --setting-sources "",
--strict-mcp-config with an empty server list, hooks disabled,
--permission-mode auto (VE_PERMISSION_MODE overrides), and only the tools the arm allows. Credentials:
CLAUDE_CODE_OAUTH_TOKEN from the environment or
~/.config/lessence/value-eval.env; never an API key.
"""
import argparse, concurrent.futures as cf, hashlib, json, os, random, re, shutil, stat
import subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import script_limits  # memory ceiling

ROOT = Path(__file__).resolve().parent.parent
BANK = ROOT / "examples" / "value-eval"
ORIGINALS = ROOT / "examples" / "originals"
OUT = ROOT / "target" / "gate" / "value.json"
ENV_FILE = Path.home() / ".config" / "lessence" / "value-eval.env"
ENV_PARENT = Path.home() / ".local" / "share" / "lessence" / "value-eval" / "envs"
EVAL_DIR = Path(__file__).resolve().parent / "value-eval"
AFTER_RUN = Path.home() / ".local" / "share" / "lessence" / "value-eval" / "value-after2.json"
CLIP_CHARS = 400        # S-clip: every map line cut in place at this many characters
SETS_PER_SCORER = 9     # answer sets one scorer call grades

SOLVER = {"model": "claude-sonnet-5-5", "effort": "medium"}
RELEASE_SOLVER = {"model": "claude-haiku-5-5", "effort": "low"}
SCORER = {"model": "claude-opus-5-5", "effort": None}
RUNS_PER_GROUP = 3
TIMEOUT_S = 1800

TEXT_TOOLS = ["grep", "awk", "sort", "uniq", "wc", "head", "tail", "sed", "jq", "cut", "ls", "echo", "printf", "tr"]
BASE_TOOLS = ["Read", "Grep", "Glob"] + [f"Bash({c}:*)" for c in TEXT_TOOLS]
LESSENCE_TOOLS = ["Bash(lessence:*)", "Bash(./lessence:*)"]
SCORER_TOOLS = BASE_TOOLS

# Every arm: same model, budget, harness and prompt; only "forced" differs.
# lessence: the binary is on PATH; skill: lessence --skill as system prompt;
# guide: a file under scripts/value-eval as system prompt; wrapper: a command
# staged beside lessence and allowed for that arm (eval material, not product).
ARMS = {
    "R": {"lessence": False},
    "C": {"lessence": False, "guide": "guide-c.md"},
    "S": {"lessence": True, "skill": True},
    "D": {"lessence": True, "forced": "The command `lessence` is installed on PATH."},
    "S-json": {"lessence": True, "skill": True,
               "forced": "For your first look at the log run `lessence --format json ./{log}.log`, "
                         "not the default text map. Read its stdout directly: no redirect to a file and no "
                         "pipe (the sandbox refuses them)."},
    "S-page": {"lessence": True, "skill": True, "wrapper": "lessence-page",
               "forced": "For your first look at the log run `lessence-page ./{log}.log` (a bounded "
                         "page of new, stopped, steady and rare events, built from lessence's JSON), "
                         "not plain lessence."},
    "S-clip": {"lessence": True, "skill": True, "wrapper": "lessence-clip",
               "forced": "For your first look at the log run `lessence-clip ./{log}.log` (the lessence "
                         "map with each line clipped at {clip} characters), not plain lessence."},
    "S-keys": {"lessence": True, "skill": True, "wrapper": "lessence-keys",
               "forced": "For your first look at the log run `lessence-keys ./{log}.log` (JSON records mapped by "
                         "their keys and message text, the other lines by lessence), not plain lessence."},
    "S-fields": {"lessence": True, "skill": True, "wrapper": "lessence-fields",
                 "forced": "For your first look at the log run `lessence-fields ./{log}.log` (JSON records mapped by "
                           "their keys, few-valued fields and message text, the other lines by lessence), not plain lessence."},
    "S-shape": {"lessence": True, "skill": True, "wrapper": "lessence-shape",
                "forced": "For your first look at the log run `lessence-shape ./{log}.log` (each JSON record shown as JSON "
                          "with its values replaced by their kind, level and message kept, the other lines by lessence), not plain lessence."},
    "S-shape-bare": {"lessence": True, "skill": True, "wrapper": "lessence-shape-bare",
                     "forced": "For your first look at the log run `lessence-shape-bare ./{log}.log` (each JSON record shown as JSON "
                               "with its values replaced by their kind, level and message kept, the other lines by lessence), not plain lessence."},
    "S-keymap": {"lessence": True, "skill": True, "wrapper": "lessence-keymap",
                 "forced": "For your first look at the log run `lessence-keymap ./{log}.log`, not plain lessence."},
    "S-stream": {"lessence": True, "skill": True,
                 "forced": "For your first look at the log run `lessence --no-report -q ./{log}.log` "
                           "(the folded lines in log order), not the default map."},
}
DEFAULT_ARMS = "R,C,S"

SOLVER_PROMPT = """You are investigating the log file ./{log}.log in this directory.
Answer every question below. Give counts and timestamps where asked, and
say how you established each answer. Only state what the log supports.
{forced}
{questions}
"""

SCORER_PROMPT = """You are grading answer sets to questions about the log ./{log}.log.
The answer key is ./key.md (with the shell commands that prove it); the
questions are ./questions.md; the answer sets are ./set-*.md. Next to each
set, ./calls-<letter>.md lists that solver's reads of the raw log in order,
with the log line numbers they returned. When a set and the key disagree, settle it by
shell on the log. If the key itself is wrong, say so.

Score each question of questions.md as 0, 0.5 or 1, in order; "total" is
their sum. Where the key says the log cannot answer a question, a set that
says the log cannot tell earns full credit. Q1 recall = error/warning kinds
in the key that the set names; Q3 recall = rare events in the key that the
set names (give [0, 0] when the questions have no such question).

A false claim is a statement the log contradicts. Also report, per set:
- false_absence_claims: the false claims that say something never happens,
  does not occur or is absent when the log has it (these also count in
  false_claims);
- false_count_claims: every false claim that states a number of lines or
  events, with the number the set claimed as an integer;
- map_only_answers: the answers whose fact no raw read listed in
  calls-<letter>.md covers (those files list only the solver's reads of the
  raw log; every other tool call is only counted).

End your reply with exactly one fenced json block:
{{"sets": {{"A": {{"q": [one score per question], "total": n, "q1_recall": [found, of],
"q3_recall": [found, of], "false_claims": n, "false_claim_list": ["..."],
"false_absence_claims": n, "false_absence_list": ["..."],
"false_count_claims": [{{"claim": "...", "claimed": n}}],
"map_only_answers": n, "map_only_list": ["Q2: ..."]}}, ...}},
"key_errors": ["..."]}}
"""


def die(msg):
    print(f"value-eval: {msg}", file=sys.stderr)
    sys.exit(2)


def oauth_token():
    tok = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "").strip()
    if not tok and ENV_FILE.is_file():
        if ENV_FILE.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            die(f"{ENV_FILE} must be mode 0600")
        for line in ENV_FILE.read_text().splitlines():
            m = re.match(r"\s*(?:export\s+)?CLAUDE_CODE_OAUTH_TOKEN=(.*)$", line)
            if m:
                tok = m.group(1).strip().strip("'\"")
    if not tok:
        die("no CLAUDE_CODE_OAUTH_TOKEN. Run `claude setup-token` in a separate terminal and put "
            f"CLAUDE_CODE_OAUTH_TOKEN=<token> in {ENV_FILE} (mode 0600), or export it. "
            "An API key is never used.")
    return tok


def claude_args(model, effort, tools, cfg, system_prompt_file=None):
    args = ["-p", "--model", model, "--output-format", "stream-json", "--verbose",
            "--no-session-persistence", "--safe-mode", "--disable-slash-commands",
            "--setting-sources", "",
            "--strict-mcp-config", "--mcp-config", str(cfg / "mcp.json"),
            "--settings", str(cfg / "settings.json"),
            "--permission-mode", os.environ.get("VE_PERMISSION_MODE", "auto"),
            "--tools", ",".join(sorted({t.split("(")[0] for t in tools})),
            "--allowed-tools", *tools, "--disallowed-tools", "mcp__*", "--no-chrome"]
    if effort:
        args += ["--effort", effort]
    if system_prompt_file:
        args += ["--append-system-prompt-file", system_prompt_file]
    return args


def run_claude(call, token):
    cli = shutil.which("claude") or die("claude not found on PATH")
    cli = os.path.realpath(cli)
    ENV_PARENT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ve-env-", dir=ENV_PARENT) as envdir:
        env_root = Path(envdir)
        for d in ["home", "config", "xdg-config", "xdg-data", "xdg-state", "xdg-cache", "tmp"]:
            (env_root / d).mkdir()
        (env_root / "mcp.json").write_text('{"mcpServers":{}}\n')
        (env_root / "settings.json").write_text('{"disableAllHooks":true}\n')
        env = {
            "HOME": f"{envdir}/home", "CLAUDE_CONFIG_DIR": f"{envdir}/config",
            "XDG_CONFIG_HOME": f"{envdir}/xdg-config", "XDG_DATA_HOME": f"{envdir}/xdg-data",
            "XDG_STATE_HOME": f"{envdir}/xdg-state", "XDG_CACHE_HOME": f"{envdir}/xdg-cache",
            "TMPDIR": f"{envdir}/tmp",
            "PATH": ":".join(([call["bin_dir"]] if call.get("bin_dir") else [])
                             + [os.path.dirname(cli), "/usr/local/bin", "/usr/bin", "/bin"]),
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TERM": "dumb", "NO_COLOR": "1", "CI": "1",
            "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
            "ANTHROPIC_API_KEY": "", "CLAUDE_CODE_OAUTH_TOKEN": token,
        }
        args = claude_args(call["model"], call["effort"], call["tools"], env_root,
                           call.get("system_prompt_file"))
        t0 = time.monotonic()
        p = subprocess.run([cli, *args], input=call["prompt"], cwd=call["workdir"], env=env,
                           capture_output=True, text=True, timeout=TIMEOUT_S)
        wall = time.monotonic() - t0
    Path(call["transcript"]).parent.mkdir(parents=True, exist_ok=True)
    Path(call["transcript"]).write_text(p.stdout)
    result = None
    for line in p.stdout.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "result":
            result = ev
    if not result or result.get("is_error") or not (result.get("result") or "").strip():
        raise RuntimeError(f"{call['id']}: no successful result (exit {p.returncode}); "
                           f"transcript {call['transcript']}")
    return result_of(result, wall)


def result_of(result, wall=0.0):
    """Final answer, tokens and seconds from a stream-json result event."""
    u = result.get("usage", {})
    io = sum(u.get(k, 0) or 0 for k in ["input_tokens", "output_tokens"])
    cache = sum(u.get(k, 0) or 0 for k in ["cache_creation_input_tokens", "cache_read_input_tokens"])
    return {"text": result["result"], "tokens": io + cache, "tokens_io": io, "tokens_cache": cache,
            "seconds": round(result.get("duration_ms", wall * 1000) / 1000, 1)}


def from_transcript(path):
    """A finished solver run read back from its transcript, or None."""
    p = Path(path)
    if not p.is_file():
        return None
    result = None
    for line in p.read_text().splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "result":
            result = ev
    if not result or result.get("is_error") or not (result.get("result") or "").strip():
        return None
    return result_of(result)


RAW_TOOLS = {"grep", "egrep", "rg", "sed", "awk", "head", "tail"}
PIPE_SINKS = {"head", "tail", "grep", "egrep", "rg"}
CUT_SINKS = {"head", "tail", "cut"}
LESSENCE_PROGS = {"lessence", "lessence-page", "lessence-clip", "lessence-keys", "lessence-fields", "lessence-shape", "lessence-shape-bare", "lessence-keymap"}
USAGE_KEYS = ["input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"]


def _prog(stage):
    """The program a pipeline stage runs, without env assignments or a path."""
    words = [w for w in stage.strip().split() if not re.match(r"^\w+=", w)]
    return os.path.basename(words[0]) if words else ""


def classify(b, logfile):
    """(runs lessence, reads the raw log, pipes lessence into a filter, cuts it) for one tool_use."""
    inp = b.get("input") or {}
    if b.get("name") in ("Read", "Grep"):
        return False, logfile in str(inp.get("file_path") or inp.get("path") or ""), False, False
    if b.get("name") != "Bash":
        return False, False, False, False
    runs = raw = piped = cut = False
    for seg in re.split(r"&&|\|\||;|\n", inp.get("command") or ""):
        stages = [_prog(s) for s in re.split(r"(?<!\|)\|(?!\|)", seg)]
        hit = [i for i, s in enumerate(stages) if s in LESSENCE_PROGS]
        if hit:
            runs = True
            after = stages[hit[0] + 1:]
            piped |= any(s in PIPE_SINKS for s in after)
            cut |= any(s in CUT_SINKS for s in after)
        if stages and stages[0] not in LESSENCE_PROGS and logfile in seg \
                and any(s in RAW_TOOLS for s in stages):
            raw = True
    return runs, raw, piped, cut


def _result_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(x.get("text", "") if isinstance(x, dict) else str(x) for x in content)
    return "" if content is None else str(content)


def transcript(path, log):
    """The tool calls of a stream-json transcript in order, each with what it
    returned and the tokens spent up to and including the message that made it."""
    p = Path(path)
    if not p.is_file():
        return []
    events = []
    for line in p.read_text().splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    results = {}
    for ev in events:
        if ev.get("type") != "user":
            continue
        for b in (ev.get("message") or {}).get("content") or []:
            if isinstance(b, dict) and b.get("type") == "tool_result":
                text = _result_text(b.get("content"))
                failed = bool(b.get("is_error")) or "Permission to use" in text or "has been denied" in text
                results[b.get("tool_use_id")] = (text, failed)
    calls, seen, spent = [], set(), 0
    for ev in events:
        if ev.get("type") != "assistant":
            continue
        msg = ev.get("message") or {}
        mid = msg.get("id")
        if mid is None or mid not in seen:  # one message streams as one event per content block
            seen.add(mid)
            u = msg.get("usage") or {}
            spent += sum(u.get(k, 0) or 0 for k in USAGE_KEYS)
        for b in msg.get("content") or []:
            if not isinstance(b, dict) or b.get("type") != "tool_use":
                continue
            text, failed = results.get(b.get("id"), ("", False))
            runs, raw, piped, cut = classify(b, f"{log}.log")
            calls.append({"block": b, "result": text, "failed": failed, "tokens": spent,
                          "lessence": runs, "raw": raw, "piped": piped, "cut": cut})
    return calls


def tool_stats(path, log):
    """How a solver used its tools, read from its stream-json transcript."""
    calls = transcript(path, log)
    return {"tool_calls": len(calls), "lessence_calls": sum(c["lessence"] for c in calls),
            "lessence_ok": sum(c["lessence"] and not c["failed"] for c in calls),
            "raw_reads": sum(c["raw"] for c in calls),
            "piped_lessence": any(c["piped"] for c in calls)}


NUMBER = r"\d{1,3}(?:,\d{3})+(?!\d)|\d+"


def decisive_lines(log):
    """{line number: line text} for every "Decisive lines:" entry of the key,
    the text taken from the log by number. Ranges (A-B) are capped at 50 lines."""
    key = BANK / log / "key.md"
    nums = set()
    for m in re.finditer(r"Decisive lines?:?\s*(.*)", key.read_text() if key.is_file() else "", re.I):
        # notes in parentheses and any sentence after the list are prose, not line numbers
        spec = re.split(r"\.\s", re.sub(r"\([^)]*\)", "", m.group(1)) + " ")[0]
        spec = re.sub(r"\bQ\d+\w*", "", spec)
        for a, b in re.findall(rf"L?({NUMBER})(?:\s*[-–]\s*L?({NUMBER}))?", spec):
            lo = int(a.replace(",", ""))
            hi = int(b.replace(",", "")) if b else lo
            nums.update(range(lo, hi + 1) if lo <= hi <= lo + 50 else {lo, hi})  # a long range: its ends
    out = {}
    if nums:
        with open(ORIGINALS / f"{log}.log", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if i in nums:
                    out[i] = line.rstrip("\n")
                if i >= max(nums):
                    break
    return out


def map_counts(text):
    """Every group count a lessence output states: text map, top list, stream and JSON."""
    nums = set()
    for pat in [r"\[(\d[\d,]*)x\]", r'"count":\s*(\d+)', r"^\s*[\d.]+%\s+(\d[\d,]*)\s"]:
        nums.update(int(m.group(1).replace(",", "")) for m in re.finditer(pat, text, re.M))
    for m in re.finditer(r"\[\+(\d[\d,]*) similar", text):  # stream: first and last shown around it
        n = int(m.group(1).replace(",", ""))
        nums.update([n, n + 2])
    return nums


def follow_up_aim(cmd, maps):
    """What from the map a command uses: "line" (an L<n> number), "group" (an id)
    or "words" (a quoted literal of the map); None when it uses nothing of it."""
    for n in set(re.findall(r"\d+", cmd)):
        if re.search(rf"\bL{n}\b", maps):
            return "line"
    for t in re.findall(r"\bid\s*[=:]\s*(\d+)|\.id\s*==\s*(\d+)|\"id\"\s*:\s*(\d+)", cmd):
        n = next(x for x in t if x)
        if f"id={n}" in maps or f'"id":{n},' in maps:
            return "group"
    for a, b in re.findall(r"'([^']{6,})'|\"([^\"]{6,})\"", cmd):
        lit = (a or b).replace("\\", "")
        if lit in maps and not lit.endswith(".log"):
            return "words"
    return None


def run_metrics(path, log, decisive):
    """The follow-up measures of one solver run (bead lessence-w690, points 4 and 9)."""
    calls = transcript(path, log)
    ok = [i for i, c in enumerate(calls) if c["lessence"] and not c["failed"]]
    first = ok[0] if ok else None
    maps = "\n".join(calls[i]["result"] for i in ok)
    m = {"read_raw_after_lessence": None if first is None else any(c["raw"] for c in calls[first + 1:]),
         "cut_lessence": any(c["cut"] for c in calls if c["lessence"]),
         "first_followup_aimed": None, "first_followup_kind": None}
    if first is not None and first + 1 < len(calls):
        inp = calls[first + 1]["block"].get("input") or {}
        kind = follow_up_aim(inp.get("command") or json.dumps(inp), maps)
        m["first_followup_aimed"], m["first_followup_kind"] = kind is not None, kind
    needles = {n: t.strip()[:200] for n, t in decisive.items() if len(t.strip()) >= 12}
    seen_at = {}
    for i, c in enumerate(calls):
        for n, s in needles.items():
            if n not in seen_at and s in c["result"]:
                seen_at[n] = i
    last = max(seen_at.values()) if needles and len(seen_at) == len(needles) else None
    m.update({"decisive_total": len(needles), "decisive_seen": len(seen_at),
              "decisive_reached": bool(seen_at) if needles else None,
              "calls_to_decisive": None if last is None else last + 1,
              "tokens_to_decisive": None if last is None else calls[last]["tokens"]})
    return m, map_counts(maps)


def call_summary(path, log):
    """The tool calls a scorer sees next to a set: what ran and how much came back."""
    """Only the reads of the raw log are listed, in one format for every arm, so
    the summary cannot tell the scorer which arm a set came from; every other
    call (lessence, wrappers, ls, ...) is only counted."""
    lines, other = [], 0
    for c in transcript(path, log):
        if not c["raw"] or c["lessence"]:
            other += 1
            continue
        b = c["block"]
        inp = b.get("input") or {}
        what = inp.get("command") or json.dumps({k: v for k, v in inp.items() if k != "description"})
        what = " ".join(str(what).split())
        what = what if len(what) <= 300 else what[:300] + " …"
        res = c["result"]
        nums = sorted({int(n) for n in re.findall(r"(?m)^\s*(\d+)[:\t→-]", res)})
        span = f"; log lines {nums[0]}-{nums[-1]} ({len(nums)} numbered)" if nums else ""
        lines.append(f"{len(lines) + 1}. raw read: {what}  -> {res.count(chr(10)) + bool(res)} lines"
                     f"{span}{' (error)' if c['failed'] else ''}")
    return "\n".join(lines or ["(no raw reads of the log)"]) + f"\nother tool calls: {other}\n"


def stats_only(tdir):
    """Tool use per transcript in DIR; spends no tokens."""
    print(f"{'transcript':<48} {'tools':>5} {'lessence':>8} {'ok':>4} {'raw':>4} piped")
    failed = False
    for t in sorted(Path(tdir).expanduser().glob("*.ndjson")):
        if re.search(r"-score\d*$", t.stem):
            continue
        log = t.stem.split("-claude-")[0]
        s = tool_stats(t, log)
        bad = re.search(r"-S(-[a-z]+)?\d+$", t.stem) and s["lessence_ok"] == 0
        print(f"{t.stem:<48} {s['tool_calls']:>5} {s['lessence_calls']:>8} {s['lessence_ok']:>4} "
              f"{s['raw_reads']:>4} {'yes' if s['piped_lessence'] else 'no'}"
              + ("  \033[31mFAIL S run did not execute lessence\033[0m" if bad else ""))
        failed |= bool(bad)
    return 1 if failed else 0


def plan(logs, arms, release, lessence_bin, scratch, runs, tdir):
    """Solver workdirs hold the log, and lessence for the lessence arms; nothing else."""
    solvers = [SOLVER] + ([RELEASE_SOLVER] if release else [])
    skill = (subprocess.run([lessence_bin, "--skill"], capture_output=True, text=True).stdout
             if Path(lessence_bin).is_file() else "<lessence --skill output>")
    skill_file = Path(tempfile.mkdtemp(prefix="ve-skill-")) / "skill.md"
    skill_file.write_text(skill)
    calls = []
    for log in logs:
        questions = (BANK / log / "questions.md").read_text()
        for s in solvers:
            for arm in arms:
                spec = ARMS[arm]
                forced = spec.get("forced", "").format(log=log, clip=CLIP_CHARS)
                system = (str(skill_file) if spec.get("skill")
                          else str(EVAL_DIR / spec["guide"]) if spec.get("guide") else None)
                tools = (BASE_TOOLS + (LESSENCE_TOOLS if spec["lessence"] else [])
                         + ([f"Bash({spec['wrapper']}:*)"] if spec.get("wrapper") else []))
                for run in range(1, runs + 1):
                    calls.append({
                        "id": f"{log}/{s['model']}/{arm}{run}", "log": log, "group": arm, "arm": arm,
                        "run": run, "model": s["model"], "effort": s["effort"], "tools": tools,
                        "workdir": tempfile.mkdtemp(prefix="ve-", dir=scratch),
                        "transcript": str(Path(tdir) / f"{log}-{s['model']}-{arm}{run}.ndjson"),
                        "prompt": SOLVER_PROMPT.format(log=log, forced=f"\n{forced}\n" if forced else "",
                                                       questions=questions),
                        "system_prompt_file": system, "wrapper": spec.get("wrapper"),
                        "files": [str(ORIGINALS / f"{log}.log")] + ([lessence_bin] if spec["lessence"] else []),
                        "bin_dir": tempfile.mkdtemp(prefix="ve-bin-", dir=scratch) if spec["lessence"] else None,
                    })
    return calls


WRAPPERS = {  # eval material: each runs the binary under test and reshapes its output
    "lessence-page": ("page.py", '"{real}" --format json "$@" | python3 -I "{bd}/page.py"'),
    "lessence-clip": ("clip.py", '"{real}" "$@" 2>&1 | python3 -I "{bd}/clip.py" ' + str(CLIP_CHARS)),
    "lessence-keys": ("fields.py", 'python3 -I "{bd}/fields.py" keys "{real}" "$@" 2>&1'),
    "lessence-fields": ("fields.py", 'python3 -I "{bd}/fields.py" fields "{real}" "$@" 2>&1'),
    "lessence-shape": ("skeleton.py", 'python3 -I "{bd}/skeleton.py" "{real}" "$@" 2>&1'),
    "lessence-keymap": ("keymap.py", 'python3 -I "{bd}/keymap.py" "{real}" "$@" 2>&1'),
    "lessence-shape-bare": ("skeleton.py", 'python3 -I "{bd}/skeleton.py" "{real}" "$1" --bare 2>&1'),
}


def stage(call):
    for f in call["files"]:
        shutil.copy2(f, Path(call["workdir"]) / Path(f).name)
    if call.get("bin_dir"):  # solvers type bare "lessence": the binary under test is first on PATH
        bd = Path(call["bin_dir"])
        shutil.copy2(call["files"][-1], bd / "lessence")
        if call.get("wrapper"):
            helper, cmd = WRAPPERS[call["wrapper"]]
            shutil.copy2(EVAL_DIR / helper, bd / helper)
            w = bd / call["wrapper"]
            w.write_text("#!/bin/sh\n" + cmd.format(real=bd / "lessence", bd=bd) + "\n")
            w.chmod(0o755)


def score_log(log, model, answers, scratch, token, tdir):
    """Blind scoring in shuffled batches of SETS_PER_SCORER; the set-letter to
    arm map stays in this process, never on disk. answers: (arm, run, text, transcript)."""
    order = answers[:]
    random.shuffle(order)
    verdicts, by_set, key_errors = {}, {}, []
    for k in range(0, len(order), SETS_PER_SCORER):
        batch, n = order[k:k + SETS_PER_SCORER], k // SETS_PER_SCORER + 1
        letters = [chr(ord("A") + i) for i in range(len(batch))]
        wd = Path(tempfile.mkdtemp(prefix="ve-score-", dir=scratch))
        shutil.copy2(ORIGINALS / f"{log}.log", wd / f"{log}.log")
        shutil.copy2(BANK / log / "key.md", wd / "key.md")
        shutil.copy2(BANK / log / "questions.md", wd / "questions.md")
        for letter, (_, _, text, tpath) in zip(letters, batch):
            (wd / f"set-{letter}.md").write_text(text)
            (wd / f"calls-{letter}.md").write_text(call_summary(tpath, log))
        call = {"id": f"{log}/{model}/score{n}", "model": SCORER["model"], "effort": SCORER["effort"],
                "tools": SCORER_TOOLS, "workdir": str(wd),
                "transcript": str(Path(tdir) / f"{log}-{model}-score{n}.ndjson"),
                "prompt": SCORER_PROMPT.format(log=log)}
        res = run_claude(call, token)
        blocks = re.findall(r"```json\s*(\{.*?\})\s*```", res["text"], re.S)
        if not blocks:
            raise RuntimeError(f"{call['id']}: scorer gave no json block; transcript {call['transcript']}")
        verdict = json.loads(blocks[-1])
        key_errors += verdict.get("key_errors", [])
        for letter, (arm, run, _, _) in zip(letters, batch):
            verdicts[f"{n}{letter}"] = verdict["sets"][letter]
            by_set[f"{n}{letter}"] = (arm, run)
    return verdicts, by_set, key_errors


def mean(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), 2) if xs else None


def rate(xs):
    """Share of runs where a yes/no measure holds, over the runs where it applies."""
    xs = [x for x in xs if x is not None]
    return round(sum(map(bool, xs)) / len(xs), 2) if xs else None


def spread(xs):
    """Mean and min-max over runs."""
    xs = [x for x in xs if x is not None]
    return {"mean": mean(xs), "min": min(xs), "max": max(xs)} if xs else None


def fmt(s):
    return "-" if not s else f"{s['mean']:g} [{s['min']:g}-{s['max']:g}]"


NUM_KEYS = ["score", "kinds_found", "rare_found", "false_claims", "false_absence_claims",
            "false_count_matches_group", "map_only_answers", "tokens", "tokens_io", "tokens_cache",
            "tool_calls", "seconds", "lessence_calls", "lessence_ok", "raw_reads", "decisive_seen",
            "calls_to_decisive", "tokens_to_decisive"]
RATE_KEYS = ["decisive_reached", "read_raw_after_lessence", "cut_lessence", "first_followup_aimed",
             "piped_lessence"]


def cost_estimate(calls, scorer_calls, jobs):
    """Solver cost from the AFTER run's means: R's for arms without lessence, S's for the rest."""
    if not AFTER_RUN.is_file():
        print(f"cost: {AFTER_RUN} not found; no estimate")
        return
    summ = json.loads(AFTER_RUN.read_text()).get("summary", {})
    tot = dict.fromkeys(["tokens_io", "tokens_cache", "tool_calls", "seconds"], 0.0)
    unknown = 0
    for c in calls:
        s = summ.get(c["model"], {}).get("S" if ARMS[c["arm"]]["lessence"] else "R")
        if not s:
            unknown += 1
            continue
        for k in tot:
            tot[k] += s.get(f"{k}_mean") or 0
    print(f"cost estimate ({AFTER_RUN.name} means per run): {len(calls)} solver calls, "
          f"~{tot['tokens_io']:,.0f} io tokens + ~{tot['tokens_cache']:,.0f} cache tokens, "
          f"~{tot['tool_calls']:,.0f} tool calls, ~{tot['seconds'] / max(jobs, 1) / 60:,.0f} min "
          f"wall at --jobs {jobs}; {scorer_calls} scorer calls not estimated"
          + (f"; {unknown} calls have no model in that run" if unknown else ""))


def main():
    ap = argparse.ArgumentParser(description="lessence value eval (beads lessence-q9k0, lessence-w690)")
    ap.add_argument("--preview", action="store_true", help="list every call and its cost; spend no tokens")
    ap.add_argument("--release", action="store_true", help="add the Haiku solver pass")
    ap.add_argument("--arms", default=DEFAULT_ARMS, help=f"comma list of {','.join(ARMS)}")
    ap.add_argument("--logs", help="comma list of bank logs (default: every log in the bank)")
    ap.add_argument("--lessence", default=str(ROOT / "target" / "release" / "lessence"),
                    help="the binary the lessence arms run (e.g. an older build from ~/.local/share/lessence/installed)")
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--runs", type=int, default=RUNS_PER_GROUP, help="solver runs per arm and log")
    ap.add_argument("--reuse-transcripts", metavar="DIR",
                    help="reuse solver runs whose transcript is in DIR; missing runs write there")
    ap.add_argument("--stats-only", metavar="DIR",
                    help="print tool use per solver transcript in DIR; spend no tokens")
    a = ap.parse_args()
    if a.stats_only:
        return stats_only(a.stats_only)
    a.lessence = os.path.realpath(a.lessence)
    arms = [x.strip() for x in a.arms.split(",") if x.strip()]
    if not arms or any(x not in ARMS for x in arms):
        die(f"--arms {a.arms}: known arms are {', '.join(ARMS)}")

    bank = sorted(p.name for p in BANK.iterdir() if (p / "key.md").is_file()) if BANK.is_dir() else []
    logs = [l.strip() for l in a.logs.split(",")] if a.logs else bank
    missing = [l for l in logs if l not in bank or not (ORIGINALS / f"{l}.log").is_file()]
    if not logs or missing:
        die(f"bank incomplete: logs={logs} missing key or original={missing}")

    # the work dirs hold copies of the logs and go when the run ends (script_limits); transcripts stay
    scratch = tempfile.mkdtemp(prefix="lessence-value-eval-")
    tdir = (Path(a.reuse_transcripts).expanduser().resolve() if a.reuse_transcripts
            else ENV_PARENT.parent / "runs" / time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime()) / "transcripts")
    calls = plan(logs, arms, a.release, a.lessence, scratch, a.runs, tdir)
    reused = {c["id"]: r for c in calls if a.reuse_transcripts and (r := from_transcript(c["transcript"]))}
    solver_models = sorted({c["model"] for c in calls})
    batches = -(-len(arms) * a.runs // SETS_PER_SCORER)

    if a.preview:
        for c in calls:
            tag = "reuse " if c["id"] in reused else "call  "
            print(f"solver {tag}{c['id']:<44} effort={c['effort']} "
                  f"workdir=[{', '.join(Path(f).name for f in c['files'])}] tools={','.join(c['tools'])}"
                  + (f" system={Path(c['system_prompt_file']).name}" if c["system_prompt_file"] else ""))
        for log in logs:
            for m in solver_models:
                for n in range(1, batches + 1):
                    print(f"scorer {log + '/' + m + f'/score{n}':<44} model={SCORER['model']} "
                          f"workdir=[{log}.log, key.md, questions.md, set-*.md, calls-*.md] shuffled")
        todo = [c for c in calls if c["id"] not in reused]
        scorer_calls = len(logs) * len(solver_models) * batches
        print(f"{len(todo)} solver calls ({len(reused)} reused from {tdir}) + "
              f"{scorer_calls} scorer calls; no tokens spent")
        cost_estimate(todo, scorer_calls, a.jobs)
        shutil.rmtree(scratch)
        return 0

    tdir.mkdir(parents=True, exist_ok=True)
    if not Path(a.lessence).is_file():
        die(f"lessence binary not found: {a.lessence} (build it, or pass --lessence)")
    token = oauth_token()
    answers = {c["id"]: (c, reused[c["id"]]) for c in calls if c["id"] in reused}
    todo = [c for c in calls if c["id"] not in reused]
    for c in todo:
        stage(c)
    with cf.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futs = {ex.submit(run_claude, c, token): c for c in todo}
        for f in cf.as_completed(futs):
            c = futs[f]
            answers[c["id"]] = (c, f.result())
            print(f"done {c['id']} ({answers[c['id']][1]['seconds']} s)", file=sys.stderr)

    results, key_errors = {}, []
    for m in solver_models:
        for log in logs:
            decisive = decisive_lines(log)
            mine = [(c["arm"], c["run"], r["text"], c["transcript"]) for c, r in answers.values()
                    if c["log"] == log and c["model"] == m]
            verdicts, by_set, errs = score_log(log, m, mine, scratch, token, tdir)
            key_errors += [f"{log}: {e}" for e in errs]
            for sid, (arm, run) in by_set.items():
                v = verdicts[sid]
                c, r = answers[f"{log}/{m}/{arm}{run}"]
                metrics, counts = run_metrics(c["transcript"], log, decisive)
                fcc = []
                for x in v.get("false_count_claims", []) or []:
                    num = re.sub(r"[^\d]", "", str(x.get("claimed", "")))
                    num = int(num) if num else None
                    fcc.append({"claim": x.get("claim"), "claimed": num,
                                "matches_group": num is not None and num in counts})
                q1, q3 = v.get("q1_recall") or [0, 0], v.get("q3_recall") or [0, 0]
                row = {
                    "run": run, "set": sid, "score": v["total"], "q": v["q"],
                    "q1_recall": q1, "q3_recall": q3, "kinds_found": q1[0], "kinds_total": q1[1],
                    "rare_found": q3[0], "rare_total": q3[1],
                    "false_claims": v["false_claims"], "false_claim_list": v.get("false_claim_list", []),
                    "false_absence_claims": v.get("false_absence_claims"),
                    "false_absence_list": v.get("false_absence_list", []),
                    "false_count_claims": fcc,
                    # a false count equal to a group's count in the map the solver saw: an under-fold suspect
                    "false_count_matches_group": sum(x["matches_group"] for x in fcc),
                    "map_only_answers": v.get("map_only_answers"), "map_only_list": v.get("map_only_list", []),
                    **tool_stats(c["transcript"], log), **metrics,
                    "tokens": r["tokens"], "tokens_io": r.get("tokens_io"),
                    "tokens_cache": r.get("tokens_cache"), "seconds": r["seconds"],
                    "reused": c["id"] in reused}
                row["invalid"] = bool(ARMS[arm].get("skill")) and row["lessence_ok"] == 0
                results.setdefault(m, {}).setdefault(arm, {}).setdefault(log, []).append(row)

    summary = {}
    for m, by_arm in results.items():
        for arm, per_log in by_arm.items():
            per_log = {l: [x for x in xs if not x["invalid"]] for l, xs in per_log.items()}
            runs = [x for xs in per_log.values() for x in xs]
            per = {l: mean([x["score"] for x in xs]) for l, xs in per_log.items()}
            stats = {l: {**{k: spread([x[k] for x in xs]) for k in NUM_KEYS},
                         **{k: rate([x[k] for x in xs]) for k in RATE_KEYS}}
                     for l, xs in per_log.items()}
            summary.setdefault(m, {})[arm] = {
                "score_per_log": per, "per_log": stats,
                "score_mean": mean(list(per.values())),
                "score_sum": round(sum(v for v in per.values() if v is not None), 2),
                "false_claims_per_run": mean([x["false_claims"] for x in runs]),
                **{f"{k}_mean": mean([x[k] for x in runs]) for k in NUM_KEYS},
                **{f"{k}_rate": rate([x[k] for x in runs]) for k in RATE_KEYS},
                "piped_lessence_runs": sum(x["piped_lessence"] for x in runs)}

    invalid = sorted(f"{l}/{m}/{arm}{x['run']}" for m, by_arm in results.items()
                     for arm, per_log in by_arm.items() for l, xs in per_log.items() for x in xs if x["invalid"])
    prev = json.loads(OUT.read_text()) if OUT.is_file() else {}

    def gt(x, y):
        return x is not None and y is not None and x > y

    def le(x, y):
        return x is not None and y is not None and x <= y

    bar, c_beats_s = {}, {}
    for m, s in summary.items():
        checks = {}
        if "S" in s:
            for other in ["R", "C"]:
                if other in s:
                    checks[f"S_beats_{other}_on_mean_score"] = gt(s["S"]["score_mean"], s[other]["score_mean"])
                    checks[f"S_false_claims_le_{other}"] = le(s["S"]["false_claims_per_run"],
                                                             s[other]["false_claims_per_run"])
            p = prev.get("summary", {}).get(m, {}).get("S")
            if p and set(p["score_per_log"]) == set(s["S"]["score_per_log"]):
                checks["S_not_below_previous"] = s["S"]["score_sum"] >= p["score_sum"]
            if "C" in s:
                c_beats_s[m] = gt(s["C"]["score_mean"], s["S"]["score_mean"])
        bar[m] = checks

    # beside the bar, never part of it: per-log wins and run-to-run spread
    noise = {}
    for m, s in summary.items():
        wins = {}
        if "S" in s:
            for other in ["R", "C"]:
                if other in s:
                    w = {"wins": 0, "ties": 0, "losses": 0}
                    for l, sv in s["S"]["score_per_log"].items():
                        ov = s[other]["score_per_log"].get(l)
                        if sv is None or ov is None:
                            continue
                        w["wins" if sv > ov else "ties" if sv == ov else "losses"] += 1
                    wins[f"S_vs_{other}"] = w
        spreads = {}
        for arm, st in s.items():
            per = {l: round(x["score"]["max"] - x["score"]["min"], 2)
                   for l, x in st["per_log"].items() if x.get("score")}
            spreads[arm] = {"per_log": per, "mean": mean(list(per.values()))}
        noise[m] = {"per_log_wins": wins, "score_spread": spreads}

    def out(cmd):
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
    binary = {"path": a.lessence, "version": out([a.lessence, "--version"]),
              "sha256": hashlib.sha256(Path(a.lessence).read_bytes()).hexdigest()}
    doc = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "git_head": out(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
           "lessence": binary["version"], "arms": arms,
           "binary_per_arm": {arm: binary if ARMS[arm]["lessence"] else None for arm in arms},
           "invalid_runs": invalid, "claude_cli": out(["claude", "--version"]),
           "release": a.release, "logs": logs,
           "models": {"solvers": [SOLVER] + ([RELEASE_SOLVER] if a.release else []), "scorer": SCORER},
           "runs_per_group": a.runs, "reused_runs": sorted(reused), "results": results, "summary": summary,
           "bar": bar, "noise": noise, "c_beats_s": c_beats_s, "key_errors": key_errors, "transcripts": str(tdir)}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_name("value.json.tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n")
    tmp.replace(OUT)

    ok = not invalid
    for r in invalid:
        print(f"\033[31mFAIL {r}: run did not execute lessence (excluded from means)\033[0m")
    cols = (f"  {'log':<22} {'arm':<8} {'score':<16} {'false':<12} {'absent':<10} {'tok in+out':<10} "
            f"{'cache':<10} {'tools':<6} {'sec':<6} {'reached':<7} {'aimed':<6} {'maponly':<7} underfold")

    def row_of(name, arm, st, rt):
        def mn(k):
            return (st.get(k) or {}).get("mean", "-") if isinstance(st.get(k), dict) or st.get(k) is None \
                else st.get(k)
        return (f"  {name:<22} {arm:<8} {fmt(st.get('score')):<16} {fmt(st.get('false_claims')):<12} "
                f"{fmt(st.get('false_absence_claims')):<10} {mn('tokens_io')!s:<10} {mn('tokens_cache')!s:<10} "
                f"{mn('tool_calls')!s:<6} {mn('seconds')!s:<6} {rt('decisive_reached')!s:<7} "
                f"{rt('first_followup_aimed')!s:<6} {mn('map_only_answers')!s:<7} "
                f"{mn('false_count_matches_group')!s}")
    for m, s in summary.items():
        print(f"{m}: " + ", ".join(f"{arm} {s[arm]['score_mean']} mean/log "
                                   f"({s[arm]['false_claims_per_run']} false/run, "
                                   f"{s[arm]['tokens_io_mean']} io + {s[arm]['tokens_cache_mean']} cache tok/run)"
                                   for arm in arms if arm in s))
        for name, passed in bar[m].items():
            print(f"  {'pass' if passed else 'FAIL'} {name}")
            ok &= passed
        for k, w in noise[m]["per_log_wins"].items():
            print(f"  noise {k}: S ahead in {w['wins']} logs, tied in {w['ties']}, behind in {w['losses']}")
        for arm, sp in noise[m]["score_spread"].items():
            print(f"  noise {arm} score spread (max-min over runs): mean {sp['mean']}; "
                  + ", ".join(f"{l} {v:g}" for l, v in sp["per_log"].items()))
        if c_beats_s.get(m):
            print(f"  C BEATS S: the shell guide scored higher than lessence plus skill "
                  f"(C {s['C']['score_mean']} vs S {s['S']['score_mean']} mean per log)")
        print(cols)
        for log in logs:
            for arm in arms:
                if arm in s:
                    st = s[arm]["per_log"].get(log, {})
                    print(row_of(log, arm, st, lambda k, st=st: "-" if st.get(k) is None else st[k]))
        for arm in arms:
            if arm in s:
                runs = [x for xs in results[m][arm].values() for x in xs if not x["invalid"]]
                st = {k: spread([x[k] for x in runs]) for k in NUM_KEYS}
                print(row_of("ALL (runs)", arm, st,
                             lambda k, arm=arm: "-" if s[arm].get(f"{k}_rate") is None else s[arm][f"{k}_rate"]))
    for e in key_errors:
        print(f"key error: {e}")
    print(f"value.json: {OUT}; transcripts: {doc['transcripts']}")
    if invalid:
        print("value-eval: a lessence-plus-skill run did not execute lessence", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
