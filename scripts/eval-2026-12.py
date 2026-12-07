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
import argparse, concurrent.futures as cf, hashlib, importlib.util, json, math, os, random, re, shutil
import subprocess, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import script_limits  # noqa: F401  memory ceiling

_spec = importlib.util.spec_from_file_location("ve", Path(__file__).with_name("value-eval.py"))
ve = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ve)

SOLVER = {"model": "claude-sonnet-5-5", "effort": "medium"}
SCORER = {"model": "claude-opus-5-5", "effort": None}
TYPES = ["root-cause", "change", "count", "rare"]
SETS_PER_BATCH = 8
SCORERS = 2
RETRIES = 2

ARMS = {
    "R": {"lessence": False},
    "L": {"lessence": True},
    "L0": {"lessence": True},
}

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

Score each of the 8 questions as 0, 0.5 or 1 using the key's key items and scoring rule. Judge only
whether the facts are right and complete; ignore style, length and wording. When a set states a fact
the key does not cover, or a set and the key disagree, check it by shell on the log (grep, awk, sed,
wc, sort, uniq, head, tail are available). If the key itself is wrong, grade by what the log shows and
say so under key_errors.

A false claim is a statement of fact that the log contradicts (a wrong count beyond the key's
tolerance, a wrong time, an event that does not happen, an absence that is not true).

End your reply with exactly one fenced json block:
{{"sets": {{"A": {{"q": [8 scores in question order], "false_claims": n, "false_claim_list": ["..."]}}, ...}},
"key_errors": ["..."]}}
"""

LEAK = [
    (re.compile(r"(?i)\blessence\b"), "[tool]"),
    (re.compile(r"(?i)\b(grep|egrep|rg|awk|sed|jq|uniq|wc|sort|head|tail|cut)\b(?=[ \t]+-|\s*\||\s+'|\s+\")"), "[tool]"),
    (re.compile(r"\[(\d[\d,]*)x\]"), r"\1 times"),
    (re.compile(r"\bL(\d{1,9})(?:\.\.L?(\d{1,9}))?\b"), lambda m: f"line {m.group(1)}" + (f"-{m.group(2)}" if m.group(2) else "")),
    (re.compile(r"<(?:VARIES|[A-Z][A-Z0-9_]{1,20})>"), "..."),
    (re.compile(r"[▁▂▃▄▅▆▇█]+"), ""),
    (re.compile(r"(?i)\b(?:the )?(?:folded |lessence )?(?:map|overview|briefing)\b(?= (?:shows|lists|says|reports|has|groups))"), "the log"),
]


def redact(text):
    """Answer text with the marks of the tool that produced it removed, so a scorer cannot tell arms apart."""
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


def plan(bank, logs, arms, bins, runs, scratch, tdir):
    calls = []
    for log in logs:
        questions = (bank / log / "questions.md").read_text()
        for arm in arms:
            spec = ARMS[arm]
            skill_file = None
            if spec["lessence"]:
                skill = subprocess.run([bins[arm], "--skill"], capture_output=True, text=True).stdout
                skill_file = Path(scratch) / f"skill-{arm}.md"
                skill_file.write_text(skill)
            tools = ve.BASE_TOOLS + (ve.LESSENCE_TOOLS if spec["lessence"] else [])
            for run in range(1, runs + 1):
                calls.append({
                    "id": f"{log}/{arm}{run}", "log": log, "arm": arm, "run": run,
                    "model": SOLVER["model"], "effort": SOLVER["effort"], "tools": tools,
                    "workdir": tempfile.mkdtemp(prefix="e12-", dir=scratch),
                    "transcript": str(tdir / f"{log}-{arm}{run}.ndjson"),
                    "prompt": SOLVER_PROMPT.format(log=log, questions=questions),
                    "system_prompt_file": str(skill_file) if skill_file else None,
                    "files": [str(bank / log / f"{log}.log")] + ([bins[arm]] if spec["lessence"] else []),
                    "bin_dir": tempfile.mkdtemp(prefix="e12-bin-", dir=scratch) if spec["lessence"] else None,
                })
    return calls


def stage(call):
    shutil.copy2(call["files"][0], Path(call["workdir"]) / Path(call["files"][0]).name)
    if call.get("bin_dir"):
        shutil.copy2(call["files"][1], Path(call["bin_dir"]) / "lessence")


def solve(call, token):
    """One solver run; an infrastructure failure (no result event) is retried, a real answer is final."""
    err = None
    for attempt in range(RETRIES + 1):
        try:
            r = ve.run_claude(call, token)
            r["attempts"] = attempt + 1
            return r
        except Exception as e:  # noqa: BLE001  timeouts and missing result events
            err = str(e)
    return {"text": "", "tokens": None, "tokens_io": None, "tokens_cache": None, "seconds": None,
            "failed": err, "attempts": RETRIES + 1}


def usage(path):
    """Token use of a transcript: total processed (in + out + cache write + cache read) and cost-weighted
    input-equivalent (in + 5 out + 1.25 cache write + 0.1 cache read)."""
    tot = {k: 0 for k in ve.USAGE_KEYS}
    for line in Path(path).read_text().splitlines() if Path(path).is_file() else []:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "result":
            u = ev.get("usage") or {}
            tot = {k: u.get(k, 0) or 0 for k in ve.USAGE_KEYS}
    total = sum(tot.values())
    weighted = (tot["input_tokens"] + 5 * tot["output_tokens"] + 1.25 * tot["cache_creation_input_tokens"]
                + 0.1 * tot["cache_read_input_tokens"])
    return {"tokens_total": total, "tokens_weighted": round(weighted), **tot}


def score_log(bank, log, sets, scratch, token, tdir, seed):
    """sets: [(set_key, text)]. Every set is graded by SCORERS scorers, each over its own shuffle and
    batching; the set-key map never reaches the scorer's directory. Returns {set_key: [verdict, ...]}."""
    out = {k: [] for k, _ in sets}
    key_errors = []
    for s in range(SCORERS):
        rng = random.Random(f"{seed}/{log}/{s}")
        order = sets[:]
        rng.shuffle(order)
        for b in range(0, len(order), SETS_PER_BATCH):
            batch = order[b:b + SETS_PER_BATCH]
            letters = [chr(ord("A") + i) for i in range(len(batch))]
            wd = Path(tempfile.mkdtemp(prefix="e12-score-", dir=scratch))
            shutil.copy2(bank / log / f"{log}.log", wd / f"{log}.log")
            shutil.copy2(bank / log / "key.md", wd / "key.md")
            shutil.copy2(bank / log / "questions.md", wd / "questions.md")
            for letter, (_, text) in zip(letters, batch):
                (wd / f"set-{letter}.md").write_text(text if text.strip() else "(no answer)")
            call = {"id": f"{log}/score{s}-{b // SETS_PER_BATCH}", "model": SCORER["model"], "effort": SCORER["effort"],
                    "tools": ve.SCORER_TOOLS, "workdir": str(wd),
                    "transcript": str(tdir / f"{log}-score{s}-{b // SETS_PER_BATCH}.ndjson"),
                    "prompt": SCORER_PROMPT.format(log=log)}
            verdict = None
            for _ in range(RETRIES + 1):
                try:
                    res = ve.run_claude(call, token)
                    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", res["text"], re.S)
                    verdict = json.loads(blocks[-1])
                    if all(letter in verdict["sets"] for letter in letters):
                        break
                except Exception as e:  # noqa: BLE001
                    print(f"scorer retry {call['id']}: {e}", file=sys.stderr)
                verdict = None
            if verdict is None:
                raise RuntimeError(f"{call['id']}: no usable scorer verdict")
            key_errors += verdict.get("key_errors", [])
            for letter, (k, _) in zip(letters, batch):
                out[k].append(verdict["sets"][letter])
    return out, key_errors


def run(a):
    bank = Path(a.bank).expanduser().resolve()
    outdir = Path(a.out).expanduser().resolve()
    tdir = outdir / "transcripts"
    tdir.mkdir(parents=True, exist_ok=True)
    arms = [x for x in a.arms.split(",") if x]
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
    scratch = tempfile.mkdtemp(prefix="e12-", dir=str(ve.ENV_PARENT.parent))
    token = ve.oauth_token()
    calls = plan(bank, logs, arms, bins, a.runs, scratch, tdir)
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
                   "failed": r.get("failed"), "attempts": r.get("attempts"), "seconds": r.get("seconds"),
                   **usage(c["transcript"]), **st}
            answers[c["id"]] = row
            fh.write(json.dumps(row) + "\n")
            fh.flush()
            print(f"solved {c['id']} ({row['seconds']} s, {row['tokens_total']} tok, lessence_ok {st['lessence_ok']})",
                  file=sys.stderr)

    scores_file = outdir / "scores.json"
    scores = json.loads(scores_file.read_text()) if scores_file.is_file() else {"verdicts": {}, "key_errors": {}}
    def score_one(log):
        sets = [(i, redact(r["text"])) for i, r in answers.items() if r["log"] == log and r["arm"] in arms]
        return log, score_log(bank, log, sets, scratch, token, tdir, a.seed)
    todo_logs = [l for l in logs if l not in scores["verdicts"]]
    with cf.ThreadPoolExecutor(max_workers=max(1, a.jobs // 2)) as ex:
        for log, (v, ke) in ex.map(score_one, todo_logs):
            scores["verdicts"][log] = v
            scores["key_errors"][log] = ke
            scores_file.write_text(json.dumps(scores, indent=1))
            print(f"scored {log}", file=sys.stderr)
    meta = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "bank": str(bank), "logs": logs,
            "arms": arms, "runs": a.runs, "solver": SOLVER, "scorer": SCORER, "scorers": SCORERS,
            "binaries": {arm: {"path": p, "sha256": hashlib.sha256(Path(p).read_bytes()).hexdigest(),
                               "version": subprocess.run([p, "--version"], capture_output=True, text=True).stdout.strip()}
                         for arm, p in bins.items() if arm in arms},
            "bank_sha256": {log: {f: hashlib.sha256((bank / log / f).read_bytes()).hexdigest()
                                  for f in ["questions.md", "key.md", f"{log}.log"]} for log in logs},
            "claude_cli": subprocess.run(["claude", "--version"], capture_output=True, text=True).stdout.strip(),
            "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    (outdir / "meta.json").write_text(json.dumps(meta, indent=1))
    shutil.rmtree(scratch, ignore_errors=True)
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
        rows.append({**r, "q": q, "false_claims": fc, "agree": agree})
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


def compare(rows, types_of, a_arm, b_arm, qtype=None):
    """Difference a - b of the per-question mean score, paired by question, clustered by log."""
    per_log = {}
    for log in sorted({r["log"] for r in rows}):
        A = [r for r in rows if r["log"] == log and r["arm"] == a_arm]
        B = [r for r in rows if r["log"] == log and r["arm"] == b_arm]
        if not A or not B:
            continue
        idx = [i for i, t in enumerate(types_of[log]) if qtype is None or t == qtype]
        if not idx:
            continue
        da = [sum(r["q"][i] for r in A) / len(A) for i in idx]
        db = [sum(r["q"][i] for r in B) / len(B) for i in idx]
        per_log[log] = [x - y for x, y in zip(da, db)]
    if not per_log:
        return None
    flat = lambda smp: (lambda xs: sum(xs) / len(xs) if xs else None)([d for ds in smp for d in ds])
    d = flat(list(per_log.values()))
    return {"diff": round(d, 4), "ci95": boot_ci(per_log, flat), "n_logs": len(per_log),
            "n_questions": sum(len(v) for v in per_log.values()),
            "p_signflip_logs": signflip_p([sum(v) / len(v) for v in per_log.values()])}


def token_ratio(rows, a_arm, b_arm, key="tokens_total"):
    """Geometric mean over logs of mean tokens(a) / mean tokens(b), cluster-bootstrap CI."""
    per_log = {}
    for log in sorted({r["log"] for r in rows}):
        A = [r[key] for r in rows if r["log"] == log and r["arm"] == a_arm and r.get(key)]
        B = [r[key] for r in rows if r["log"] == log and r["arm"] == b_arm and r.get(key)]
        if A and B:
            per_log[log] = [math.log((sum(A) / len(A)) / (sum(B) / len(B)))]
    if not per_log:
        return None
    gm = lambda smp: math.exp(sum(x[0] for x in smp) / len(smp))
    return {"ratio": round(gm(list(per_log.values())), 4), "ci95": boot_ci(per_log, gm),
            "per_log": {l: round(math.exp(v[0]), 3) for l, v in per_log.items()}}


def analyze(outdir, arms, bank=None):
    outdir = Path(outdir)
    meta = json.loads((outdir / "meta.json").read_text()) if (outdir / "meta.json").is_file() else {}
    bank = Path(bank or meta.get("bank"))
    rows = per_question(outdir, bank)
    logs = sorted({r["log"] for r in rows})
    types_of = {l: questions_of(bank, l)[1] for l in logs}
    res = {"arms": {}, "comparisons": {}, "agreement": None}
    for arm in arms:
        rs = [r for r in rows if r["arm"] == arm]
        if not rs:
            continue
        allq = [x for r in rs for x in r["q"]]
        res["arms"][arm] = {
            "runs": len(rs), "failed_runs": sum(bool(r.get("failed")) for r in rs),
            "lessence_not_run": sum(1 for r in rs if ARMS[arm]["lessence"] and not r.get("lessence_ok")),
            "mean_q": round(sum(allq) / len(allq), 4),
            "per_type": {t: round(sum(r["q"][i] for r in rs for i, tt in enumerate(types_of[r["log"]]) if tt == t)
                                  / max(1, sum(1 for r in rs for tt in types_of[r["log"]] if tt == t)), 4) for t in TYPES},
            "per_log": {l: round(sum(sum(r["q"]) / len(r["q"]) for r in rs if r["log"] == l)
                                 / max(1, sum(1 for r in rs if r["log"] == l)), 4) for l in logs},
            "false_claims_per_run": round(sum(r["false_claims"] for r in rs) / len(rs), 3),
            "tokens_total_mean": round(sum(r["tokens_total"] or 0 for r in rs) / len(rs)),
            "tokens_weighted_mean": round(sum(r["tokens_weighted"] or 0 for r in rs) / len(rs)),
            "seconds_mean": round(sum(r["seconds"] or 0 for r in rs) / len(rs), 1),
            "tool_calls_mean": round(sum(r["tool_calls"] for r in rs) / len(rs), 1)}
    ag = [x for r in rows for x in r["agree"]]
    res["agreement"] = round(sum(ag) / len(ag), 4) if ag else None
    for a_arm in arms:
        for b_arm in arms:
            if a_arm == b_arm or b_arm != "R" and not (a_arm == "L" and b_arm == "L0"):
                continue
            c = {"all": compare(rows, types_of, a_arm, b_arm)}
            for t in TYPES:
                c[t] = compare(rows, types_of, a_arm, b_arm, t)
            c["tokens_total_ratio"] = token_ratio(rows, a_arm, b_arm)
            c["tokens_weighted_ratio"] = token_ratio(rows, a_arm, b_arm, "tokens_weighted")
            res["comparisons"][f"{a_arm}-{b_arm}"] = c
    (outdir / "analysis.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bank")
    ap.add_argument("--out")
    ap.add_argument("--arms", default="R,L,L0")
    ap.add_argument("--bin", action="append", default=[])
    ap.add_argument("--logs")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--seed", default="2026-12-07")
    ap.add_argument("--legacy", action="store_true", help="accept 4-question dev banks (Q1 count, Q2 root-cause, Q3 rare, Q4 change)")
    ap.add_argument("--analyze", metavar="OUT_DIR")
    a = ap.parse_args()
    if a.analyze:
        meta = json.loads((Path(a.analyze) / "meta.json").read_text())
        analyze(a.analyze, a.arms.split(",") if a.arms else meta["arms"], a.bank)
        return 0
    run(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
