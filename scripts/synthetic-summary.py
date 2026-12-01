#!/usr/bin/env python3
"""Print the synthetic-truth numbers that tests/integration/test_synthetic_truth.rs wrote."""
import json
import sys

try:
    with open("target/synthetic-truth.json") as f:
        d = json.load(f)
except OSError:
    sys.exit("synthetic: target/synthetic-truth.json missing; the synthetic test did not run")
kinds = " ".join(f"{k} {v['pass']}/{v['total']}" for k, v in sorted(d["cases"].items()))
print(
    f"synthetic: {kinds} · over-fold {d['over_fold_events']} events"
    f" · over-split {d['over_split_events']} events"
    f" · false text {d.get('false_text_templates', 0)} templates"
)
