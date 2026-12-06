"""Detection-quality evaluation against labelled synthetic calls: per-rule precision / recall / F1 with Wilson CIs."""
from __future__ import annotations

import json
from collections import Counter

from .engine import AuditEngine
from .models import parse_call
from .policy import load_policy
from .stats import wilson
from .store import Store


def evaluate(calls: list[dict], policy_path: str | None = None) -> dict:
    pol = load_policy(policy_path)
    eng = AuditEngine(pol)
    store = Store(":memory:", pol)
    results = [eng.audit_safe(parse_call(c, pol.limits.max_turns, pol.limits.max_text_chars)) for c in calls]
    store.commit_batch(results, [])
    pred = store.violated_rules_by_call()
    tp, fp, fn = Counter(), Counter(), Counter()
    exact = 0
    for c in calls:
        truth = set(c["_truth"]["rules"])
        p = pred.get(c["call_id"], set())
        exact += truth == p
        for r in p & truth:
            tp[r] += 1
        for r in p - truth:
            fp[r] += 1
        for r in truth - p:
            fn[r] += 1
    per_rule = {}
    for r in sorted(set(tp) | set(fp) | set(fn) | set(pol.severities)):
        a, b, c_ = tp[r], fp[r], fn[r]
        prec = a / (a + b) if a + b else None
        rec = a / (a + c_) if a + c_ else None
        f1 = 2 * prec * rec / (prec + rec) if prec and rec else (0.0 if (a + b + c_) else None)
        per_rule[r] = {"tp": a, "fp": b, "fn": c_, "precision": prec, "recall": rec, "f1": f1,
                       "recall_ci95": wilson(a, a + c_) if a + c_ else None,
                       "precision_ci95": wilson(a, a + b) if a + b else None}
    TP, FP, FN = sum(tp.values()), sum(fp.values()), sum(fn.values())
    micro = {"precision": TP / (TP + FP) if TP + FP else None, "recall": TP / (TP + FN) if TP + FN else None}
    return {"n_calls": len(calls), "exact_match_rate": exact / len(calls), "micro": micro, "per_rule": per_rule,
            "hard_negative_calls": sum(1 for c in calls if not c["_truth"]["rules"]),
            "false_positive_calls_on_clean": sum(1 for c in calls if not c["_truth"]["rules"] and pred.get(c["call_id"]))}


def format_table(rep: dict) -> str:
    lines = [f"{'rule':38s} {'TP':>4} {'FP':>4} {'FN':>4} {'prec':>6} {'recall':>6}"]
    for r, m in rep["per_rule"].items():
        if m["tp"] + m["fp"] + m["fn"] == 0:
            continue
        f = lambda x: "  n/a" if x is None else f"{x:6.3f}"  # noqa: E731
        lines.append(f"{r:38s} {m['tp']:4d} {m['fp']:4d} {m['fn']:4d} {f(m['precision'])} {f(m['recall'])}")
    mi = rep["micro"]
    lines.append(f"micro precision={mi['precision']:.4f} recall={mi['recall']:.4f}  exact-match={rep['exact_match_rate']:.4f}  "
                 f"FP on clean calls={rep['false_positive_calls_on_clean']}/{rep['hard_negative_calls']}")
    return "\n".join(lines)


def save(rep: dict, path: str) -> None:
    with open(path, "w") as f:
        json.dump(rep, f, indent=1, sort_keys=True)
