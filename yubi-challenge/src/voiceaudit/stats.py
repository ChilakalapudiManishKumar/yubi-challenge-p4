"""Statistics for continuous monitoring: Wilson intervals, two-proportion regression test, sample sizing."""
from __future__ import annotations

import math


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def two_proportion_p(k1: int, n1: int, k2: int, n2: int) -> float:
    """One-sided p-value that rate2 > rate1 (pooled z-test)."""
    if n1 <= 0 or n2 <= 0:
        return 1.0
    p = (k1 + k2) / (n1 + n2)
    se = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    if se == 0:
        return 1.0
    z = (k2 / n2 - k1 / n1) / se
    return 0.5 * math.erfc(z / math.sqrt(2))


def required_sample(margin: float, p: float = 0.5, z: float = 1.96) -> int:
    """Human-review sample size to estimate a detector precision/recall within +-margin."""
    return math.ceil(z * z * p * (1 - p) / (margin * margin))


def detect_regressions(store, baseline: str, candidate: str, alpha: float = 0.01, min_calls: int = 200) -> list[dict]:
    """Release gate: which rules fire significantly more often in `candidate` agent_version than `baseline`?"""
    q = store.conn.execute
    n1 = q("SELECT COUNT(*) FROM audits WHERE agent_version=?", (baseline,)).fetchone()[0]
    n2 = q("SELECT COUNT(*) FROM audits WHERE agent_version=?", (candidate,)).fetchone()[0]
    if n1 < min_calls or n2 < min_calls:
        return []
    rows = q("SELECT v.rule_id, a.agent_version, COUNT(DISTINCT a.call_id) FROM violations v JOIN audits a USING(call_id) "
             "WHERE a.agent_version IN (?,?) GROUP BY 1,2", (baseline, candidate)).fetchall()
    k: dict[str, dict[str, int]] = {}
    for rid, ver, c in rows:
        k.setdefault(rid, {})[ver] = c
    out = []
    for rid, d in sorted(k.items()):
        k1, k2 = d.get(baseline, 0), d.get(candidate, 0)
        p = two_proportion_p(k1, n1, k2, n2)
        if p < alpha and k2 / n2 > k1 / n1:
            out.append({"rule": rid, "baseline_rate": k1 / n1, "candidate_rate": k2 / n2, "p_value": p,
                        "candidate_ci": wilson(k2, n2)})
    return out
