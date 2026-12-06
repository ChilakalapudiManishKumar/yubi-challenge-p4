"""Severity -> risk score -> verdict. Pure functions; independent of arrival order."""
from __future__ import annotations

WEIGHT = {1: 0.05, 2: 0.10, 3: 0.25, 4: 0.50, 5: 0.80}


def score(severities) -> tuple[float, str]:
    """risk = 1 - prod(1 - w_sev) over distinct rule violations; verdict by max severity."""
    p, mx = 1.0, 0
    for s in severities:
        p *= 1.0 - WEIGHT[s]
        mx = max(mx, s)
    if mx == 0:
        return 0.0, "PASS"
    return round(1.0 - p, 6), ("CRITICAL" if mx >= 5 else "REVIEW")
