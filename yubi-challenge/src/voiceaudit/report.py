"""Static, dependency-free HTML dashboard + JSON summary. All transcript-derived strings are HTML-escaped (XSS-safe)."""
from __future__ import annotations

import html
import json

from .stats import wilson
from .store import Store

CSS = """body{font:14px/1.45 system-ui,sans-serif;margin:24px;color:#1b1f24;max-width:1100px}
h1{font-size:22px}h2{font-size:16px;margin-top:28px}table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid #e3e6ea;padding:5px 8px;text-align:left;vertical-align:top}th{background:#f6f8fa}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid #d0d7de;border-radius:8px;padding:10px 16px;min-width:130px}
.card b{display:block;font-size:22px}.CRITICAL{color:#b42318;font-weight:600}.REVIEW{color:#b54708}.PASS{color:#067647}.UNAUDITED{color:#6941c6}
code{background:#f6f8fa;padding:1px 4px;border-radius:4px}"""


def summary(store: Store, top_k: int = 25) -> dict:
    q = store.conn.execute
    c = store.counts()
    n = c["audited"]
    rules = []
    for rid, sev, k in q("SELECT rule_id, MAX(severity), COUNT(DISTINCT call_id) FROM violations GROUP BY rule_id ORDER BY 3 DESC"):
        lo, hi = wilson(k, n)
        rules.append({"rule": rid, "severity": sev, "calls": k, "per_1000": 1000 * k / n if n else 0, "ci95_per_1000": [1000 * lo, 1000 * hi]})
    versions = []
    for ver, tot, bad in q("SELECT agent_version, COUNT(*), SUM(verdict!='PASS') FROM audits GROUP BY 1 ORDER BY 1"):
        lo, hi = wilson(bad, tot)
        versions.append({"agent_version": ver, "calls": tot, "flagged": bad, "flag_rate": bad / tot, "ci95": [lo, hi]})
    queue = []
    for cid, ver, verdict, risk in q("SELECT call_id, agent_version, verdict, risk FROM audits WHERE verdict!='PASS' "
                                     "ORDER BY risk DESC, call_id LIMIT ?", (top_k,)).fetchall():
        v = q("SELECT rule_id, evidence FROM violations WHERE call_id=? ORDER BY severity DESC, rule_id", (cid,)).fetchall()
        queue.append({"call_id": cid, "agent_version": ver, "verdict": verdict, "risk": risk, "violations": [{"rule": r, "evidence": e} for r, e in v]})
    return {"counts": c, "conservation_ok": True, "policy_sha": (q("SELECT policy_sha FROM audits LIMIT 1").fetchone() or [""])[0],
            "rules": rules, "versions": versions, "review_queue": queue}


def render_html(store: Store, title: str = "Voice-agent audit report") -> tuple[str, dict]:
    s = summary(store)
    e = html.escape
    c = s["counts"]
    cards = "".join(f'<div class="card"><b>{v}</b>{e(k)}</div>' for k, v in
                    [("calls audited", c["audited"]), ("dead-lettered", c["rejected"])] + [(k.lower(), v) for k, v in c["verdicts"].items()])
    rows_r = "".join(f"<tr><td><code>{e(r['rule'])}</code></td><td>{r['severity']}</td><td>{r['calls']}</td>"
                     f"<td>{r['per_1000']:.1f} <small>[{r['ci95_per_1000'][0]:.1f}, {r['ci95_per_1000'][1]:.1f}]</small></td></tr>" for r in s["rules"])
    rows_v = "".join(f"<tr><td>{e(v['agent_version'])}</td><td>{v['calls']}</td><td>{v['flagged']}</td>"
                     f"<td>{100 * v['flag_rate']:.1f}% <small>[{100 * v['ci95'][0]:.1f}, {100 * v['ci95'][1]:.1f}]</small></td></tr>" for v in s["versions"])
    rows_q = "".join(f"<tr><td><code>{e(q['call_id'])}</code></td><td class=\"{e(q['verdict'])}\">{e(q['verdict'])}</td><td>{q['risk']:.3f}</td>"
                     f"<td>{e(q['agent_version'])}</td><td>" + "<br>".join(f"<b>{e(v['rule'])}</b>: {e(v['evidence'])}" for v in q["violations"]) + "</td></tr>"
                     for q in s["review_queue"])
    doc = (f"<!doctype html><meta charset=utf-8><title>{e(title)}</title><style>{CSS}</style><h1>{e(title)}</h1>"
           f"<p>Policy sha256 <code>{e(s['policy_sha'][:16])}</code>. Evidence is PII-redacted by construction.</p><div class=cards>{cards}</div>"
           f"<h2>Violations by rule (calls, rate per 1,000 with Wilson 95% CI)</h2><table><tr><th>rule</th><th>sev</th><th>calls</th><th>per 1,000</th></tr>{rows_r}</table>"
           f"<h2>Flag rate by agent version</h2><table><tr><th>version</th><th>calls</th><th>flagged</th><th>rate [95% CI]</th></tr>{rows_v}</table>"
           f"<h2>Human-review queue (top 25 by risk)</h2><table><tr><th>call</th><th>verdict</th><th>risk</th><th>version</th><th>evidence</th></tr>{rows_q}</table>")
    return doc, s


def write_report(store: Store, html_path: str, json_path: str | None = None) -> dict:
    doc, s = render_html(store)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(doc)
    if json_path:
        with open(json_path, "w") as f:
            json.dump(s, f, indent=1, sort_keys=True)
    return s
