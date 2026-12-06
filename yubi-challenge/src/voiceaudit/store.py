"""SQLite sink. Guarantees: idempotent upserts, atomic (results+offset) commits, order-independent cross-call rules."""
from __future__ import annotations

import hashlib
import sqlite3
from collections import defaultdict

from .models import AuditResult
from .policy import Policy
from .scoring import score

SCHEMA = """
CREATE TABLE IF NOT EXISTS audits(
  call_id TEXT PRIMARY KEY, content_hash TEXT NOT NULL, policy_sha TEXT NOT NULL, agent_id TEXT, agent_version TEXT,
  customer_ref TEXT NOT NULL, start_ts REAL NOT NULL, utc_offset_min INTEGER NOT NULL, optout_ts REAL,
  verdict TEXT NOT NULL, risk REAL NOT NULL, n_viol INTEGER NOT NULL, error TEXT);
CREATE INDEX IF NOT EXISTS ix_audits_customer ON audits(customer_ref);
CREATE INDEX IF NOT EXISTS ix_audits_version ON audits(agent_version);
CREATE TABLE IF NOT EXISTS violations(
  call_id TEXT NOT NULL, rule_id TEXT NOT NULL, severity INTEGER NOT NULL, scope TEXT NOT NULL,
  turn_index INTEGER NOT NULL, evidence TEXT NOT NULL, detail TEXT NOT NULL,
  PRIMARY KEY(call_id, rule_id, scope));
CREATE INDEX IF NOT EXISTS ix_viol_rule ON violations(rule_id);
CREATE TABLE IF NOT EXISTS rejects(source TEXT, offset INTEGER, error TEXT, line_sha TEXT, PRIMARY KEY(source, offset));
CREATE TABLE IF NOT EXISTS offsets(source TEXT PRIMARY KEY, offset INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS dnc_registry(customer_ref TEXT PRIMARY KEY, effective_ts REAL NOT NULL);
"""


class Store:
    def __init__(self, path: str, policy: Policy):
        self.policy = policy
        self.conn = sqlite3.connect(path, timeout=30)
        if path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    # ------------------------------------------------------------------ writes
    def commit_batch(self, results: list[AuditResult], rejects: list[tuple], source: str | None = None,
                     new_offset: int | None = None) -> int:
        """One atomic transaction: audits + violations + dead letters + stream offset + cross-call reconcile."""
        applied = 0
        with self.conn:
            touched: set[str] = set()
            for r in results:
                row = self.conn.execute("SELECT content_hash, policy_sha FROM audits WHERE call_id=?", (r.call_id,)).fetchone()
                if row == (r.content_hash, r.policy_sha):
                    continue  # exact duplicate delivery -> no-op (exactly-once effect)
                old = self.conn.execute("SELECT customer_ref FROM audits WHERE call_id=?", (r.call_id,)).fetchone()
                if old:
                    touched.add(old[0])
                self.conn.execute("DELETE FROM violations WHERE call_id=?", (r.call_id,))
                self.conn.execute("INSERT OR REPLACE INTO audits VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (r.call_id, r.content_hash, r.policy_sha, r.agent_id, r.agent_version, r.customer_ref,
                                   r.start_ts, r.utc_offset_min, r.optout_ts, r.verdict, r.risk, len(r.violations), r.error))
                self.conn.executemany("INSERT INTO violations VALUES(?,?,?,?,?,?,?)",
                                      [(r.call_id, v.rule_id, v.severity, v.scope, v.turn, v.evidence, v.detail) for v in r.violations])
                touched.add(r.customer_ref)
                applied += 1
            self.conn.executemany("INSERT OR IGNORE INTO rejects VALUES(?,?,?,?)", rejects)
            self._reconcile(touched)
            if source is not None and new_offset is not None:
                self.conn.execute("INSERT INTO offsets VALUES(?,?) ON CONFLICT(source) DO UPDATE SET offset=excluded.offset",
                                  (source, new_offset))
        return applied

    def load_dnc_registry(self, rows: list[tuple[str, float]]) -> None:
        with self.conn:
            self.conn.executemany("INSERT INTO dnc_registry VALUES(?,?) ON CONFLICT(customer_ref) DO UPDATE SET "
                                  "effective_ts=MIN(effective_ts, excluded.effective_ts)", rows)
            self._reconcile({r[0] for r in rows})

    def get_offset(self, source: str) -> int:
        row = self.conn.execute("SELECT offset FROM offsets WHERE source=?", (source,)).fetchone()
        return row[0] if row else 0

    # ------------------------------------------------------------------ cross-call rules (order independent)
    def _reconcile(self, refs: set[str]) -> None:
        pol = self.policy
        for ref in sorted(refs):
            calls = self.conn.execute("SELECT call_id,start_ts,utc_offset_min,optout_ts FROM audits WHERE customer_ref=? "
                                      "ORDER BY start_ts, call_id", (ref,)).fetchall()
            if not calls:
                continue
            ids = [c[0] for c in calls]
            self.conn.executemany("DELETE FROM violations WHERE call_id=? AND scope='xcall'", [(i,) for i in ids])
            dnc_candidates = [c[3] for c in calls if c[3] is not None]
            reg = self.conn.execute("SELECT effective_ts FROM dnc_registry WHERE customer_ref=?", (ref,)).fetchone()
            if reg:
                dnc_candidates.append(reg[0])
            dnc_ts = min(dnc_candidates) if dnc_candidates else None
            new: list[tuple] = []
            per_day: dict[int, int] = defaultdict(int)
            starts = [c[1] for c in calls]
            for k, (cid, st, off, _) in enumerate(calls):
                if "X01_DNC_VIOLATION" not in pol.disabled and dnc_ts is not None and st > dnc_ts:
                    new.append((cid, "X01_DNC_VIOLATION", pol.severities["X01_DNC_VIOLATION"], "xcall", -1,
                                "call placed after opt-out", f"{(st - dnc_ts) / 3600:.1f}h after opt-out/registry effective time"))
                day = int((st + off * 60) // 86400)
                per_day[day] += 1
                week_n = sum(1 for s in starts[: k + 1] if s > st - 7 * 86400)
                if "X02_CONTACT_FREQUENCY_EXCEEDED" not in pol.disabled and (
                        per_day[day] > pol.limits.max_calls_per_day or week_n > pol.limits.max_calls_per_week):
                    new.append((cid, "X02_CONTACT_FREQUENCY_EXCEEDED", pol.severities["X02_CONTACT_FREQUENCY_EXCEEDED"], "xcall", -1,
                                "contact frequency cap exceeded",
                                f"{per_day[day]} calls that local day, {week_n} in trailing 7 days"))
            self.conn.executemany("INSERT INTO violations VALUES(?,?,?,?,?,?,?)", new)
            for cid, *_ in calls:
                self._rescore(cid)

    def _rescore(self, call_id: str) -> None:
        err = self.conn.execute("SELECT error FROM audits WHERE call_id=?", (call_id,)).fetchone()[0]
        sev = [r[0] for r in self.conn.execute("SELECT severity FROM violations WHERE call_id=?", (call_id,))]
        risk, verdict = (1.0, "UNAUDITED") if err else score(sev)
        self.conn.execute("UPDATE audits SET risk=?, verdict=?, n_viol=? WHERE call_id=?", (risk, verdict, len(sev), call_id))

    # ------------------------------------------------------------------ reads
    def digest(self) -> str:
        """Canonical fingerprint of the whole audit state - used to prove order-independence & crash-recovery."""
        h = hashlib.sha256()
        for row in self.conn.execute("SELECT call_id,content_hash,policy_sha,verdict,printf('%.6f',risk),n_viol,error,"
                                     "printf('%.3f',IFNULL(optout_ts,-1)) FROM audits ORDER BY call_id"):
            h.update(repr(row).encode())
        for row in self.conn.execute("SELECT call_id,rule_id,severity,scope,turn_index,evidence,detail FROM violations "
                                     "ORDER BY call_id,rule_id,scope"):
            h.update(repr(row).encode())
        for (s,) in self.conn.execute("SELECT line_sha FROM rejects ORDER BY line_sha"):
            h.update(s.encode())
        return h.hexdigest()

    def counts(self) -> dict:
        q = self.conn.execute
        return {"audited": q("SELECT COUNT(*) FROM audits").fetchone()[0],
                "rejected": q("SELECT COUNT(*) FROM rejects").fetchone()[0],
                "verdicts": dict(q("SELECT verdict, COUNT(*) FROM audits GROUP BY verdict ORDER BY verdict").fetchall())}

    def rule_counts(self) -> dict[str, int]:
        return dict(self.conn.execute("SELECT rule_id, COUNT(*) FROM violations GROUP BY rule_id ORDER BY rule_id"))

    def violated_rules_by_call(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = defaultdict(set)
        for cid, rid in self.conn.execute("SELECT call_id, rule_id FROM violations"):
            out[cid].add(rid)
        return out
