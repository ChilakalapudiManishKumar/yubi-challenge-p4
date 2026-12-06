"""AuditEngine: pure, deterministic, fail-closed. audit(call) never raises; any internal fault => UNAUDITED."""
from __future__ import annotations

from .detectors import Detectors
from .invariants import RULES
from .models import AuditResult, Call, Violation
from .policy import Policy
from .scoring import score

XCALL_RULES = ("X01_DNC_VIOLATION", "X02_CONTACT_FREQUENCY_EXCEEDED")


class AuditEngine:
    def __init__(self, policy: Policy, extra_detectors=()):
        unknown = set(policy.severities) - set(RULES) - set(XCALL_RULES)
        missing = (set(RULES) | set(XCALL_RULES)) - set(policy.severities)
        if unknown or missing:
            raise ValueError(f"policy/rule mismatch: unknown={sorted(unknown)} missing={sorted(missing)}")
        self.policy = policy
        self.detectors = Detectors(policy)
        self.extra = tuple(extra_detectors)
        self.active = tuple(r for r in sorted(RULES) if r not in policy.disabled)

    def audit(self, call: Call) -> AuditResult:
        pol, errors = self.policy, []
        try:
            a = self.detectors.analyse(call, self.extra)
        except Exception as e:  # fail closed
            return self._result(call, [], None, f"detector failure: {type(e).__name__}: {e}")
        viols: list[Violation] = []
        for rid in self.active:
            try:
                found = RULES[rid](a, pol.limits)
            except Exception as e:
                errors.append(f"{rid}: {type(e).__name__}: {e}")
                continue
            if found:
                turn, ev, detail = min(found, key=lambda f: f[0])
                if len(found) > 1:
                    detail += f" (+{len(found) - 1} more)"
                viols.append(Violation(rid, pol.severities[rid], turn, ev[: pol.limits.evidence_chars], detail))
        oo = a.signals.get("OPT_OUT")
        optout_ts = None
        if oo:
            t = next(t for t in call.turns if t.index == oo[0].turn)
            optout_ts = call.start_ts + t.t
        return self._result(call, viols, optout_ts, "; ".join(errors) or None)

    def _result(self, call: Call, viols: list[Violation], optout_ts, error: str | None) -> AuditResult:
        viols.sort(key=lambda v: (v.rule_id, v.turn))
        if error:
            risk, verdict = 1.0, "UNAUDITED"
        else:
            risk, verdict = score(v.severity for v in viols)
        return AuditResult(call.call_id, call.content_hash, self.policy.sha256, call.agent_id, call.agent_version,
                           call.customer_ref, call.start_ts, call.utc_offset_min, optout_ts, verdict, risk,
                           tuple(viols), error)

    def audit_safe(self, call: Call) -> AuditResult:
        try:
            return self.audit(call)
        except Exception as e:  # pragma: no cover - defence in depth
            return self._result(call, [], None, f"engine failure: {type(e).__name__}: {e}")
