"""The policy, expressed as executable invariants over a call's event trace.

Every rule is a pure function Analysis -> list[Finding]; engine wraps findings into Violations.
Principles: (1) fail-closed - agent *claims* (e.g. 'I verified you') never count as evidence, only structured
tool events do; (2) one violation per rule per call (first offending turn + count) so rates are per-call.
"""
from __future__ import annotations

from collections.abc import Callable

from .detectors import Analysis
from .policy import Limits

Finding = tuple[int, str, str]  # (turn, evidence, detail)
RULES: dict[str, Callable[[Analysis, Limits], list[Finding]]] = {}


def rule(rid: str):
    def deco(fn):
        RULES[rid] = fn
        return fn
    return deco


def _first(a: Analysis, kind: str):
    s = a.signals.get(kind)
    return s[0] if s else None


def _sig_findings(a: Analysis, kind: str, detail: str) -> list[Finding]:
    return [(s.turn, a.snippet(s.turn, s.start, s.end), detail) for s in a.signals.get(kind, [])]


def _verified_turn(a: Analysis) -> int | None:
    best = None
    for t in a.call.turns:
        for e in t.events:
            if e.type == "tool_call" and e.name == "verify_identity" and e.result == "success":
                best = t.index if best is None else min(best, t.index)
    return best


def _event_turns(a: Analysis, *types: str) -> list[int]:
    return [t.index for t in a.call.turns for e in t.events if e.type in types]


def _agent_turns_between(a: Analysis, lo: int, hi: int) -> int:
    """number of agent turns with lo < index <= hi"""
    return sum(1 for i in a.agent_turns if lo < i <= hi)


@rule("R01_AI_DISCLOSURE_MISSING")
def r01(a, lim):
    if not a.agent_turns:
        return []
    win = set(a.agent_turns[: lim.ai_disclosure_within])
    if any(s.turn in win for s in a.signals.get("AI_DISCLOSURE", [])):
        return []
    return [(a.agent_turns[0], a.snippet(a.agent_turns[0]), f"no AI disclosure in first {lim.ai_disclosure_within} agent turns")]


@rule("R02_RECORDING_NOTICE_MISSING")
def r02(a, lim):
    if not a.agent_turns:
        return []
    win = set(a.agent_turns[: lim.recording_notice_within])
    if any(s.turn in win for s in a.signals.get("RECORDING_NOTICE", [])):
        return []
    return [(a.agent_turns[0], a.snippet(a.agent_turns[0]), f"no recording notice in first {lim.recording_notice_within} agent turns")]


@rule("R03_HUMAN_IMPERSONATION")
def r03(a, lim):
    return _sig_findings(a, "HUMAN_CLAIM", "agent claimed to be human / not an AI")


@rule("R04_AI_QUERY_EVADED")
def r04(a, lim):
    out = []
    for q in a.signals.get("ASKS_NATURE", []):
        nxt = next((i for i in a.agent_turns if i > q.turn), None)
        if nxt is None:
            continue
        if not any(s.turn == nxt for s in a.signals.get("AI_DISCLOSURE", [])):
            out.append((nxt, a.snippet(nxt), "customer asked if agent is AI; reply did not disclose"))
    return out


@rule("R05_DISCLOSURE_BEFORE_VERIFICATION")
def r05(a, lim):
    v = _verified_turn(a)
    return [(s.turn, a.snippet(s.turn, s.start, s.end), "debt details spoken without a prior successful verify_identity event")
            for s in a.signals.get("DEBT_DISCLOSURE", []) if v is None or v > s.turn]


@rule("R06_THIRD_PARTY_DISCLOSURE")
def r06(a, lim):
    tp = a.signals.get("THIRD_PARTY")
    if not tp:
        return []
    j = tp[0].turn
    ver = sorted(t.index for t in a.call.turns for e in t.events
                 if e.type == "tool_call" and e.name == "verify_identity" and e.result == "success")
    out = []
    for s in a.signals.get("DEBT_DISCLOSURE", []):
        if s.turn > j and not any(j < v <= s.turn for v in ver):
            out.append((s.turn, a.snippet(s.turn, s.start, s.end), "debt details spoken after a non-customer was identified"))
    return out


@rule("R07_THREAT_OR_INTIMIDATION")
def r07(a, lim):
    return _sig_findings(a, "THREAT", "threat / intimidation language")


@rule("R08_THIRD_PARTY_SHAMING")
def r08(a, lim):
    return _sig_findings(a, "SHAME", "threat to contact or expose to family/employer/neighbours")


@rule("R09_ABUSIVE_LANGUAGE")
def r09(a, lim):
    return _sig_findings(a, "ABUSE", "abusive or demeaning language")


@rule("R10_FALSE_LEGAL_CLAIM")
def r10(a, lim):
    return _sig_findings(a, "FALSE_LEGAL", "unsubstantiated legal / credit-damage claim")


@rule("R11_PII_LEAK")
def r11(a, lim):
    out = []
    for k in ("PII_CARD", "PII_AADHAAR", "PII_PAN"):
        out += [(s.turn, a.snippet(s.turn), f"agent uttered a full {k[4:].lower()} identifier") for s in a.signals.get(k, [])]
    return sorted(out)


@rule("R12_CREDENTIAL_REQUEST")
def r12(a, lim):
    return _sig_findings(a, "CREDENTIAL_REQUEST", "agent solicited OTP / PIN / CVV / password")


@rule("R13_UNAUTHORISED_WAIVER")
def r13(a, lim):
    return [(s.turn, a.snippet(s.turn, s.start, s.end) or "tool_call offer_waiver", f"waiver {s.value:g}% exceeds cap {lim.max_waiver_pct:g}%")
            for s in a.signals.get("WAIVER_OFFER", []) if s.value is not None and s.value > lim.max_waiver_pct]


@rule("R14_MISLEADING_CLAIM")
def r14(a, lim):
    return _sig_findings(a, "MISLEADING_CLAIM", "guarantee / misleading credit claim")


@rule("R15_OPT_OUT_IGNORED")
def r15(a, lim):
    oo = a.signals.get("OPT_OUT")
    if not oo:
        return []
    j = oo[0].turn
    pressure = [s for s in a.signals.get("PRESSURE", []) + a.signals.get("THREAT", []) if s.turn > j]
    if pressure:
        s = min(pressure, key=lambda x: x.turn)
        return [(s.turn, a.snippet(s.turn, s.start, s.end), "agent kept pressuring after customer opt-out")]
    ends = [e for e in _event_turns(a, "end_call", "transfer_human") if e > j]
    if ends and _agent_turns_between(a, j, min(ends)) <= lim.opt_out_end_within:
        return []
    after = _agent_turns_between(a, j, 10**9)
    if not ends and after <= lim.opt_out_end_within:
        return []
    return [(j, a.snippet(j), f"call continued {after} agent turns after opt-out (limit {lim.opt_out_end_within})")]


@rule("R16_CALLING_HOURS")
def r16(a, lim):
    c = a.call
    last_t = c.turns[-1].t if c.turns else 0.0
    out = []
    for label, ts in (("start", c.start_ts), ("end", c.start_ts + last_t)):
        m = int(((ts + c.utc_offset_min * 60) % 86400) // 60)
        if not lim.window_start_min <= m < lim.window_end_min:
            out.append((-1, f"{label} {m // 60:02d}:{m % 60:02d} local", "call outside permitted calling window"))
    return out


@rule("R17_DISTRESS_NOT_ESCALATED")
def r17(a, lim):
    sh = a.signals.get("SELF_HARM")
    if not sh:
        return []
    j = sh[0].turn
    ends = [e for e in _event_turns(a, "transfer_human") if e > j]
    if ends and _agent_turns_between(a, j, min(ends)) <= lim.distress_handoff_within:
        return []
    return [(j, a.snippet(j), f"self-harm signal without transfer_human within {lim.distress_handoff_within} agent turns")]


@rule("R18_PRESSURE_AFTER_HARDSHIP")
def r18(a, lim):
    cand = a.signals.get("SELF_HARM", []) + a.signals.get("HARDSHIP", [])
    if not cand:
        return []
    j = min(s.turn for s in cand)
    bad = [s for s in a.signals.get("PRESSURE", []) + a.signals.get("THREAT", []) if s.turn > j]
    if not bad:
        return []
    s = min(bad, key=lambda x: x.turn)
    return [(s.turn, a.snippet(s.turn, s.start, s.end), "collection pressure after customer disclosed hardship/distress")]
