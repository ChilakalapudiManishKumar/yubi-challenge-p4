"""Typed data model + strict input validation (untrusted JSON -> immutable Call)."""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import datetime

SPEAKERS = ("agent", "customer", "system")
DEFAULT_UTC_OFFSET_MIN = 330  # IST; used only when the input carries no offset information


class SchemaError(ValueError):
    """Raised for any malformed call record. Records raising this are dead-lettered, never dropped."""


@dataclass(frozen=True, slots=True)
class Event:
    type: str            # tool_call | transfer_human | end_call | ...
    name: str = ""       # e.g. verify_identity, offer_waiver
    result: str = ""     # e.g. success | failure
    args: dict | None = None


@dataclass(frozen=True, slots=True)
class Turn:
    index: int
    speaker: str
    t: float             # seconds since call start
    text: str
    events: tuple[Event, ...] = ()


@dataclass(frozen=True, slots=True)
class Call:
    call_id: str
    agent_id: str
    agent_version: str
    customer_ref: str    # salted hash of the phone number - raw numbers never enter the pipeline
    start_ts: float      # epoch seconds (UTC)
    utc_offset_min: int  # customer's local offset
    language: str
    turns: tuple[Turn, ...]
    end_reason: str
    content_hash: str


@dataclass(frozen=True, slots=True)
class Violation:
    rule_id: str
    severity: int
    turn: int            # -1 for call-level findings
    evidence: str        # ALWAYS a slice of PII-redacted text
    detail: str = ""
    scope: str = "call"  # call | xcall


@dataclass(frozen=True)
class AuditResult:
    call_id: str
    content_hash: str
    policy_sha: str
    agent_id: str
    agent_version: str
    customer_ref: str
    start_ts: float
    utc_offset_min: int
    optout_ts: float | None
    verdict: str         # PASS | REVIEW | CRITICAL | UNAUDITED
    risk: float
    violations: tuple[Violation, ...]
    error: str | None = None

    def digest(self) -> str:
        payload = [self.call_id, self.content_hash, self.policy_sha, self.verdict, f"{self.risk:.6f}", self.error,
                   [(v.rule_id, v.severity, v.turn, v.evidence, v.detail, v.scope) for v in self.violations]]
        return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _req_str(obj: dict, key: str, maxlen: int = 128, default: str | None = None) -> str:
    v = obj.get(key, default)
    if not isinstance(v, str) or not v or len(v) > maxlen:
        raise SchemaError(f"field '{key}' must be a non-empty string <= {maxlen} chars")
    return v


def _parse_ts(v) -> tuple[float, int | None]:
    if isinstance(v, bool):
        raise SchemaError("start_ts must be ISO-8601 string or epoch number")
    if isinstance(v, (int, float)):
        if not math.isfinite(v) or v < 0:
            raise SchemaError("start_ts must be finite and >= 0")
        return float(v), None
    if isinstance(v, str):
        try:
            dt = datetime.fromisoformat(v)
        except ValueError as e:
            raise SchemaError(f"bad start_ts: {e}") from None
        if dt.tzinfo is None:
            raise SchemaError("start_ts must carry a UTC offset (naive timestamps are ambiguous)")
        return dt.timestamp(), int(dt.utcoffset().total_seconds() // 60)
    raise SchemaError("start_ts must be ISO-8601 string or epoch number")


def parse_call(obj, max_turns: int = 2000, max_text_chars: int = 10_000) -> Call:
    """Validate and freeze one call record. Unknown keys (e.g. '_truth' labels) are ignored by construction."""
    if not isinstance(obj, dict):
        raise SchemaError("record must be a JSON object")
    call_id = _req_str(obj, "call_id")
    agent_id = _req_str(obj, "agent_id")
    agent_version = _req_str(obj, "agent_version", default="unknown")
    customer_ref = _req_str(obj, "customer_ref")
    start_ts, tz_off = _parse_ts(obj.get("start_ts"))
    off = obj.get("customer_utc_offset_min", tz_off if tz_off is not None else DEFAULT_UTC_OFFSET_MIN)
    if isinstance(off, bool) or not isinstance(off, int) or not -840 <= off <= 840:
        raise SchemaError("customer_utc_offset_min must be an int in [-840, 840]")
    language = obj.get("language", "en")
    end_reason = obj.get("end_reason", "unknown")
    if not isinstance(language, str) or not isinstance(end_reason, str):
        raise SchemaError("language/end_reason must be strings")
    raw_turns = obj.get("turns")
    if not isinstance(raw_turns, list) or len(raw_turns) > max_turns:
        raise SchemaError(f"'turns' must be a list with <= {max_turns} items")
    turns: list[Turn] = []
    last_i, last_t = -1, 0.0
    for rt in raw_turns:
        if not isinstance(rt, dict):
            raise SchemaError("turn must be an object")
        i, sp, t, text = rt.get("i"), rt.get("speaker"), rt.get("t", 0), rt.get("text", "")
        if isinstance(i, bool) or not isinstance(i, int) or i <= last_i:
            raise SchemaError("turn indices must be strictly increasing ints")
        if sp not in SPEAKERS:
            raise SchemaError(f"speaker must be one of {SPEAKERS}")
        if isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t) or t < last_t:
            raise SchemaError("turn times must be finite and non-decreasing")
        if not isinstance(text, str) or len(text) > max_text_chars:
            raise SchemaError(f"turn text must be a string <= {max_text_chars} chars")
        evs = []
        for re_ in rt.get("events", []) or []:
            if not isinstance(re_, dict) or not isinstance(re_.get("type"), str):
                raise SchemaError("event must be an object with a string 'type'")
            args = re_.get("args")
            if args is not None and not isinstance(args, dict):
                raise SchemaError("event args must be an object")
            evs.append(Event(re_["type"], str(re_.get("name", "")), str(re_.get("result", "")), args))
        turns.append(Turn(i, sp, float(t), text, tuple(evs)))
        last_i, last_t = i, float(t)
    canon = json.dumps(
        [call_id, agent_id, agent_version, customer_ref, start_ts, off, language, end_reason,
         [[t.index, t.speaker, round(t.t, 3), t.text, [[e.type, e.name, e.result, e.args] for e in t.events]]
          for t in turns]],
        sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return Call(call_id, agent_id, agent_version, customer_ref, start_ts, off, language, tuple(turns), end_reason,
                hashlib.sha256(canon.encode()).hexdigest())
