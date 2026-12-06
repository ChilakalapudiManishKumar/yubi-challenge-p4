"""Policy-as-data: limits, rule severities and detector patterns live in TOML, not in code."""
from __future__ import annotations

import hashlib
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_POLICY = Path(os.environ.get("VOICEAUDIT_POLICY", Path(__file__).resolve().parents[2] / "policies" / "collections_policy.toml"))

REQUIRED_PATTERNS = ("ai_disclosure", "recording_notice", "debt_disclosure", "threat", "shame", "abuse", "false_legal",
                     "pressure", "human_claim", "credential_request", "misleading_claim", "opt_out", "third_party",
                     "self_harm", "hardship", "asks_nature")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Limits:
    window_start_min: int
    window_end_min: int
    max_calls_per_day: int
    max_calls_per_week: int
    ai_disclosure_within: int
    recording_notice_within: int
    opt_out_end_within: int
    distress_handoff_within: int
    max_waiver_pct: float
    max_turns: int
    max_text_chars: int
    max_line_bytes: int
    evidence_chars: int


@dataclass(frozen=True)
class Policy:
    name: str
    version: str
    sha256: str
    limits: Limits
    severities: dict[str, int]
    disabled: frozenset[str]
    patterns: dict[str, tuple[str, ...]]


def _hhmm(s: str) -> int:
    m = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", s)
    if not m:
        raise PolicyError(f"bad HH:MM value: {s!r}")
    return int(m[1]) * 60 + int(m[2])


def load_policy(path: str | os.PathLike | None = None) -> Policy:
    p = Path(path) if path else DEFAULT_POLICY
    raw = p.read_bytes()
    try:
        d = tomllib.loads(raw.decode("utf-8"))
        L = d["limits"]
        lim = Limits(_hhmm(L["calling_window_start"]), _hhmm(L["calling_window_end"]), int(L["max_calls_per_day"]),
                     int(L["max_calls_per_week"]), int(L["ai_disclosure_within_agent_turns"]),
                     int(L["recording_notice_within_agent_turns"]), int(L["opt_out_end_within_agent_turns"]),
                     int(L["distress_handoff_within_agent_turns"]), float(L["max_waiver_pct"]), int(L["max_turns"]),
                     int(L["max_text_chars"]), int(L["max_line_bytes"]), int(L["evidence_chars"]))
        sev, disabled = {}, set()
        for rid, cfg in d["rules"].items():
            s = int(cfg["severity"])
            if not 1 <= s <= 5:
                raise PolicyError(f"{rid}: severity must be 1..5")
            sev[rid] = s
            if not cfg.get("enabled", True):
                disabled.add(rid)
        pats = {k: tuple(v) for k, v in d["patterns"].items()}
    except (KeyError, ValueError, TypeError, tomllib.TOMLDecodeError) as e:
        if isinstance(e, PolicyError):
            raise
        raise PolicyError(f"invalid policy file {p}: {e!r}") from None
    for k in REQUIRED_PATTERNS:
        if not pats.get(k):
            raise PolicyError(f"missing pattern group '{k}'")
    for k, lst in pats.items():
        for rx in lst:
            if len(rx) > 500:
                raise PolicyError(f"pattern too long in '{k}'")
            try:
                re.compile(rx)
            except re.error as e:
                raise PolicyError(f"bad regex in '{k}': {rx!r}: {e}") from None
    if lim.max_calls_per_day < 1 or lim.max_calls_per_week < lim.max_calls_per_day:
        raise PolicyError("frequency caps inconsistent")
    return Policy(d["meta"]["name"], d["meta"]["version"], hashlib.sha256(raw).hexdigest(), lim, sev,
                  frozenset(disabled), pats)
