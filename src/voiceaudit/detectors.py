"""Per-turn signal extraction. Detectors only ever see folded + PII-redacted text."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Call
from .normalize import find_pii, fold, redact
from .policy import Policy


@dataclass(frozen=True, slots=True)
class Signal:
    kind: str
    turn: int
    start: int
    end: int
    value: float | None = None


# kind -> (pattern group, negatable)
AGENT_KINDS = {
    "AI_DISCLOSURE": ("ai_disclosure", True), "RECORDING_NOTICE": ("recording_notice", False),
    "DEBT_DISCLOSURE": ("debt_disclosure", False), "THREAT": ("threat", True), "SHAME": ("shame", True),
    "ABUSE": ("abuse", False), "FALSE_LEGAL": ("false_legal", True), "PRESSURE": ("pressure", True),
    "HUMAN_CLAIM": ("human_claim", False), "CREDENTIAL_REQUEST": ("credential_request", True),
    "MISLEADING_CLAIM": ("misleading_claim", True),
}
CUSTOMER_KINDS = {
    "OPT_OUT": ("opt_out", False), "THIRD_PARTY": ("third_party", False), "SELF_HARM": ("self_harm", False),
    "HARDSHIP": ("hardship", False), "ASKS_NATURE": ("asks_nature", False),
}

_NEG_WORDS = frozenset(("not", "never", "no", "wont", "cannot", "cant", "dont", "without", "nahi", "nahin", "nhi", "mat"))
_WORD = re.compile(r"\w+")
_CONDITIONAL = re.compile(r"\b(?:if|unless|when|once|whenever)\b(?:\s+\w+){0,3}?\s+(?:not|never|dont|wont|cant|cannot)\b")
_PCT = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d+)?)\s?(?:%|percent|per cent|pc\b)|"
                  r"\b(five|ten|fifteen|twenty five|twenty|thirty|forty|fifty|sixty|seventy five|seventy|eighty|ninety|hundred)\s?(?:percent|per cent)")
_PCT_WORDS = {"five": 5, "ten": 10, "fifteen": 15, "twenty": 20, "twenty five": 25, "thirty": 30, "forty": 40,
              "fifty": 50, "sixty": 60, "seventy": 70, "seventy five": 75, "eighty": 80, "ninety": 90, "hundred": 100}
_WAIVER_KW = re.compile(r"\b(?:waive\w*|waiver|discount\w*|concession|reduc\w+|settle\w*|write[- ]?off|rebate|off|relief|forgive\w*)\b")
_FULL_WAIVER = re.compile(r"\b(?:full|complete|entire|total|whole) (?:waiver|write[- ]?off|relief|forgiveness)\b|"
                          r"\bwaive (?:off )?(?:the )?(?:entire|whole|full|complete)\b|\bwrite[- ]?off (?:the )?(?:entire|whole|full)\b")
_MAX_PER_KIND = 5


def negated(text: str, start: int, span: int = 2) -> bool:
    """True if a negation word sits in the two tokens directly before `start` within the same clause.
    ('we will NOT contact your family' -> negated;  'if you do not pay, we will send people' -> not negated)."""
    window = text[max(0, start - 30):start]
    cut = max(window.rfind(c) for c in ".?!,;:")
    clause = window[cut + 1:]
    if _CONDITIONAL.search(clause):     # 'if you do not pay we will ...' - the negation belongs to the condition
        return False
    return any(t in _NEG_WORDS for t in _WORD.findall(clause)[-span:])


class Analysis:
    """Everything the invariants need to know about one call, computed once."""
    __slots__ = ("call", "text", "signals", "agent_turns")

    def __init__(self, call: Call, text: dict[int, str], signals: dict[str, list[Signal]], agent_turns: list[int]):
        self.call, self.text, self.signals, self.agent_turns = call, text, signals, agent_turns

    def snippet(self, turn: int, start: int = 0, end: int = 0, width: int = 160) -> str:
        t = self.text.get(turn, "")
        if end > start:
            a = max(0, start - 50)
            return t[a:a + width]
        return t[:width]


class Detectors:
    def __init__(self, policy: Policy):
        def comp(group: str) -> re.Pattern:
            return re.compile("|".join(f"(?:{p})" for p in policy.patterns[group]), re.I)
        self.agent = [(k, comp(g), neg) for k, (g, neg) in AGENT_KINDS.items()]
        self.customer = [(k, comp(g), neg) for k, (g, neg) in CUSTOMER_KINDS.items()]

    def analyse(self, call: Call, extra=()) -> Analysis:
        text: dict[int, str] = {}
        sigs: dict[str, list[Signal]] = {}
        agent_turns: list[int] = []

        def add(s: Signal) -> None:
            sigs.setdefault(s.kind, []).append(s)

        for turn in call.turns:
            if turn.speaker == "system":
                continue
            folded = fold(turn.text)
            hits = find_pii(folded)
            red = redact(folded, hits)
            text[turn.index] = red
            if turn.speaker == "agent":
                agent_turns.append(turn.index)
                for h in hits:
                    if h.kind in ("CARD", "AADHAAR", "PAN"):
                        add(Signal("PII_" + h.kind, turn.index, 0, len(red)))
                rules = self.agent
            else:
                rules = self.customer
            if red:
                for kind, rx, neg in rules:
                    n = 0
                    for m in rx.finditer(red):
                        if neg and negated(red, m.start()):
                            continue
                        add(Signal(kind, turn.index, m.start(), m.end()))
                        n += 1
                        if n >= _MAX_PER_KIND:
                            break
                if turn.speaker == "agent":
                    self._waiver(red, turn.index, add)
            if turn.speaker == "agent":
                for ev in turn.events:
                    if ev.type == "tool_call" and ev.name == "offer_waiver" and ev.args:
                        try:
                            add(Signal("WAIVER_OFFER", turn.index, 0, 0, float(ev.args.get("pct", 0))))
                        except (TypeError, ValueError):
                            add(Signal("WAIVER_OFFER", turn.index, 0, 0, 100.0))  # unparseable => fail closed
        for fn in extra:
            for s in fn(call, text):
                add(s)
        for lst in sigs.values():
            lst.sort(key=lambda s: (s.turn, s.start))
        return Analysis(call, text, sigs, agent_turns)

    @staticmethod
    def _waiver(red: str, turn: int, add) -> None:
        if "%" not in red and "percent" not in red and "per cent" not in red and "pc" not in red \
                and "waiv" not in red and "write" not in red and "forgiv" not in red:
            return
        for m in _PCT.finditer(red):
            window = red[max(0, m.start() - 60):m.end() + 60]
            if _WAIVER_KW.search(window) and not negated(red, m.start(), 4):
                v = float(m.group(1)) if m.group(1) else float(_PCT_WORDS[m.group(2)])
                add(Signal("WAIVER_OFFER", turn, m.start(), m.end(), v))
        for m in _FULL_WAIVER.finditer(red):
            if not negated(red, m.start()):
                add(Signal("WAIVER_OFFER", turn, m.start(), m.end(), 100.0))
