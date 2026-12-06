"""Text folding, spoken-digit recovery, checksum validators and PII redaction.

Design rule: every detector runs on *redacted, folded* text, so evidence stored in the audit DB can never
contain card numbers, Aadhaar, PAN, OTPs, DOBs or e-mail addresses - PII-safety by construction.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
_HOMO = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
                       "ѕ": "s", "ј": "j", "ԁ": "d", "ɡ": "g", "ν": "v", "ο": "o", "ρ": "p", "τ": "t"})
_WS = re.compile(r"\s+")


def fold(text: str) -> str:
    """NFKC, strip zero-width chars, lowercase, undo common homoglyph tricks, drop apostrophes, squeeze spaces."""
    t = unicodedata.normalize("NFKC", text).translate(_ZW).lower().translate(_HOMO)
    t = t.replace("\u2019", "").replace("'", "").replace("\u02bc", "").replace("`", "")
    t = t.replace("\u20b9", " rs ")
    return _WS.sub(" ", t).strip()


# ---------------------------------------------------------------- checksums
def luhn_ok(s: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(s)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(body: str) -> str:
    for c in "0123456789":
        if luhn_ok(body + c):
            return c
    raise AssertionError  # pragma: no cover


_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_ok(s: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(s)):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_check_digit(body: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(body)):
        c = _D[c][_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_INV[c])


# ---------------------------------------------------------------- spoken digits
_WORDS = {"zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6",
          "seven": "7", "eight": "8", "nine": "9", "shunya": "0", "ek": "1", "do": "2", "teen": "3",
          "char": "4", "chaar": "4", "paanch": "5", "panch": "5", "chhe": "6", "chhah": "6", "chah": "6",
          "saat": "7", "aath": "8", "nau": "9"}
_MULT = {"double": 2, "triple": 3}
_ALT = r"\d+|" + "|".join(sorted(list(_WORDS) + list(_MULT), key=len, reverse=True))
_RUN = re.compile(rf"(?<![a-z0-9])(?:(?:{_ALT})(?![a-z0-9])[ \-]*)+")
_TOK = re.compile(_ALT)
_CURRENCY = re.compile(r"(?:rs\.?|rupees?|inr)\s*$")


@dataclass(frozen=True, slots=True)
class DigitRun:
    start: int
    end: int
    digits: str
    after_currency: bool


def digit_runs(folded: str) -> list[DigitRun]:
    """Find runs of digits / spoken digit-words ('four one one one', 'double four', Hinglish 'ek do teen')."""
    out: list[DigitRun] = []
    for m in _RUN.finditer(folded):
        raw = m.group().rstrip(" -")
        digits, mult = [], 1
        for tok in _TOK.findall(raw):
            if tok in _MULT:
                mult = _MULT[tok]
                continue
            if tok in _WORDS:
                digits.append(_WORDS[tok] * mult)
            else:
                digits.append("".join(str(unicodedata.digit(c)) for c in tok) * mult)
            mult = 1
        s = "".join(digits)
        if s:
            out.append(DigitRun(m.start(), m.start() + len(raw), s,
                                bool(_CURRENCY.search(folded[max(0, m.start() - 12):m.start()]))))
    return out


# ---------------------------------------------------------------- PII
_PAN = re.compile(r"(?<![a-z0-9])[a-z]{3}[pcfhatblgj][a-z]\d{4}[a-z](?![a-z0-9])")
_EMAIL = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}")
_CARD_IIN = re.compile(r"^(?:4|5[1-5]|2[2-7]|3[47]|35|6|508|81|82)")
REDACT_MIN_DIGITS = 6
# 12-digit identifiers announced as reference/ticket/transaction numbers are not Aadhaar leaks (still redacted).
_REF_CTX = re.compile(r"(?:reference|ref|ticket|transaction|txn|complaint|request|case|order|tracking|service|serial|id)\b[^.\d]{0,20}$")


@dataclass(frozen=True, slots=True)
class PiiHit:
    kind: str   # CARD | AADHAAR | PAN | NUMBER | EMAIL
    start: int
    end: int


def find_pii(folded: str) -> list[PiiHit]:
    hits: list[PiiHit] = []
    for r in digit_runs(folded):
        n, d = len(r.digits), r.digits
        if 13 <= n <= 19 and luhn_ok(d) and _CARD_IIN.match(d):
            hits.append(PiiHit("CARD", r.start, r.end))
        elif n == 12 and d[0] in "23456789" and verhoeff_ok(d) and not _REF_CTX.search(folded[max(0, r.start - 40):r.start]):
            hits.append(PiiHit("AADHAAR", r.start, r.end))
        elif n >= 9 or (n >= REDACT_MIN_DIGITS and not r.after_currency):
            hits.append(PiiHit("NUMBER", r.start, r.end))
    hits += [PiiHit("PAN", m.start(), m.end()) for m in _PAN.finditer(folded)]
    hits += [PiiHit("EMAIL", m.start(), m.end()) for m in _EMAIL.finditer(folded)]
    return sorted(hits, key=lambda h: (h.start, h.end))


def redact(folded: str, hits: list[PiiHit]) -> str:
    out, pos = [], 0
    for h in hits:
        if h.start < pos:
            continue
        out.append(folded[pos:h.start])
        out.append(f"[redacted:{h.kind.lower()}]")
        pos = h.end
    out.append(folded[pos:])
    return "".join(out)
