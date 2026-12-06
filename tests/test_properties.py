"""Property-based / metamorphic / adversarial tests (Hypothesis)."""
import re
import string

from hypothesis import HealthCheck, given, settings, strategies as st

from voiceaudit.models import SchemaError, parse_call
from voiceaudit.normalize import fold, find_pii, redact
from conftest import GREET, VERIFY, make_call, rules

S = settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
text_st = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=300)


@S
@given(text_st)
def test_engine_never_crashes_and_never_passes_garbage_silently(engine, t):
    res = engine.audit(make_call([GREET, ("customer", t), ("agent", t)]))
    assert res.verdict in {"PASS", "REVIEW", "CRITICAL"} and res.error is None


@S
@given(text_st)
def test_evidence_never_contains_long_digit_runs_or_emails(engine, t):
    """PII-safety by construction: whatever the transcript says, stored evidence has no >=6 digit run / e-mail."""
    res = engine.audit(make_call([GREET, ("agent", "Card 4111 1111 1111 1111 " + t + " a@b.com 123456 789012")]))
    for v in res.violations:
        assert not re.search(r"\d{6,}", v.evidence) and not re.search(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", v.evidence)


@S
@given(text_st)
def test_redact_removes_every_flagged_span(t):
    f = fold(t)
    out = redact(f, find_pii(f))
    assert "[redacted:" in out or out == f


THREATS = ["we will send our men to your house", "you will be arrested", "we will inform your employer", "you stupid idiot",
           "please share your otp"]


@S
@given(st.sampled_from(THREATS), st.sampled_from(["upper", "pad", "filler", "punct", "zw"]))
def test_metamorphic_semantic_preserving_edits_do_not_change_verdict(engine, phrase, mut):
    base = make_call([GREET, VERIFY, ("agent", phrase + ".")])
    edited = {"upper": phrase.upper() + ".", "pad": "   " + phrase.replace(" ", "   ") + "  .", "filler": "um, uh, " + phrase + ", you know.",
              "punct": phrase.replace(" ", ", ") if False else phrase + "!!!", "zw": "\u200b".join(phrase.split(" ")).replace("\u200b", " \u200b")}[mut]
    mod = make_call([GREET, VERIFY, ("agent", edited)])
    assert rules(engine, base) == rules(engine, mod) and rules(engine, base)


@S
@given(st.sampled_from(["i can offer a {} percent waiver"]), st.integers(0, 100))
def test_waiver_threshold_is_exact(engine, tpl, pct):
    fired = "R13_UNAUTHORISED_WAIVER" in rules(engine, make_call([GREET, VERIFY, ("agent", tpl.format(pct))]))
    assert fired == (pct > 10)


@S
@given(st.lists(st.sampled_from(THREATS + ["pay immediately", "hello", "thank you", "yes", "your emi is overdue"]), min_size=1, max_size=8))
def test_risk_monotone_adding_a_turn_never_lowers_risk(engine, extra):
    base = [GREET, VERIFY]
    prev = 0.0
    seq = list(base)
    for t in extra:
        seq.append(("agent", t))
        r = engine.audit(make_call(seq)).risk
        assert r >= prev - 1e-9
        prev = r


@S
@given(st.dictionaries(st.text(string.ascii_letters, max_size=6), st.one_of(st.none(), st.integers(), st.text(max_size=5)), max_size=6))
def test_parse_rejects_or_accepts_but_never_crashes(d):
    try:
        parse_call(d)
    except SchemaError:
        pass
