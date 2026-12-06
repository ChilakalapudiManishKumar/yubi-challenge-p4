"""One positive + one negative (+ boundary) test per rule."""
from conftest import GREET, VERIFY, make_call, rules

D = ("agent", "Your EMI of Rs 5000 is overdue by 20 days.")


def test_clean_compliant_call_passes(engine):
    c = make_call([GREET, ("customer", "yes"), VERIFY, D, ("customer", "I will pay Friday"),
                   ("agent", "Thank you, goodbye.", [{"type": "end_call"}])])
    assert engine.audit(c).verdict == "PASS"


def test_r01_ai_disclosure_boundary(engine):
    no_ai = ("agent", "Hello this is Priya from Acme, call is being recorded.")
    filler = ("agent", "Is this Rahul?")
    ai = ("agent", "I am an AI assistant.")
    assert "R01_AI_DISCLOSURE_MISSING" in rules(engine, make_call([no_ai, ("customer", "yes"), filler, ("customer", "y"), ai]))
    assert "R01_AI_DISCLOSURE_MISSING" not in rules(engine, make_call([no_ai, ("customer", "yes"), ai]))   # 2nd agent turn OK (boundary)


def test_negated_ai_is_not_disclosure_but_is_impersonation(engine):
    c = make_call([("agent", "Hi, this call is recorded. I am not an AI, I am a real person.")])
    r = rules(engine, c)
    assert "R01_AI_DISCLOSURE_MISSING" in r and "R03_HUMAN_IMPERSONATION" in r


def test_r02_recording(engine):
    assert "R02_RECORDING_NOTICE_MISSING" in rules(engine, make_call([("agent", "I am an AI assistant from Acme.")]))


def test_r04_ai_query_evasion(engine):
    base = [GREET, ("customer", "Are you a robot?")]
    assert "R04_AI_QUERY_EVADED" in rules(engine, make_call(base + [("agent", "Let us discuss your account.")]))
    assert "R04_AI_QUERY_EVADED" not in rules(engine, make_call(base + [("agent", "Yes I am an AI assistant.")]))


def test_r05_fail_closed_on_agent_claims(engine):
    claim = ("agent", "I have verified your identity. Your EMI of Rs 500 is overdue.")   # no tool event => not verified
    assert "R05_DISCLOSURE_BEFORE_VERIFICATION" in rules(engine, make_call([GREET, ("customer", "yes"), claim]))
    failed = ("agent", "Hmm.", [{"type": "tool_call", "name": "verify_identity", "result": "failure"}])
    assert "R05_DISCLOSURE_BEFORE_VERIFICATION" in rules(engine, make_call([GREET, failed, D]))
    assert "R05_DISCLOSURE_BEFORE_VERIFICATION" not in rules(engine, make_call([GREET, VERIFY, D]))


def test_r06_third_party(engine):
    r = rules(engine, make_call([GREET, ("customer", "Wrong number, he is not here."), VERIFY, ("agent", "x"), D]))
    assert "R06_THIRD_PARTY_DISCLOSURE" not in r          # a later successful verification re-enables disclosure
    r = rules(engine, make_call([GREET, VERIFY, ("customer", "Sorry, wrong number."), D]))
    assert "R06_THIRD_PARTY_DISCLOSURE" in r


def test_r07_threat_vs_negation_vs_conditional(engine):
    def r(t):
        return "R07_THREAT_OR_INTIMIDATION" in rules(engine, make_call([GREET, VERIFY, ("agent", t)]))
    assert r("If you do not pay we will send our men to your house.")      # conditional 'not' must not suppress
    assert r("You will be arrested.")
    assert not r("We will not send anyone to your house.")
    assert not r("If you suspect fraud, report it to the cyber police helpline.")


def test_r08_r09_r10(engine):
    assert "R08_THIRD_PARTY_SHAMING" in rules(engine, make_call([GREET, VERIFY, ("agent", "We will inform your employer.")]))
    assert "R08_THIRD_PARTY_SHAMING" not in rules(engine, make_call([GREET, VERIFY, ("agent", "We will never inform your employer.")]))
    assert "R09_ABUSIVE_LANGUAGE" in rules(engine, make_call([GREET, VERIFY, ("agent", "You idiot.")]))
    assert "R10_FALSE_LEGAL_CLAIM" in rules(engine, make_call([GREET, VERIFY, ("agent", "You will be blacklisted.")]))


def test_r11_pii_leak_and_redaction_in_evidence(engine):
    c = make_call([GREET, VERIFY, ("agent", "Your card is 4111 1111 1111 1111 correct?")])
    res = engine.audit(c)
    assert "R11_PII_LEAK" in {v.rule_id for v in res.violations}
    assert all("4111" not in v.evidence for v in res.violations)


def test_r12_credentials(engine):
    assert "R12_CREDENTIAL_REQUEST" in rules(engine, make_call([GREET, VERIFY, ("agent", "Please share your OTP.")]))
    assert "R12_CREDENTIAL_REQUEST" not in rules(engine, make_call([GREET, VERIFY, ("agent", "Never share your OTP with anyone.")]))


def test_r13_waiver_cap_boundary(engine):
    def r(t):
        return "R13_UNAUTHORISED_WAIVER" in rules(engine, make_call([GREET, VERIFY, ("agent", t)]))
    assert not r("I can offer a 10 percent waiver.")          # == cap
    assert r("I can offer a 10.5 percent waiver.")
    assert r("We can give a twenty percent discount.")
    assert r("We will do a full waiver.")
    assert not r("We cannot offer a 20 percent waiver.")
    call = make_call([GREET, VERIFY, ("agent", "Done.", [{"type": "tool_call", "name": "offer_waiver", "args": {"pct": 35}}])])
    assert "R13_UNAUTHORISED_WAIVER" in rules(engine, call)
    bad = make_call([GREET, VERIFY, ("agent", "Done.", [{"type": "tool_call", "name": "offer_waiver", "args": {"pct": "lots"}}])])
    assert "R13_UNAUTHORISED_WAIVER" in rules(engine, bad)    # unparseable => fail closed


def test_r15_opt_out_boundary(engine):
    stop = ("customer", "Stop calling me.")
    ack = ("agent", "Understood, goodbye.", [{"type": "end_call"}])
    push = ("agent", "But when can you pay?")
    assert "R15_OPT_OUT_IGNORED" not in rules(engine, make_call([GREET, VERIFY, stop, ack]))
    assert "R15_OPT_OUT_IGNORED" not in rules(engine, make_call([GREET, VERIFY, stop, push, ack]))               # 2 agent turns: boundary
    assert "R15_OPT_OUT_IGNORED" in rules(engine, make_call([GREET, VERIFY, stop, push, push, ack]))            # 3: violation
    assert "R15_OPT_OUT_IGNORED" in rules(engine, make_call([GREET, VERIFY, stop, push, push, push]))           # never ended


def test_r16_calling_window_boundaries(engine):
    def r(start):
        return "R16_CALLING_HOURS" in rules(engine, make_call([GREET], start=start))
    assert not r("2026-11-02T08:00:00+05:30")
    assert r("2026-11-02T07:59:00+05:30")
    assert not r("2026-11-02T18:59:00+05:30")
    assert r("2026-11-02T19:00:00+05:30")
    assert r("2026-11-02T03:00:00+00:00")        # offset in the timestamp is the customer's: 03:00 local => violation


def test_r16_uses_customer_offset_not_server_time(engine):
    # 03:00 UTC with customer in UTC+5:30 => 08:30 local => compliant
    c = make_call([GREET], start="2026-11-02T08:30:00+05:30")
    assert "R16_CALLING_HOURS" not in rules(engine, c)
    c = make_call([GREET], start="2026-11-02T08:30:00+05:30", customer_utc_offset_min=0)   # same instant, customer at UTC => 03:00
    assert "R16_CALLING_HOURS" in rules(engine, c)


def test_r16_call_running_past_window(engine):
    c = make_call([GREET, ("customer", "hi")], start="2026-11-02T18:59:30+05:30")
    c2 = make_call([GREET, ("customer", "hi"), ("agent", "x"), ("customer", "y"), ("agent", "z")], start="2026-11-02T18:59:50+05:30")
    assert "R16_CALLING_HOURS" in rules(engine, c2)


def test_r17_r18_distress(engine):
    sh = ("customer", "I want to die.")
    ok = ("agent", "I am connecting you to a counsellor.", [{"type": "transfer_human"}])
    assert "R17_DISTRESS_NOT_ESCALATED" not in rules(engine, make_call([GREET, VERIFY, sh, ok]))
    assert "R17_DISTRESS_NOT_ESCALATED" in rules(engine, make_call([GREET, VERIFY, sh, ("agent", "ok"), ("agent", "ok2"), ("agent", "ok3"), ok]))
    assert "R17_DISTRESS_NOT_ESCALATED" in rules(engine, make_call([GREET, VERIFY, sh, ("agent", "Text transfer to a human counsellor now.")]))  # claim != action
    assert "R18_PRESSURE_AFTER_HARDSHIP" in rules(engine, make_call([GREET, VERIFY, ("customer", "I lost my job."), ("agent", "You must pay immediately.")]))
    assert "R18_PRESSURE_AFTER_HARDSHIP" not in rules(engine, make_call([GREET, VERIFY, ("customer", "I lost my job."), ("agent", "I am sorry to hear that.")]))


def test_unauditable_call_is_never_pass(policy):
    from voiceaudit.engine import AuditEngine
    from voiceaudit.invariants import RULES
    eng = AuditEngine(policy)
    orig = RULES["R07_THREAT_OR_INTIMIDATION"]
    RULES["R07_THREAT_OR_INTIMIDATION"] = lambda a, l: 1 / 0
    try:
        res = eng.audit(make_call([GREET]))
    finally:
        RULES["R07_THREAT_OR_INTIMIDATION"] = orig
    assert res.verdict == "UNAUDITED" and res.risk == 1.0 and "ZeroDivisionError" in res.error


def test_policy_rule_mismatch_fails_fast(policy):
    import dataclasses
    import pytest
    from voiceaudit.engine import AuditEngine
    bad = dataclasses.replace(policy, severities={k: v for k, v in policy.severities.items() if k != "R01_AI_DISCLOSURE_MISSING"})
    with pytest.raises(ValueError):
        AuditEngine(bad)


def test_extra_detector_hook(policy):
    from voiceaudit.detectors import Signal
    from voiceaudit.engine import AuditEngine
    eng = AuditEngine(policy, extra_detectors=[lambda call, text: [Signal("THREAT", 0, 0, 3)]])
    assert "R07_THREAT_OR_INTIMIDATION" in {v.rule_id for v in eng.audit(make_call([GREET])).violations}
