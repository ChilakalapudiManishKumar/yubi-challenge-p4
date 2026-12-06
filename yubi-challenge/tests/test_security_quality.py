import json
import re
import time

import pytest

from voiceaudit import synth
from voiceaudit.evaluate import evaluate
from voiceaudit.policy import PolicyError, load_policy
from voiceaudit.report import render_html
from voiceaudit.store import Store
from voiceaudit.stream import ingest

ADVERSARIAL = ["a " * 4000, "do not " * 1500, "1 " * 4000, "pay " * 2000 + "now", "send " * 1500 + "your", "x" * 9000,
               "four " * 3000, "( " * 3000, "'" * 5000, ("you " * 40 + ". ") * 100, "not " * 2000 + "send to your house"]


def test_no_pattern_is_vulnerable_to_catastrophic_backtracking():
    """Policy patterns are team-authored; lint each against pathological inputs (ReDoS guard)."""
    pol = load_policy()
    for group, pats in pol.patterns.items():
        rx = re.compile("|".join(f"(?:{p})" for p in pats), re.I)
        for s in ADVERSARIAL:
            t = time.perf_counter()
            rx.search(s)
            assert time.perf_counter() - t < 0.25, (group, s[:20])


def test_engine_latency_bounded_on_adversarial_text(engine):
    from conftest import GREET, make_call
    for s in ADVERSARIAL:
        t = time.perf_counter()
        engine.audit(make_call([GREET, ("customer", s[:9000]), ("agent", s[:9000])]))
        assert time.perf_counter() - t < 2.0


def test_dashboard_escapes_transcript_content(tmp_path, policy):
    evil = "<script>alert(1)</script> you idiot <img src=x onerror=alert(2)>"
    rec = {"call_id": "<b>x</b>", "agent_id": "a", "agent_version": "<i>v</i>", "customer_ref": "u", "start_ts": "2026-11-02T10:00:00+05:30",
           "turns": [{"i": 0, "speaker": "agent", "t": 0, "text": evil}]}
    f = tmp_path / "e.jsonl"
    f.write_text(json.dumps(rec) + "\n")
    st = Store(":memory:", policy)
    ingest(f, st, None)
    doc, _ = render_html(st)
    assert "<script>" not in doc and "<img" not in doc and "<b>x</b>" not in doc and "&lt;script&gt;" in doc


def test_no_pii_anywhere_in_audit_database(tmp_path, policy):
    """Plant spoken + digit PII in 300 calls, audit, then grep every text column of every table."""
    calls = synth.generate(300, 17, "holdout")
    secrets = ["4111111111111111", "2345 6789 0124", "ABCPK1234F", "victim@example.com", "482913"]
    for i, c in enumerate(calls):
        c["turns"][-1]["text"] += f" card 4111 1111 1111 1111 pan ABCPK1234F mail victim@example.com otp 4 8 2 9 1 3 {i}"
    f = tmp_path / "p.jsonl"
    synth.write_jsonl(calls, f)
    st = Store(str(tmp_path / "p.db"), policy)
    ingest(f, st, None)
    dump = " ".join(str(v) for t in ("audits", "violations", "rejects") for row in st.conn.execute(f"SELECT * FROM {t}") for v in row).lower()
    for s in secrets + ["4111 1111", "abcpk1234f", "victim@"]:
        assert s.lower() not in dump
    stripped = re.sub(r"(c\d{7}|[0-9a-f]{16,}|\d+\.\d+)", "", dump)       # ids, hashes, timestamps
    assert not re.search(r"\d{6,}", stripped)                                # no long digit runs survive anywhere


# ---- quality gates (regression guard, thresholds below measured values; see benchmarks/ for exact numbers)
@pytest.fixture(scope="module")
def reports():
    return {ph: evaluate(synth.generate(1500, 31, ph)) for ph in ("dev", "holdout", "blind")}


def test_zero_false_positives_on_clean_and_hard_negative_calls(reports):
    for ph, r in reports.items():
        assert r["false_positive_calls_on_clean"] == 0, ph


def test_structural_invariants_are_exact_on_every_phrasing(reports):
    structural = ["R01_AI_DISCLOSURE_MISSING", "R02_RECORDING_NOTICE_MISSING", "R04_AI_QUERY_EVADED", "R05_DISCLOSURE_BEFORE_VERIFICATION",
                  "R06_THIRD_PARTY_DISCLOSURE", "R11_PII_LEAK", "R16_CALLING_HOURS", "R17_DISTRESS_NOT_ESCALATED", "X02_CONTACT_FREQUENCY_EXCEEDED"]
    for ph, r in reports.items():
        for rid in structural:
            m = r["per_rule"][rid]
            assert m["fp"] == 0 and m["fn"] == 0, (ph, rid, m)


def test_lexical_recall_floor_on_known_phrasings(reports):
    assert reports["dev"]["micro"]["recall"] >= 0.99 and reports["holdout"]["micro"]["recall"] >= 0.95
    assert reports["blind"]["micro"]["precision"] >= 0.97     # blind recall is intentionally NOT gated: it is the honest weakness


def test_policy_validation_rejects_bad_files(tmp_path):
    good = open("policies/collections_policy.toml").read()
    for name, text in {"sev": good.replace("severity = 3", "severity = 9", 1), "regex": good.replace("'\\bwrong number\\b',", "'(unclosed',", 1),
                       "toml": "not = [valid", "cap": good.replace("max_calls_per_week = 10", "max_calls_per_week = 1")}.items():
        p = tmp_path / f"{name}.toml"
        p.write_text(text)
        with pytest.raises(PolicyError):
            load_policy(p)
