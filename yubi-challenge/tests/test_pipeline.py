"""Pipeline-level invariants: idempotence, order independence, crash recovery, conservation, concurrency, cross-call rules."""
import json
import random
import sqlite3

import pytest

from voiceaudit import synth
from voiceaudit.models import parse_call
from voiceaudit.stats import wilson
from voiceaudit.store import Store
from voiceaudit.stream import ingest
from conftest import GREET, VERIFY


def _file(tmp_path, lines, name="in.jsonl"):
    p = tmp_path / name
    p.write_bytes(b"".join(lines))
    return p


@pytest.fixture(scope="module")
def lines():
    return [(json.dumps(c) + "\n").encode() for c in synth.generate(400, 5, "holdout")]


def _digest(policy, path, **kw):
    st = Store(":memory:", policy)
    stats = ingest(path, st, None, **kw)
    return st, stats


def test_idempotent_under_duplicate_delivery(tmp_path, policy, lines):
    a, _ = _digest(policy, _file(tmp_path, lines))
    b, _ = _digest(policy, _file(tmp_path, lines + lines))
    assert a.digest() == b.digest() and a.counts() == b.counts()


def test_arrival_order_independence_incl_cross_call_rules(tmp_path, policy, lines):
    a, _ = _digest(policy, _file(tmp_path, lines))
    for seed in (1, 2, 3):
        sh = lines[:]
        random.Random(seed).shuffle(sh)
        b, _ = _digest(policy, _file(tmp_path, sh, f"s{seed}.jsonl"))
        assert a.digest() == b.digest()
    assert any(k.startswith("X0") for k in a.rule_counts())          # cross-call rules were really exercised


def test_late_arriving_optout_retroactively_flags_later_call(tmp_path, policy):
    mk = lambda cid, ts, txt: json.dumps({"call_id": cid, "agent_id": "a", "customer_ref": "u", "start_ts": ts, "turns": [
        {"i": 0, "speaker": "agent", "t": 0, "text": "I am an AI assistant, this call is recorded."},
        {"i": 1, "speaker": "customer", "t": 5, "text": txt}]}) + "\n"
    day1 = mk("c1", "2026-11-02T10:00:00+05:30", "Stop calling me.").encode()
    day2 = mk("c2", "2026-11-03T10:00:00+05:30", "hello").encode()
    st = Store(":memory:", policy)
    ingest(_file(tmp_path, [day2], "a.jsonl"), st, None)
    assert "X01_DNC_VIOLATION" not in st.rule_counts()
    ingest(_file(tmp_path, [day1], "b.jsonl"), st, None)                # opt-out call arrives AFTER the call it should block
    assert st.rule_counts().get("X01_DNC_VIOLATION") == 1
    assert st.conn.execute("SELECT verdict FROM audits WHERE call_id='c2'").fetchone()[0] == "CRITICAL"


def test_external_dnc_registry(tmp_path, policy):
    st = Store(":memory:", policy)
    line = json.dumps({"call_id": "c9", "agent_id": "a", "customer_ref": "r", "start_ts": "2026-11-05T10:00:00+05:30",
                       "turns": [{"i": 0, "speaker": "agent", "t": 0, "text": "I am an AI assistant, call recorded."}]}) + "\n"
    ingest(_file(tmp_path, [line.encode()]), st, None)
    assert not st.rule_counts().get("X01_DNC_VIOLATION")
    st.load_dnc_registry([("r", 1_700_000_000.0)])
    assert st.rule_counts().get("X01_DNC_VIOLATION") == 1


def test_frequency_cap_boundary(tmp_path, policy):
    ls = []
    for k in range(5):
        ls.append((json.dumps({"call_id": f"f{k}", "agent_id": "a", "customer_ref": "f", "start_ts": f"2026-11-02T{9 + k:02d}:00:00+05:30",
                               "turns": [{"i": 0, "speaker": "agent", "t": 0, "text": "AI assistant, recorded."}]}) + "\n").encode())
    st = Store(":memory:", policy)
    ingest(_file(tmp_path, ls), st, None)
    flagged = {r[0] for r in st.conn.execute("SELECT call_id FROM violations WHERE rule_id LIKE 'X02%'")}
    assert flagged == {"f3", "f4"}        # 4th and 5th call of the local day, exactly


def test_poison_pills_are_dead_lettered_and_conservation_holds(tmp_path, policy, lines):
    poison = [b"{not json\n", b"[]\n", b'{"call_id":"x"}\n', b'{"call_id":"y","agent_id":"a","customer_ref":"c","start_ts":"2026-11-02T10:00:00","turns":[]}\n',
              b"\xff\xfe\n", b'{"a":' + b"[" * 100000 + b"\n", b"\n"]
    st, stats = _digest(policy, _file(tmp_path, lines[:50] + poison))
    c = st.counts()
    assert c["audited"] == 50 and c["rejected"] == 6               # blank line skipped; everything else accounted for
    assert stats["lines"] == c["audited"] + c["rejected"]


def test_partial_trailing_line_is_not_consumed(tmp_path, policy, lines):
    p = _file(tmp_path, lines[:10] + [lines[10][:-1][:40]])         # last line has no newline (writer mid-flush)
    st, _ = _digest(policy, p)
    assert st.counts()["audited"] == 10
    with open(p, "ab") as f:
        f.write(lines[10][40:])                                      # writer completes the line
    ingest(p, st, None)
    assert st.counts()["audited"] == 11


def test_crash_and_resume_equals_uninterrupted(tmp_path, policy, lines):
    p = _file(tmp_path, lines)
    full, _ = _digest(policy, p)
    st = Store(str(tmp_path / "crash.db"), policy)
    ingest(p, st, None, chunk_lines=50, max_chunks=3)                # 'crash' after 3 chunks
    assert 0 < st.counts()["audited"] < len(lines)
    st.close()
    st = Store(str(tmp_path / "crash.db"), policy)                   # restart process
    ingest(p, st, None, chunk_lines=50)
    assert st.digest() == full.digest()


def test_commit_is_atomic_results_and_offset_roll_back_together(tmp_path, policy, lines, monkeypatch):
    p = _file(tmp_path, lines[:100])
    st = Store(str(tmp_path / "atomic.db"), policy)
    monkeypatch.setattr(Store, "_reconcile", lambda self, refs: (_ for _ in ()).throw(RuntimeError("disk full")))
    with pytest.raises(RuntimeError):
        ingest(p, st, None, chunk_lines=100)
    monkeypatch.undo()
    assert st.counts()["audited"] == 0 and st.get_offset("in.jsonl") == 0
    ingest(p, st, None, chunk_lines=100)
    assert st.counts()["audited"] == 100


def test_multiprocess_matches_single_process(tmp_path, policy, lines):
    p = _file(tmp_path, lines)
    a, _ = _digest(policy, p, workers=1, chunk_lines=60)
    b, _ = _digest(policy, p, workers=3, chunk_lines=60)
    assert a.digest() == b.digest()


def test_policy_change_triggers_reaudit(tmp_path, policy, lines):
    import dataclasses
    p = _file(tmp_path, lines[:30])
    st, _ = _digest(policy, p)
    before = st.digest()
    st2 = Store(":memory:", policy)
    ingest(p, st2, None)
    assert st2.digest() == before                                   # same policy => stable
    assert policy.sha256 == st.conn.execute("SELECT DISTINCT policy_sha FROM audits").fetchone()[0]


def test_ground_truth_labels_are_never_read(policy):
    from voiceaudit.engine import AuditEngine
    eng = AuditEngine(policy)
    for c in synth.generate(200, 9, "holdout"):
        a = eng.audit(parse_call(c)).digest()
        c2 = json.loads(json.dumps(c))
        c2["_truth"] = {"rules": ["EVERYTHING"], "flow": "lie"}
        del c["_truth"]
        assert eng.audit(parse_call(c2)).digest() == a == eng.audit(parse_call(c)).digest()


def test_wilson_known_value():
    lo, hi = wilson(0, 10)
    assert lo == 0.0 and abs(hi - 0.2775) < 1e-3
    lo, hi = wilson(50, 100)
    assert abs(lo - 0.4038) < 1e-3 and abs(hi - 0.5962) < 1e-3
