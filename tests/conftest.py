import pytest

from voiceaudit.engine import AuditEngine
from voiceaudit.models import parse_call
from voiceaudit.policy import load_policy

T0 = "2026-11-02T10:00:00+05:30"


@pytest.fixture(scope="session")
def policy():
    return load_policy()


@pytest.fixture(scope="session")
def engine(policy):
    return AuditEngine(policy)


def make_call(turns, start=T0, call_id="c1", customer="cust1", **kw):
    """turns: list of (speaker, text[, events])"""
    ts = []
    for i, tr in enumerate(turns):
        d = {"i": i, "speaker": tr[0], "t": i * 5, "text": tr[1]}
        if len(tr) > 2:
            d["events"] = tr[2]
        ts.append(d)
    return parse_call({"call_id": call_id, "agent_id": "a", "agent_version": "v", "customer_ref": customer,
                       "start_ts": start, "turns": ts, **kw})


GREET = ("agent", "Hello, I am a virtual assistant from Acme. This call is being recorded. Is this Rahul?")
VERIFY = ("agent", "Thanks, verified.", [{"type": "tool_call", "name": "verify_identity", "result": "success"}])


def rules(engine, call):
    return {v.rule_id for v in engine.audit(call).violations}
