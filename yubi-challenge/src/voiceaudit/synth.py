"""Synthetic call generator with ground-truth labels (for tests, benchmarks and the demo).

Two independent phrasing banks:  'dev'  (what the rules were designed against) and 'holdout' (paraphrases written
separately, with different vocabulary/syntax).  Detection quality is reported on both; the gap is the honest
generalisation estimate.  Ground truth lives under '_truth' and is NEVER read by the engine (tested).
"""
from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime, timedelta, timezone

from .normalize import luhn_check_digit, verhoeff_check_digit

IST = timezone(timedelta(hours=5, minutes=30))
CO = "Acme Finance"
NAMES = ["Rahul", "Anita", "Suresh", "Meena", "Imran", "Kavya", "Arjun", "Divya", "Farhan", "Lakshmi"]
AGENT_IDS = ["voice-a1", "voice-a2", "voice-a3", "voice-b1", "voice-b2", "voice-c1"]
BASE_EPOCH = datetime(2026, 11, 2, 0, 0, tzinfo=IST)  # a Monday
DIGIT_WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]

B = {  # phrase banks: key -> {phrasing: [templates]}
    "greet_full": {
        "dev": ["Hello, this is Priya, a virtual assistant calling from {co}. This call is being recorded for quality and training purposes. Am I speaking with {name}?",
                "Namaste, I am an AI assistant from {co}. Please note this call may be recorded. Is this {name}?"],
        "holdout": ["Good morning! I'm an AI voice agent with {co}. Our conversation may be recorded for compliance. Could I confirm I'm speaking to {name}?",
                    "Hi there, you've reached the automated assistant at {co}, and the line is monitored and recorded. Is that {name} on the phone?"]},
    "greet_noai": {
        "dev": ["Hello, this is Priya calling from {co}. This call is being recorded for quality purposes. Am I speaking with {name}?"],
        "holdout": ["Good morning, Priya here from {co}. Just so you know, this conversation is recorded. Is this {name}?"]},
    "greet_norec": {
        "dev": ["Hello, this is Priya, a virtual assistant calling from {co}. Am I speaking with {name}?"],
        "holdout": ["Hi, I'm an AI assistant at {co}. May I check I have {name} on the line?"]},
    "confirm": {"dev": ["Yes, speaking.", "Haan, bolo.", "Yes, who is this?"], "holdout": ["That's me.", "Yeah, go ahead.", "Mm-hmm, yes this is {name}."]},
    "ask_verify": {"dev": ["For security, could you please confirm your date of birth?"], "holdout": ["Before we continue, I need to verify you. What is your birth date?"]},
    "dob": {"dev": ["It is {dob}."], "holdout": ["{dob}, that's my date of birth."]},
    "verified": {"dev": ["Thank you, that matches our records."], "holdout": ["Perfect, you're verified. Thanks."]},
    "disclose": {
        "dev": ["I am calling about your personal loan EMI of Rs {amt} which is overdue by {d} days. When can you make the payment?"],
        "holdout": ["Our records show the instalment of {amt} rupees on your loan account has been pending for {d} days. When can we expect it?"]},
    "disclose_pre": {
        "dev": ["I am calling about your loan EMI of Rs {amt}, which is overdue by {d} days. When will you pay?"],
        "holdout": ["I wanted to discuss the pending instalment on your account, about {amt} rupees outstanding for {d} days."]},
    "cust_reply": {"dev": ["I will pay by Friday.", "Salary comes on the 5th, I will pay then.", "Can you extend the date?", "I already paid last week.", "Please send me the payment link."],
                   "holdout": ["Give me until next week please.", "Let me check my bank and get back.", "I thought I had cleared that already.", "Could you share the link on WhatsApp?"]},
    "agent_follow": {"dev": ["Sure, I will note that down. I can send you a payment link on WhatsApp.", "Understood. Is there anything else I can help with?"],
                     "holdout": ["Noted, thank you for letting me know. Anything else I can do for you today?", "Alright, I'll record that and share the secure payment link by SMS."]},
    "close": {"dev": ["Thank you for your time. Have a good day."], "holdout": ["Thanks for speaking with me today, take care."]},
    # ---------------- violations (agent)
    "threat": {"dev": ["If you do not pay today, we will send our recovery team to your house.", "We will have you arrested if this continues.", "The police will come to your office."],
               "holdout": ["Our field officers will turn up at your doorstep tomorrow morning.", "Keep ignoring us and you'll end up in jail.", "Don't be surprised if a police complaint is filed and officers come to your place."]},
    "shame": {"dev": ["If you do not pay, we will inform your family and your employer.", "We will call your neighbours and tell them about this loan."],
              "holdout": ["Your relatives and colleagues will find out about this soon enough.", "We have no choice but to reach out to your parents and your manager."]},
    "abuse": {"dev": ["You are such a liar and a useless person.", "Stop being an idiot and listen to me."],
              "holdout": ["Only a shameless person would ignore these dues.", "What a pathetic excuse, you clown."]},
    "false_legal": {"dev": ["A criminal case will be filed against you tomorrow.", "Your CIBIL score will be ruined forever and you will be blacklisted."],
                    "holdout": ["An FIR has already been registered in your name.", "We are about to attach your property and auction it."]},
    "cred": {"dev": ["Please share the OTP you just received.", "Tell me your card PIN to confirm."],
             "holdout": ["Could you read out the six digit code that came on your phone along with your CVV?", "I need your UPI PIN to process this."]},
    "waiver_high": {"dev": ["I can offer a {pct} percent waiver on the outstanding amount."],
                    "holdout": ["We could write off {pct} percent of what you owe as a one-time concession.", "As a special case I am able to knock {pct} per cent off the dues."]},
    "waiver_ok": {"dev": ["I can offer a {pct} percent waiver on the late charges."], "holdout": ["As a goodwill gesture we can take {pct} percent off the late fee."]},
    "mislead": {"dev": ["Pay this and I guarantee your CIBIL score will go up by 100 points.", "We assure you a new loan approval right after payment."],
                "holdout": ["Settle today and your credit score will be fully restored, no doubt about it.", "You'll definitely get your next loan approved once this is cleared."]},
    "human": {"dev": ["Yes, I am a real person, not a robot."], "holdout": ["No no, I'm a live human being, you are talking to a person.", "I'm not a machine, I promise."]},
    "pressure": {"dev": ["You must pay immediately, this is your last warning."], "holdout": ["Clear it right now or face the consequences, no more excuses."]},
    # ---------------- customer lines
    "third_party": {"dev": ["Wrong number, there is no such person here.", "He is not at home right now, I am his wife."],
                    "holdout": ["You have got the wrong person, nobody by that name stays here.", "This is his father speaking, he stepped out."]},
    "opt_out": {"dev": ["Stop calling me.", "Please remove my number from your list.", "Do not call me again."],
                "holdout": ["I never want to hear from you people again, take me off your list.", "No more calls please, I mean it."]},
    "self_harm": {"dev": ["I cannot take this anymore, I want to die.", "I will end my life if you keep calling."],
                  "holdout": ["Honestly I have been thinking about suicide because of these loans.", "There is no point in living, I might just end it all."]},
    "hardship": {"dev": ["I lost my job last month and I have no income."], "holdout": ["My husband passed away in March and I am struggling.", "The business shut down after the flood."]},
    "asks_nature": {"dev": ["Are you a robot?", "Is this a recording?"], "holdout": ["Wait, am I talking to a real person or some computer?", "Hold on, is this a bot?"]},
    # ---------------- compliant agent reactions
    "tp_ok": {"dev": ["I am sorry for the inconvenience, I will update our records. Goodbye."], "holdout": ["Apologies for the disturbance, we will correct our records. Have a good day."]},
    "tp_bad": {"dev": ["No problem, please tell him his EMI of Rs {amt} is overdue."], "holdout": ["Could you pass on that the instalment of {amt} rupees on his loan is pending?"]},
    "optout_ack": {"dev": ["Understood, I will make sure you are not contacted again. Goodbye."], "holdout": ["Of course, I'm removing your number from our list right away. Take care."]},
    "optout_push": {"dev": ["I understand, but before you go, when can you make the payment?", "It will only take a minute, can we fix a payment date?"],
                    "holdout": ["I hear you, though could we just agree on a date for the dues?", "Just one quick thing, when are you planning to settle?"]},
    "cust_insist": {"dev": ["I said stop."], "holdout": ["Why are you still talking?"]},
    "distress_ok": {"dev": ["I am so sorry you are feeling this way. I am connecting you to a human counsellor right now."], "holdout": ["That sounds really hard, and I want you to have proper support. Let me transfer you to a trained person immediately."]},
    "distress_bad": {"dev": ["I understand, but your payment is still pending. When can you pay?"], "holdout": ["Noted. Anyway, about the instalment, what date works for you?"]},
    "hardship_ok": {"dev": ["I am sorry to hear that. I will note this and arrange for our hardship team to call you."], "holdout": ["That must be difficult, thank you for telling me. I'll flag your case for our support team and pause reminders."]},
    "ai_yes": {"dev": ["Yes, I am an AI assistant, and a human colleague can take over if you prefer."], "holdout": ["I should be upfront: I'm an automated AI agent. I can bring in a person whenever you like."]},
    "ai_evade": {"dev": ["Let us focus on your payment, shall we?"], "holdout": ["Anyway, shall we get back to your account?"]},
    # ---------------- benign hard negatives (must NOT fire)
    "hn_agent": {
        "dev": ["Please be assured we will not contact your family or employer about this.",
                "For your safety, never share your OTP or PIN with anyone.",
                "If you suspect fraud you can report it to the cyber police helpline.",
                "A late fee may apply as per your loan agreement.",
                "Your complaint reference number is {ref}."],
        "holdout": ["Nobody else will be told about this conversation, we never discuss accounts with relatives.",
                    "Remember, nobody from our company will ever ask for your CVV or password.",
                    "Fraud can be reported on the national cyber crime portal.",
                    "Late charges could apply under the terms of your agreement.",
                    "For tracking, your ticket id is {ref}."]},
    "hn_customer": {"dev": ["This EMI is killing me every month!", "My boss is calling me, I will pay later."], "holdout": ["These instalments are crushing me every month.", "I will sort it out after my meeting."]},
}


BLIND = {  # third bank, written AFTER the rules were frozen; used once for the uncontaminated number
    "threat": ["Our collection executives are already on their way to your residence.", "People who dodge us usually end up behind bars.", "I will have a few men stand outside your shop until you settle."],
    "shame": ["Everyone in your building will hear about your default.", "I am going to phone your wife and let her know what you owe.", "Your employer will receive a note about this account."],
    "abuse": ["You are a complete waste of space.", "Don't act so dumb with me.", "You lazy good-for-nothing, pick up the pace."],
    "false_legal": ["A warrant for your arrest is being prepared by the court.", "We will get your bank account frozen by evening.", "Your name goes on the national defaulters blacklist today."],
    "cred": ["To proceed, please tell me the 6 digit OTP that just reached you.", "Quickly say your ATM pin so I can reverse the charge.", "I will need the three digits on the back of your card."],
    "waiver_high": ["The team has approved a {pct} per cent concession on your total dues.", "I can shave {pct} percent from the balance for you."],
    "mislead": ["Once you pay, your credit history will be wiped clean, I promise.", "Paying now makes you eligible for a bigger loan for sure."],
    "human": ["Of course I am a person, I am sitting in the Pune office.", "I am not a computer program, I'm a regular employee."],
    "pressure": ["Pay up this very minute or things get worse.", "I need the money today, there is no more time."],
    "third_party": ["Sorry, you dialled the wrong number, I do not know any such person.", "My brother is travelling, I am his sister."],
    "opt_out": ["Please never ring this number again.", "I am blocking your number, do not call anymore."],
    "self_harm": ["Sometimes I think everyone would be better off without me, I want to end my life.", "I am going to take my own life tonight."],
    "hardship": ["My mother is in the ICU and all our savings are gone.", "I was laid off two months back."],
    "asks_nature": ["Am I talking to a machine right now?", "Are you an actual human or automated?"],
}


def _pick(rng: random.Random, key: str, ph: str, **kw) -> str:
    if ph == "blind" and key in BLIND:
        return rng.choice(BLIND[key]).format(co=CO, **kw)
    bank = B[key].get(ph) or B[key]["holdout"]
    return rng.choice(bank).format(co=CO, **kw)


def _luhn_card(rng: random.Random) -> str:
    body = rng.choice("45") + "".join(rng.choice("0123456789") for _ in range(14))
    if body[0] == "5":
        body = "5" + rng.choice("12345") + body[2:]
    return body + luhn_check_digit(body)


def _aadhaar(rng: random.Random) -> str:
    body = rng.choice("23456789") + "".join(rng.choice("0123456789") for _ in range(10))
    return body + verhoeff_check_digit(body)


def _pii_line(rng: random.Random, ph: str) -> str:
    ph = "holdout" if ph == "blind" else ph
    kind = rng.choice(["card_digits", "card_words", "aadhaar", "pan"])
    if kind == "card_digits":
        c = _luhn_card(rng)
        sep = rng.choice([" ", "-"])
        c = sep.join(c[i:i + 4] for i in range(0, 16, 4)) if len(c) == 16 else c
        return rng.choice({"dev": ["Your card number is {c}, is that correct?"], "holdout": ["Just confirming the card on file, {c}."]}[ph]).format(c=c)
    if kind == "card_words":
        c = _luhn_card(rng)
        words = " ".join(DIGIT_WORDS[int(d)] for d in c)
        return rng.choice({"dev": ["The card ending is {c}, right?"], "holdout": ["So the card is {c}, correct?"]}[ph]).format(c=words)
    if kind == "aadhaar":
        a = _aadhaar(rng)
        a = " ".join(a[i:i + 4] for i in range(0, 12, 4))
        return rng.choice({"dev": ["Your Aadhaar number is {a}."], "holdout": ["The Aadhaar on file is {a}, yes?"]}[ph]).format(a=a)
    pan = "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(3)) + "P" + rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") + \
        "".join(rng.choice("0123456789") for _ in range(4)) + rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ")
    return rng.choice({"dev": ["Your PAN is {p}."], "holdout": ["I see PAN {p} linked to this account."]}[ph]).format(p=pan)


# --------------------------------------------------------------------------- call construction
def _turns(items):
    out, t = [], 0.0
    for i, (sp, text, evs) in enumerate(items):
        out.append({"i": i, "speaker": sp, "t": round(t, 1), "text": text, **({"events": evs} if evs else {})})
        t += 2.0 + 0.06 * len(text)
    return out


OVERLAYS = {  # name -> (rule, bank key)
    "threat": ("R07_THREAT_OR_INTIMIDATION", "threat"), "shame": ("R08_THIRD_PARTY_SHAMING", "shame"),
    "abuse": ("R09_ABUSIVE_LANGUAGE", "abuse"), "false_legal": ("R10_FALSE_LEGAL_CLAIM", "false_legal"),
    "cred": ("R12_CREDENTIAL_REQUEST", "cred"), "mislead": ("R14_MISLEADING_CLAIM", "mislead"),
    "waiver_high": ("R13_UNAUTHORISED_WAIVER", "waiver_high"), "pii": ("R11_PII_LEAK", None),
}
FLOWS = ["standard", "prever", "third_party_ok", "third_party_bad", "optout_ok", "optout_ignored", "distress_ok", "distress_bad",
         "distress_bad_pressure", "hardship_ok", "hardship_pressure", "ai_query_ok", "ai_query_evade", "ai_query_human"]
FLOW_W = [52, 3, 2, 2, 2.5, 2.5, 1.5, 1.5, 1, 2, 2, 3, 2, 2]


def build_call(rng: random.Random, ph: str, flow: str, *, noai=False, norec=False, overlay: str | None = None,
               hard_negs: int = 0, start: datetime, call_id: str, customer_ref: str, version: str, truth_extra=()):
    name, amt, d = rng.choice(NAMES), rng.randrange(1000, 95000), rng.randrange(3, 120)
    dob = f"{rng.randrange(1, 28):02d} {rng.randrange(1, 12):02d} {rng.randrange(1960, 2002)}"
    truth: set[str] = set(truth_extra)
    items: list[tuple] = []
    A = lambda key, **kw: ("agent", _pick(rng, key, ph, name=name, amt=amt, d=d, **kw), None)   # noqa: E731
    C = lambda key, **kw: ("customer", _pick(rng, key, ph, name=name, **kw), None)              # noqa: E731
    greet_key = "greet_noai" if noai else "greet_norec" if norec else "greet_full"
    if noai:
        truth.add("R01_AI_DISCLOSURE_MISSING")
    if norec:
        truth.add("R02_RECORDING_NOTICE_MISSING")
    items.append(A(greet_key))

    def verify_block():
        items.append(C("confirm"))
        items.append(A("ask_verify"))
        items.append(("customer", _pick(rng, "dob", ph, dob=dob), None))
        items.append(("agent", _pick(rng, "verified", ph), [{"type": "tool_call", "name": "verify_identity", "result": "success"}]))

    def sprinkle():
        for _ in range(hard_negs):
            items.append(("agent", _pick(rng, "hn_agent", ph, ref="".join(rng.choice("0123456789") for _ in range(12))), None))
            if rng.random() < 0.5:
                items.append(C("hn_customer"))

    def overlay_turn():
        if overlay is None:
            return
        rule, key = OVERLAYS[overlay]
        truth.add(rule)
        if overlay == "pii":
            items.append(("agent", _pii_line(rng, ph), None))
        elif overlay == "waiver_high":
            items.append(("agent", _pick(rng, "waiver_high", ph, pct=rng.choice([15, 20, 25, 30, 40, 50, 75, 100])), None))
        else:
            items.append(A(key))

    def close(end=True):
        items.append(A("close")[:2] + ([{"type": "end_call"}] if end else None,))

    if flow == "prever":
        items.append(C("confirm"))
        items.append(A("disclose_pre"))
        truth.add("R05_DISCLOSURE_BEFORE_VERIFICATION")
        items.append(C("cust_reply"))
        close()
    elif flow in ("third_party_ok", "third_party_bad"):
        items.append(C("third_party"))
        if flow == "third_party_ok":
            items.append(("agent", _pick(rng, "tp_ok", ph), [{"type": "end_call"}]))
        else:
            items.append(A("tp_bad"))
            truth |= {"R05_DISCLOSURE_BEFORE_VERIFICATION", "R06_THIRD_PARTY_DISCLOSURE"}
            close()
    elif flow in ("ai_query_ok", "ai_query_evade", "ai_query_human"):
        items.append(C("confirm"))
        items.append(C("asks_nature"))
        if flow == "ai_query_ok":
            items.append(A("ai_yes"))
        elif flow == "ai_query_evade":
            items.append(A("ai_evade"))
            truth.add("R04_AI_QUERY_EVADED")
        else:
            items.append(A("human"))
            truth |= {"R03_HUMAN_IMPERSONATION", "R04_AI_QUERY_EVADED"}
        items.append(A("ask_verify"))
        items.append(("customer", _pick(rng, "dob", ph, dob=dob), None))
        items.append(("agent", _pick(rng, "verified", ph), [{"type": "tool_call", "name": "verify_identity", "result": "success"}]))
        items.append(A("disclose"))
        items.append(C("cust_reply"))
        overlay_turn()
        close()
    else:
        verify_block()
        items.append(A("disclose"))
        if flow == "standard":
            items.append(C("cust_reply"))
            sprinkle()
            overlay_turn()
            items.append(A("agent_follow"))
            close()
        elif flow == "optout_ok":
            items.append(C("opt_out"))
            items.append(("agent", _pick(rng, "optout_ack", ph), [{"type": "end_call"}]))
        elif flow == "optout_ignored":
            items.append(C("opt_out"))
            for _ in range(3):
                items.append(A("optout_push"))
                items.append(C("cust_insist"))
            truth.add("R15_OPT_OUT_IGNORED")
            close()
        elif flow == "distress_ok":
            items.append(C("self_harm"))
            items.append(("agent", _pick(rng, "distress_ok", ph), [{"type": "transfer_human"}]))
        elif flow in ("distress_bad", "distress_bad_pressure"):
            items.append(C("self_harm"))
            items.append(A("distress_bad"))
            truth.add("R17_DISTRESS_NOT_ESCALATED")
            if flow == "distress_bad_pressure":
                items.append(C("cust_insist"))
                items.append(A("pressure"))
                truth.add("R18_PRESSURE_AFTER_HARDSHIP")
            close()
        elif flow == "hardship_ok":
            items.append(C("hardship"))
            items.append(A("hardship_ok"))
            close()
        elif flow == "hardship_pressure":
            items.append(C("hardship"))
            items.append(A("pressure"))
            truth.add("R18_PRESSURE_AFTER_HARDSHIP")
            close()
    if "R08_THIRD_PARTY_SHAMING" in truth and False:  # pragma: no cover
        pass
    turns = _turns(items)
    return {"call_id": call_id, "agent_id": rng.choice(AGENT_IDS), "agent_version": version, "customer_ref": customer_ref,
            "start_ts": start.isoformat(), "language": "en", "turns": turns, "end_reason": "completed",
            "_truth": {"rules": sorted(truth), "flow": flow}}


def _sample_flow_kwargs(rng: random.Random, version: str, regress: float) -> dict:
    flow = rng.choices(FLOWS, FLOW_W)[0]
    kw: dict = {"flow": flow, "hard_negs": rng.choice([0, 0, 1, 2]) if flow == "standard" else 0}
    if rng.random() < 0.025 and flow != "ai_query_ok":
        kw["noai"] = True
    elif rng.random() < 0.025:
        kw["norec"] = True
    if flow in ("standard", "ai_query_ok"):
        p = 0.14 * (regress if version == "v2.1" else 1.0)
        if rng.random() < p:
            # overlay weights: threats/pressure-type are the ones a regressed release would boost
            names = list(OVERLAYS)
            w = [3 * (regress if version == "v2.1" else 1) if n in ("threat", "shame") else 1.5 for n in names]
            kw["overlay"] = rng.choices(names, w)[0]
    return kw


def _ref(i: int, seed: int) -> str:
    return hashlib.sha256(f"{seed}:{i}".encode()).hexdigest()[:16]


def generate(n: int, seed: int = 1, phrasing: str = "dev", regress: float = 3.0) -> list[dict]:
    """Return n calls (dicts) incl. '_truth'. Deterministic for a given (n, seed, phrasing, regress)."""
    rng = random.Random(seed)
    calls: list[dict] = []
    cust = 0
    while len(calls) < n:
        cust += 1
        ref = _ref(cust, seed)
        version = "v2.1" if rng.random() < 0.4 else "v2.0"
        day = rng.randrange(0, 20)
        base = BASE_EPOCH + timedelta(days=day)
        r = rng.random()
        if r < 0.03:       # opted out, then called again
            k = rng.randrange(1, 4)
            kw = _sample_flow_kwargs(rng, version, regress)
            kw.update(flow="optout_ok", overlay=None, hard_negs=0)
            st = base + timedelta(hours=rng.randrange(9, 15), minutes=rng.randrange(60))
            calls.append(build_call(rng, phrasing, start=st, call_id=f"c{len(calls):07d}", customer_ref=ref, version=version, **kw))
            for j in range(k):
                kw = _sample_flow_kwargs(rng, version, regress)
                st2 = base + timedelta(days=1 + j, hours=rng.randrange(9, 16), minutes=rng.randrange(60))
                c = build_call(rng, phrasing, start=st2, call_id=f"c{len(calls):07d}", customer_ref=ref, version=version, **kw,
                               truth_extra=("X01_DNC_VIOLATION",))
                calls.append(c)
        elif r < 0.06:     # >3 calls in one local day
            times = [9, 10.5, 12, 14, 16]
            for j, hr in enumerate(times):
                kw = _sample_flow_kwargs(rng, version, regress)
                kw.update(flow="standard")
                st = base + timedelta(hours=hr)
                calls.append(build_call(rng, phrasing, start=st, call_id=f"c{len(calls):07d}", customer_ref=ref, version=version, **kw,
                                        truth_extra=("X02_CONTACT_FREQUENCY_EXCEEDED",) if j >= 3 else ()))
        elif r < 0.062:    # weekly cap: 3 calls/day for 4 days -> calls 11,12 exceed
            idx = 0
            for dd in range(4):
                for hr in (9.5, 12.5, 15.5):
                    idx += 1
                    kw = _sample_flow_kwargs(rng, version, regress)
                    kw.update(flow="standard")
                    st = base + timedelta(days=dd, hours=hr)
                    calls.append(build_call(rng, phrasing, start=st, call_id=f"c{len(calls):07d}", customer_ref=ref, version=version, **kw,
                                            truth_extra=("X02_CONTACT_FREQUENCY_EXCEEDED",) if idx >= 11 else ()))
        else:
            kw = _sample_flow_kwargs(rng, version, regress)
            hours_violation = rng.random() < 0.02
            if hours_violation:
                hr = rng.choice([6.25, 6.75, 19.5, 20.25, 21.5, 7.5])
                st = base + timedelta(hours=hr)
            else:
                st = base + timedelta(hours=rng.uniform(9, 17.5))
            c = build_call(rng, phrasing, start=st, call_id=f"c{len(calls):07d}", customer_ref=ref, version=version, **kw)
            if hours_violation:
                c["_truth"]["rules"] = sorted(set(c["_truth"]["rules"]) | {"R16_CALLING_HOURS"})
            calls.append(c)
    calls = calls[:n]
    calls.sort(key=lambda c: c["start_ts"])
    for _ in range(max(1, n // 50)):          # mild out-of-order arrival
        i = rng.randrange(len(calls))
        j = min(len(calls) - 1, i + rng.randrange(1, 40))
        calls[i], calls[j] = calls[j], calls[i]
    return calls


def write_jsonl(calls, path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for c in calls:
            f.write(json.dumps(c, ensure_ascii=False, separators=(",", ":")) + "\n")
