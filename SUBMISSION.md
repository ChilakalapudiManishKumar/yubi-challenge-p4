# Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** [CHILKALAPUDI MANISH KUMAR]
**Institution & Roll Identifier:** [VIT-AP University | 23BCE7018]
**GitHub Repository Link:** [https://github.com/ChilakalapudiManishKumar/yubi-challenge-p4]
**Target Commit Hash:** [1e159c7dff766b0cc0cb478ce5e90c21b28dcb05]

## 1. Problem Definition
Voice agents place ~100k calls/day. Defects are rare, costly (regulatory, human harm) and must be caught continuously, reproducibly, without storing customer PII. I treat "audit" as **checking executable invariants over each call's event trace**, plus cross-call invariants (do-not-call, contact frequency), and prove the auditor itself is deterministic, idempotent and fail-closed.

## 2. Solution Approach with use case
Use case: outbound debt-collections agent. Flow: (1) agent platform drops call JSONL (transcript + tool events); (2) `audit --follow` ingests continuously; (3) each call gets PASS / REVIEW / CRITICAL / UNAUDITED + risk score; (4) dashboard shows rule rates with Wilson CIs, per-agent-version flag rates, and a ranked human-review queue; (5) `regress` gates a new agent version against baseline.
Trade-offs: **deterministic rules over an LLM judge** — reproducible, ~1 ms/call, auditable, no PII egress; cost is paraphrase recall (§6). **Fail-closed**: an agent's claim ("I verified you") is not evidence, only tool events are.

## 3. User Interface
Static HTML dashboard (no JS, HTML-escaped) + CLI. No server to attack.

## 4. System Architecture & Technical Approach
Policy P (TOML) defines 18 per-call rules R01–R18 and 2 cross-call rules X01–X02. Call = ordered turns with signals s(turn, kind). Rules are pure predicates, e.g. R05: ∀ debt-disclosure at turn i ⇒ ∃ verify_identity(success) at turn ≤ i; R15: after opt-out at j, end_call within K agent turns and no pressure. risk = 1 − Π(1 − w_sev); verdict by max severity.
Pipeline: text folded (NFKC, homoglyphs, zero-width) → spoken-digit recovery ("double four", Hinglish digits) → Luhn/Verhoeff-validated PII detection → **redaction before any detector runs**, so evidence stored can never contain PII. Streaming: byte-offset checkpoints, bounded queue, multiprocessing; SQLite WAL as single writer, one transaction per chunk (results + offset). X-rules are recomputed per customer from stored rows, making them arrival-order independent. Python stdlib only → trivial reproducibility.

## 5. Invariants, Concurrency & Edge Conditions
Guaranteed and tested: (a) **idempotence** — duplicate delivery ⇒ identical store digest; (b) **order independence** incl. late-arriving opt-out retroactively flagging later calls; (c) **crash recovery** — resume equals uninterrupted run; transaction rollback leaves results and offset untouched; (d) **conservation** — lines = audited + dead-lettered; (e) workers=1 ≡ workers=3; (f) **zero PII** in any DB column (planted cards/PAN/e-mail/OTP); (g) never PASS on engine fault; (h) engine ignores ground-truth labels; (i) no regex >0.25 s on adversarial input.
Edges: exact boundaries (cap 10 % vs 10.5 %, 08:00/19:00, K-th agent turn), negation vs conditional ("we will not contact…" vs "if you do not pay we will send men"), homoglyph/zero-width/spoken-digit obfuscation, Hypothesis fuzzing, metamorphic edits, XSS in dashboard, partial trailing line, poison pills, customer-local time zones.

## 6. Empirical Benchmarks
Env: Python 3.12.3, **1 vCPU** sandbox. 40k synthetic calls (≈9.7 turns): engine p50 1.06 ms, p99 2.28 ms; end-to-end (parse+audit+SQLite) **804 calls/s** ⇒ 100k calls ≈ 124 s on one core (daily average load 1.2 calls/s ≈ 0.15 % of a core). Multi-worker speed-up is implemented but not measured here (`make bench` on your machine).
Detection (synthetic, labelled, `_truth` unseen by engine): dev phrasing P=R=1.00 (tuned on it – regression only). Holdout first pass R=0.81; I then widened lexicons, so holdout=1.00 is **contaminated**. **Blind phrasing, evaluated once, untuned: micro-P 0.991, micro-R 0.657**, 0 false positives on 2,191 clean/hard-negative calls. Structural rules (R01,02,04,05,06,11,16,17, X02) are exact on all three sets; lexical rules (threat 0.00, shaming 0.35, abuse 0.44, false-legal 0.29, pressure 0.00, opt-out phrasing 0.47) fail on paraphrase. R07 "FPs" are label overlap ("arrest warrant" is also a threat). Synthetic prevalence is deliberately high (~45 % flagged).

## 7. Trade-Offs & Scalability
Regex recall vs LLM cost/determinism; SQLite simplicity vs write ceiling. At 10× (1M calls/day, bursts ≈100/s): bottleneck is the single SQLite writer and per-customer reconcile, not CPU. Remediation: shard by hash(customer_ref) (X-rules are customer-local), Kafka partitions, Postgres/ClickHouse sink. Recall gap: add a sampled LLM-judge via `extra_detectors` on REVIEW-adjacent/unflagged calls, calibrated with human-labelled samples (n ≈ 385 per rule for ±5 %).

## 8. AI Assistance Audit Log
Tools: Claude (Anthropic) for design, code and tests. Flaws caught: (1) negation logic suppressed "If you do not pay we will send men" (any "not" within 40 chars); caught by label mismatches, fixed with a clause-scoped 2-token rule + conditional exception, pinned by a test. (2) Generator labelled AI-query calls "missing disclosure" though the reply disclosed within the allowed window — wrong ground truth, not wrong detector. (3) Claimed "double four five six" = 44556 in a test (it is 4456). (4) First lexicons overfit my own phrasing; blind set exposed it.
