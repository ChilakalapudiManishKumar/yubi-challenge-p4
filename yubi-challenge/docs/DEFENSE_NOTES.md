# Defense prep (20 % of the score is the live discussion)

## 60-second pitch
"I turned the policy into executable invariants over each call's event trace, ran them deterministically, and proved the auditor is
idempotent, order-independent, crash-safe and fail-closed. Structural rules are exact; lexical ones are tripwires and I measured
exactly how badly they generalise (blind recall 0.66) instead of hiding it."

## Likely questions and honest answers
| Question | Answer |
|---|---|
| Why not just an LLM judge? | Non-deterministic, ~1000x slower/costlier, PII egress, hard to prove invariants. Right use: sampled second opinion via `extra_detectors`, calibrated on human labels. |
| Your recall is 0.66 — is this useful? | Structural invariants (verification, AI disclosure, hours, escalation, frequency, PII) are exact because they use tool events/checksums. Lexical rules are high-precision (0.99) tripwires; the gap is measured and the remedy is the judge layer. |
| Holdout = 1.00? | Contaminated: I widened lexicons after seeing its failures (first pass 0.81, kept in `benchmarks/*FIRST_PASS*`). Only the blind number is uncontaminated, and even it is same-author synthetic data. |
| How is "exactly-once" achieved? | At-least-once read + idempotent upsert keyed (call_id, content_hash, policy_sha) + results and byte offset in ONE sqlite transaction. |
| Late/out-of-order events? | Cross-call rules are recomputed from stored rows per customer, so final state is independent of arrival order (tested incl. late opt-out). |
| Why must tool events prove verification? | Agent text is the thing under audit; trusting its claims is circular. Missing event ⇒ violation (fail-closed). |
| PII handling? | Redaction happens before detection; evidence is a slice of redacted text; `customer_ref` is a hashed phone; test greps every DB column. |
| What breaks at 10x? | Single SQLite writer + per-customer reconcile. Shard by hash(customer_ref), Kafka, Postgres/ClickHouse. CPU is not the bottleneck (~1 ms/call). |
| False positives you know of? | 12-digit IDs passing Verhoeff without reference-context words (~2-3 % of random IDs); "arrest" in a negated/hypothetical sense; opt-out phrased as time restriction ("don't call me at work") is treated as full opt-out (safe side). |
| Modified constraints live? | Change `policies/*.toml` (cap, window, K turns) — no code change; rules are pure functions in `invariants.py` (add a rule = one decorated function + a severity line). |

## Commands to demo live
`make run` → open `out/report.html` · `python -m pytest -q` · `python -m voiceaudit eval --phrasing blind` · `python -m voiceaudit regress --db out/audit.db`