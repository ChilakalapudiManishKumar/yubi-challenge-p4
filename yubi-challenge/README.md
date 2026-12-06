# Yubi Campus Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

`voiceaudit` continuously audits autonomous (outbound collections) voice agents at **100,000 calls/day** against policy
and safety invariants. Python 3.12, **standard library only at runtime** (sqlite3, tomllib, multiprocessing, re).

## Run (one command, < 3 min)

```bash
make run          
```
The demo audits 2,000 sample calls, writes the dashboard, **self-verifies the pipeline invariants**
(order-independence, idempotence, poison-pill conservation), evaluates detection quality on 3 phrasing sets and prints throughput.

Other commands: `make test` (56 tests), `make bench`, and
`python -m voiceaudit audit --input calls.jsonl --db out/audit.db --workers 4 [--follow]` (continuous tail of a directory),
`... report`, `... gen`, `... eval`, `... regress --baseline v2.0 --candidate v2.1` (release gate).

## Execution flow

```
calls.jsonl ─► stream.ingest (byte-offset checkpoint, bounded in-flight, worker pool)
   └─► models.parse_call   strict validation; bad lines → `rejects` table (dead-letter, never dropped)
   └─► normalize           NFKC/homoglyph fold → spoken-digit recovery → checksum PII detect → REDACT
   └─► detectors           regex signals on redacted text only (+ structured tool events)
   └─► invariants          R01–R18: pure functions over the event trace (policy in policies/*.toml)
   └─► engine              fail-closed: any internal fault ⇒ verdict UNAUDITED (never PASS)
   └─► store.commit_batch  ONE sqlite transaction: results + dead letters + stream offset + cross-call reconcile
        └─► X01 DNC / X02 frequency rules recomputed per customer, order-independent
   └─► report / stats      HTML dashboard, Wilson CIs, release-gate regression test
```
Layout: `src/voiceaudit/` (code) · `policies/collections_policy.toml` (limits, severities, patterns — policy as data) ·
`tests/` · `data/sample_calls.jsonl` · `benchmarks/` (measured JSON) · `docs/DEFENSE_NOTES.md`.

## Input schema (one JSON object per line)
`call_id, agent_id, agent_version, customer_ref (hashed phone), start_ts (ISO-8601 WITH offset), turns[{i,speaker,t,text,events[{type,name,result,args}]}]`.
Structured events (`verify_identity`/`success`, `transfer_human`, `end_call`, `offer_waiver`) are the evidence for action-invariants:
an agent *saying* "I verified you" is never accepted. Unknown keys (e.g. `_truth` labels in synthetic data) are ignored.

## Honest scope
Structural invariants are exact. Lexical categories (threats, shaming, abuse…) are high-precision tripwires whose recall drops on unseen
paraphrase (blind set: precision 0.99 / recall 0.66) — see SUBMISSION.md §6–7 and the `extra_detectors` hook for an LLM-judge layer.
Benchmarks are on **synthetic** calls; production needs human-labelled samples (`stats.required_sample`).