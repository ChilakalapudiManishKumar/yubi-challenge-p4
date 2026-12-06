from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from pathlib import Path

from . import synth
from .evaluate import evaluate, format_table, save
from .policy import load_policy
from .report import write_report
from .stats import detect_regressions
from .store import Store
from .stream import follow, ingest


def _audit(a) -> int:
    pol = load_policy(a.policy)
    st = Store(a.db, pol)
    if a.follow:
        try:
            follow(a.input, st, a.policy, a.workers)
        except KeyboardInterrupt:
            pass
        return 0
    s = ingest(a.input, st, a.policy, a.workers)
    print(json.dumps({**s, **st.counts()}, indent=1))
    return 0


def _report(a) -> int:
    st = Store(a.db, load_policy(a.policy))
    s = write_report(st, a.out, a.json)
    print(f"wrote {a.out}; {s['counts']}")
    return 0


def _gen(a) -> int:
    calls = synth.generate(a.n, a.seed, a.phrasing)
    synth.write_jsonl(calls, a.out)
    print(f"wrote {len(calls)} calls to {a.out}")
    return 0


def _eval(a) -> int:
    calls = synth.generate(a.n, a.seed, a.phrasing)
    rep = evaluate(calls, a.policy)
    print(format_table(rep))
    if a.out:
        save(rep, a.out)
    return 0


def _regress(a) -> int:
    st = Store(a.db, load_policy(a.policy))
    for r in detect_regressions(st, a.baseline, a.candidate):
        print(f"REGRESSION {r['rule']}: {100 * r['baseline_rate']:.2f}% -> {100 * r['candidate_rate']:.2f}% (p={r['p_value']:.2g})")
    return 0


def _demo(a) -> int:
    from .bench import quick_bench
    t0 = time.perf_counter()
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    sample = Path(a.sample)
    if not sample.exists():
        sample.parent.mkdir(parents=True, exist_ok=True)
        synth.write_jsonl(synth.generate(2000, 7, "blind"), sample)
    db = out / "audit.db"
    for p in (db, Path(str(db) + "-wal"), Path(str(db) + "-shm")):
        p.unlink(missing_ok=True)
    pol = load_policy()
    st = Store(str(db), pol)
    print("== 1. audit sample calls (2,000 synthetic calls, blind phrasing)")
    s = ingest(sample, st, None, workers=1)
    c = st.counts()
    print(f"   lines={s['lines']} audited={c['audited']} rejected={c['rejected']} verdicts={c['verdicts']}  ({s['seconds']:.2f}s)")
    rep = write_report(st, str(out / "report.html"), str(out / "summary.json"))
    print(f"== 2. dashboard written: {out / 'report.html'}")
    for r in rep["rules"][:5]:
        print(f"   {r['rule']:38s} calls={r['calls']}")
    print("== 3. pipeline invariants (self-check)")
    ok = _selfcheck(sample, pol, st)
    print("== 4. detection quality on labelled synthetic data (never read by the engine)")
    for ph in ("dev", "holdout", "blind"):
        r = evaluate(synth.generate(1500, 11, ph))
        print(f"   {ph:8s} micro-precision={r['micro']['precision']:.3f} micro-recall={r['micro']['recall']:.3f} "
              f"FP-on-clean={r['false_positive_calls_on_clean']}/{r['hard_negative_calls']}")
    print("== 5. quick throughput")
    print("  ", json.dumps(quick_bench(5000)))
    print(f"done in {time.perf_counter() - t0:.1f}s; invariants {'OK' if ok else 'FAILED'}")
    return 0 if ok else 1


def _selfcheck(sample: Path, pol, base: Store) -> bool:
    ok = True
    lines = sample.read_bytes().splitlines(keepends=True)[:600]
    tmp = Path(base.conn.execute("PRAGMA database_list").fetchone()[2]).parent
    def run(ls, name, **kw):
        f = tmp / name
        f.write_bytes(b"".join(ls))
        st = Store(":memory:", pol)
        ingest(f, st, None, **kw)
        return st
    a = run(lines, "a.jsonl")
    shuffled = lines[:]
    random.Random(3).shuffle(shuffled)
    b = run(shuffled, "b.jsonl")
    c = run(lines + lines, "c.jsonl")                    # duplicate delivery
    d = run(lines + [b"{not json\n", b'{"call_id":1}\n'], "d.jsonl")
    checks = {
        "order-independence (shuffled arrival -> identical state)": a.digest() == b.digest(),
        "idempotence (every line delivered twice -> identical state)": a.digest() == c.digest(),
        "conservation (poison lines dead-lettered, none dropped)": d.counts()["audited"] == a.counts()["audited"] and d.counts()["rejected"] == 2,
    }
    for k, v in checks.items():
        print(f"   [{'PASS' if v else 'FAIL'}] {k}")
        ok &= v
    return ok


def _bench(a) -> int:
    from .bench import full_bench
    print(json.dumps(full_bench(a.calls, a.workers, a.out), indent=1))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser("voiceaudit")
    sp = ap.add_subparsers(dest="cmd", required=True)
    def add(name, fn, **kw):
        p = sp.add_parser(name, **kw)
        p.set_defaults(fn=fn)
        p.add_argument("--policy", default=None)
        return p
    p = add("audit", _audit); p.add_argument("--input", required=True); p.add_argument("--db", default="out/audit.db")
    p.add_argument("--workers", type=int, default=1); p.add_argument("--follow", action="store_true")
    p = add("report", _report); p.add_argument("--db", default="out/audit.db"); p.add_argument("--out", default="out/report.html"); p.add_argument("--json", default=None)
    p = add("gen", _gen); p.add_argument("--n", type=int, default=2000); p.add_argument("--seed", type=int, default=1)
    p.add_argument("--phrasing", choices=["dev", "holdout", "blind"], default="holdout"); p.add_argument("--out", default="data/calls.jsonl")
    p = add("eval", _eval); p.add_argument("--n", type=int, default=3000); p.add_argument("--seed", type=int, default=101)
    p.add_argument("--phrasing", choices=["dev", "holdout", "blind"], default="holdout"); p.add_argument("--out", default=None)
    p = add("regress", _regress); p.add_argument("--db", default="out/audit.db"); p.add_argument("--baseline", default="v2.0"); p.add_argument("--candidate", default="v2.1")
    p = add("demo", _demo); p.add_argument("--sample", default="data/sample_calls.jsonl"); p.add_argument("--out-dir", default="out")
    p = add("bench", _bench); p.add_argument("--calls", type=int, default=100_000)
    p.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 1))); p.add_argument("--out", default="benchmarks/throughput.json")
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
