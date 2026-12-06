"""Throughput / latency benchmarks. Pure in-process engine latency + end-to-end ingest (parse+audit+SQLite)."""
from __future__ import annotations

import json
import os
import platform
import statistics
import tempfile
import time
from pathlib import Path

from . import synth
from .engine import AuditEngine
from .models import parse_call
from .policy import load_policy
from .store import Store
from .stream import ingest


def _pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100 * len(xs)))]


def latency(calls: list[dict]) -> dict:
    pol = load_policy()
    eng = AuditEngine(pol)
    parsed = [parse_call(c) for c in calls]
    for c in parsed[:200]:
        eng.audit(c)  # warm-up
    lat = []
    for c in parsed:
        t = time.perf_counter()
        eng.audit(c)
        lat.append((time.perf_counter() - t) * 1000)
    return {"calls": len(lat), "p50_ms": _pct(lat, 50), "p95_ms": _pct(lat, 95), "p99_ms": _pct(lat, 99), "max_ms": max(lat),
            "mean_ms": statistics.fmean(lat), "avg_turns": sum(len(c.turns) for c in parsed) / len(parsed)}


def quick_bench(n: int = 5000) -> dict:
    calls = synth.generate(n, 5, "holdout")
    lat = latency(calls[:2000])
    return {"engine_p50_ms": round(lat["p50_ms"], 3), "engine_p99_ms": round(lat["p99_ms"], 3),
            "single_core_calls_per_s_est": int(1000 / lat["mean_ms"])}


def full_bench(n: int, workers: int, out: str | None) -> dict:
    t = time.perf_counter()
    calls = synth.generate(n, 99, "holdout")
    gen_s = time.perf_counter() - t
    res: dict = {"env": {"python": platform.python_version(), "platform": platform.platform(), "cpus": os.cpu_count(), "workers": workers},
                 "workload": {"calls": n, "generator_seconds": round(gen_s, 1)}}
    res["latency_in_process"] = latency(calls[:5000])
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "calls.jsonl"
        synth.write_jsonl(calls, f)
        res["workload"]["file_mb"] = round(f.stat().st_size / 1e6, 1)
        for w in sorted({1, workers}):
            st = Store(str(Path(d) / f"db{w}.sqlite"), load_policy())
            s = ingest(f, st, None, workers=w, chunk_lines=1000)
            res[f"end_to_end_workers_{w}"] = {"seconds": round(s["seconds"], 2), "calls_per_s": int(n / s["seconds"]),
                                               "projected_seconds_for_100k": round(100_000 / (n / s["seconds"]), 1), **st.counts()}
            st.close()
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(json.dumps(res, indent=1))
    return res
