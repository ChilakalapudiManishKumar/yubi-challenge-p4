"""Continuous ingestion: byte-offset checkpoints, bounded in-flight work, poison-pill dead-lettering.

Delivery model: at-least-once read + idempotent, atomic sink  =>  exactly-once *effect*.
Conservation law (tested): lines_ingested == audited_or_duplicate + rejected.
"""
from __future__ import annotations

import hashlib
import json
import multiprocessing as mp
import os
import time
from collections import deque
from pathlib import Path

from .engine import AuditEngine
from .models import parse_call
from .policy import Policy, load_policy
from .store import Store

_ENGINE: AuditEngine | None = None


def _init_worker(policy_path: str | None) -> None:
    global _ENGINE
    _ENGINE = AuditEngine(load_policy(policy_path))


def _work(chunk: list[tuple[int, bytes]]):
    out = []
    lim = _ENGINE.policy.limits
    for off, line in chunk:
        sha = hashlib.sha256(line).hexdigest()
        if len(line) > lim.max_line_bytes:
            out.append((off, "reject", "line too large", sha))
            continue
        try:
            call = parse_call(json.loads(line), lim.max_turns, lim.max_text_chars)
        except (ValueError, TypeError, RecursionError, UnicodeDecodeError) as e:
            out.append((off, "reject", f"{type(e).__name__}: {str(e)[:200]}", sha))
            continue
        out.append((off, "ok", _ENGINE.audit_safe(call), sha))
    return out


def _chunks(path: Path, start: int, chunk_lines: int):
    """Yield (chunk, end_offset). Only newline-terminated lines are consumed (partial tail is left for next poll)."""
    with open(path, "rb") as f:
        f.seek(start)
        pos, chunk = start, []
        while True:
            line = f.readline()
            if not line or not line.endswith(b"\n"):
                break
            if line.strip():
                chunk.append((pos, line))
            pos += len(line)
            if len(chunk) >= chunk_lines:
                yield chunk, pos
                chunk = []
        if chunk or pos != start:
            yield chunk, pos


def ingest(path: str | os.PathLike, store: Store, policy_path: str | None = None, workers: int = 1,
           chunk_lines: int = 500, max_chunks: int | None = None) -> dict:
    """Ingest new complete lines from one JSONL file. `max_chunks` lets tests simulate a crash after N commits."""
    path = Path(path)
    source = str(path.name)
    t0 = time.perf_counter()
    stats = {"lines": 0, "audited": 0, "rejected": 0, "applied": 0}
    pool = None
    if workers > 1:
        pool = mp.get_context("spawn").Pool(workers, _init_worker, (policy_path,))
    else:
        _init_worker(policy_path)
    pending: deque = deque()
    done_chunks = 0

    def commit(res_list, end_off):
        results, rejects = [], []
        for off, kind, payload, sha in res_list:
            if kind == "ok":
                results.append(payload)
            else:
                rejects.append((source, off, payload, sha))
        stats["lines"] += len(res_list)
        stats["audited"] += len(results)
        stats["rejected"] += len(rejects)
        stats["applied"] += store.commit_batch(results, rejects, source, end_off)

    try:
        for chunk, end_off in _chunks(path, store.get_offset(source), chunk_lines):
            if max_chunks is not None and done_chunks + len(pending) >= max_chunks:
                break
            pending.append((pool.apply_async(_work, (chunk,)) if pool else _work(chunk), end_off))
            if len(pending) >= (2 * workers if pool else 1):
                r, eo = pending.popleft()
                commit(r.get() if pool else r, eo)
                done_chunks += 1
        while pending:
            r, eo = pending.popleft()
            commit(r.get() if pool else r, eo)
            done_chunks += 1
    finally:
        if pool:
            pool.terminate()
            pool.join()
    stats["seconds"] = time.perf_counter() - t0
    return stats


def follow(directory: str | os.PathLike, store: Store, policy_path: str | None = None, workers: int = 1,
           interval: float = 2.0, should_stop=lambda: False) -> None:
    """Tail a directory of *.jsonl files forever (continuous audit). New lines are picked up on each poll."""
    while not should_stop():
        for p in sorted(Path(directory).glob("*.jsonl")):
            ingest(p, store, policy_path, workers)
        time.sleep(interval)
