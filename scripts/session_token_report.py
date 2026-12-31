#!/usr/bin/env python3
"""Read-only local session token usage & waste diagnostic report.

Scans local logs for:
  - Antigravity (~/.gemini/antigravity/brain/*/.system_generated/logs/transcript.jsonl)
  - Codex       (~/.codex/{sessions,archived_sessions}/**/*.jsonl)
  - DSH         (~/.dsh/sessions/**/*.zstd)  [optional: requires `zstandard`]

Accounting notes (normalized across tools):
  - Antigravity `input_tokens` is UNCACHED input; `cache_read_tokens` is cache read.
    total_prompt = input_tokens + cache_read_tokens.
  - Codex `token_usage_record.payload.usage.input_tokens` INCLUDES `cached_input_tokens`.
    uncached = max(0, input_tokens - cached_input_tokens).
  - Never prints raw prompts or secrets (IDs, models, cwds, and counts only).
"""

from __future__ import annotations

import argparse
import collections
import datetime
import glob
import json
import math
import os
import sys
from pathlib import Path
from typing import Any


def _as_dict(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _as_int(v: Any, default: int = 0) -> int:
    if v is None or isinstance(v, bool):
        return default
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return int(v) if math.isfinite(v) else default
    if isinstance(v, str):
        try:
            return int(v.strip())
        except ValueError:
            return default
    return default


def parse_iso(ts_str: Any) -> datetime.datetime | None:
    if not isinstance(ts_str, str) or not ts_str:
        return None
    if ts_str.endswith("Z"):
        ts_str = ts_str[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    except Exception:
        return None


def fmt_k(n: float) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.2f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return str(int(n))


def pct(num: float, den: float) -> str:
    return f"{(num / den * 100):.1f}%" if den else "0.0%"


def normalize_codex_source(src_raw: Any) -> str:
    if isinstance(src_raw, dict):
        sub = src_raw.get("subagent")
        if isinstance(sub, dict):
            return "subagent:" + str(sub.get("other") or next(iter(sub.keys()), "unknown"))
        return "subagent:" + str(sub)
    return str(src_raw or "unknown")


def scan_codex(
    home: str,
    cutoff_utc: datetime.datetime,
    now_utc: datetime.datetime,
    tz_local: datetime.tzinfo,
) -> dict[str, Any]:
    cutoff_ts = cutoff_utc.timestamp() - 60
    files: list[str] = []
    for sub in ("sessions", "archived_sessions"):
        root = os.path.join(home, ".codex", sub)
        if not os.path.exists(root):
            continue
        for f in glob.glob(os.path.join(root, "**", "*.jsonl"), recursive=True):
            try:
                if os.path.isfile(f) and os.path.getmtime(f) >= cutoff_ts:
                    files.append(f)
            except OSError:
                continue

    total = collections.Counter()
    by_model: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    by_source: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    by_cwd: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    by_gap: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    hours: collections.Counter = collections.Counter()
    sessions: dict[str, dict[str, Any]] = {}
    seen_resp_ids: set[str] = set()
    compacts_total = 0

    for f in sorted(files):
        meta: dict[str, Any] = {}
        stats = collections.Counter()
        models: collections.Counter = collections.Counter()
        max_ctx = 0
        compacts = 0
        prev_ts: datetime.datetime | None = None
        has_tur = False
        fallback_records: list[tuple[datetime.datetime, dict[str, Any], str]] = []

        try:
            fh_ctx = open(f, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh_ctx as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                t = obj.get("type")
                if t == "session_meta":
                    meta = _as_dict(obj.get("payload"))
                    continue

                ts = parse_iso(obj.get("timestamp"))
                in_win = ts is not None and cutoff_utc <= ts <= now_utc

                if t == "compacted" and in_win:
                    compacts += 1
                    compacts_total += 1
                    continue

                if t == "token_usage_record":
                    has_tur = True
                    p = _as_dict(obj.get("payload"))
                    rid = p.get("response_id")
                    if isinstance(rid, str) and rid:
                        if rid in seen_resp_ids:
                            prev_ts = ts or prev_ts
                            continue
                        seen_resp_ids.add(rid)
                    if in_win and ts is not None:
                        u = _as_dict(p.get("usage"))
                        if not u:
                            continue
                        inp = _as_int(u.get("input_tokens"))
                        cached = _as_int(u.get("cached_input_tokens"))
                        uncached = max(0, inp - cached)
                        out = _as_int(u.get("output_tokens"))
                        reason = _as_int(u.get("reasoning_output_tokens"))
                        tot = _as_int(u.get("total_tokens"), inp + out) or (inp + out)
                        model = str(p.get("model") or "unknown")
                        src = normalize_codex_source(meta.get("source"))
                        cwd = str(meta.get("cwd") or "unknown")

                        for c in (stats, total, by_model[model], by_source[src], by_cwd[cwd]):
                            c["calls"] += 1
                            c["input"] += inp
                            c["cached"] += cached
                            c["uncached"] += uncached
                            c["output"] += out
                            c["reasoning"] += reason
                            c["total"] += tot
                        models[model] += 1
                        if inp > max_ctx:
                            max_ctx = inp
                        hours[ts.astimezone(tz_local).strftime("%m-%d %H:00")] += tot

                        gap_m = (ts - prev_ts).total_seconds() / 60.0 if prev_ts else -1.0
                        if gap_m < 0:
                            gb = "first"
                        elif gap_m < 2:
                            gb = "<2m"
                        elif gap_m < 10:
                            gb = "2-10m"
                        elif gap_m < 30:
                            gb = "10-30m"
                        else:
                            gb = ">=30m"
                        by_gap[gb]["calls"] += 1
                        by_gap[gb]["input"] += inp
                        by_gap[gb]["cached"] += cached
                        by_gap[gb]["uncached"] += uncached
                    if ts is not None:
                        prev_ts = ts

                elif t == "event_msg" and not has_tur and in_win and ts is not None:
                    p = _as_dict(obj.get("payload"))
                    if p.get("type") == "token_count":
                        lu = _as_dict(_as_dict(p.get("info")).get("last_token_usage"))
                        if lu:
                            fallback_records.append((ts, lu, "unknown"))

        if not has_tur and fallback_records:
            src = normalize_codex_source(meta.get("source"))
            cwd = str(meta.get("cwd") or "unknown")
            for ts, lu, model in fallback_records:
                inp = _as_int(lu.get("input_tokens"))
                cached = _as_int(lu.get("cached_input_tokens"))
                uncached = max(0, inp - cached)
                out = _as_int(lu.get("output_tokens"))
                reason = _as_int(lu.get("reasoning_output_tokens"))
                tot = _as_int(lu.get("total_tokens"), inp + out) or (inp + out)
                for c in (stats, total, by_model[model], by_source[src], by_cwd[cwd]):
                    c["calls"] += 1
                    c["input"] += inp
                    c["cached"] += cached
                    c["uncached"] += uncached
                    c["output"] += out
                    c["reasoning"] += reason
                    c["total"] += tot
                models[model] += 1
                if inp > max_ctx:
                    max_ctx = inp
                hours[ts.astimezone(tz_local).strftime("%m-%d %H:00")] += tot

        if stats["calls"] > 0:
            tid = str(meta.get("id") or os.path.basename(f))
            if tid in sessions:
                prev_s = sessions[tid]
                for k_cnt in ("calls", "input", "cached", "uncached", "output", "reasoning", "total"):
                    prev_s[k_cnt] = int(prev_s[k_cnt]) + stats[k_cnt]
                prev_s["max_ctx"] = max(int(prev_s["max_ctx"]), max_ctx)
                prev_s["compacts"] = int(prev_s["compacts"]) + compacts
                merged_models = collections.Counter(prev_s["models"])
                merged_models.update(models)
                prev_s["models"] = dict(merged_models)
            else:
                sessions[tid] = {
                    "id": tid,
                    "source": normalize_codex_source(meta.get("source")),
                    "cwd": str(meta.get("cwd") or "unknown"),
                    "models": dict(models),
                    "calls": stats["calls"],
                    "input": stats["input"],
                    "cached": stats["cached"],
                    "uncached": stats["uncached"],
                    "output": stats["output"],
                    "reasoning": stats["reasoning"],
                    "total": stats["total"],
                    "max_ctx": max_ctx,
                    "compacts": compacts,
                    "created": str(meta.get("timestamp") or "")[:16],
                }

    return {
        "files_scanned": len(files),
        "compacts": compacts_total,
        "total": dict(total),
        "by_model": {k: dict(v) for k, v in by_model.items()},
        "by_source": {k: dict(v) for k, v in by_source.items()},
        "by_cwd": {k: dict(v) for k, v in by_cwd.items()},
        "by_gap": {k: dict(v) for k, v in by_gap.items()},
        "hours": dict(hours),
        "sessions": list(sessions.values()),
    }


def scan_antigravity(
    home: str,
    cutoff_utc: datetime.datetime,
    now_utc: datetime.datetime,
    tz_local: datetime.tzinfo,
) -> dict[str, Any]:
    cutoff_ts = cutoff_utc.timestamp() - 60
    pattern = os.path.join(home, ".gemini", "antigravity", "brain", "*", ".system_generated", "logs", "transcript.jsonl")
    files = []
    for f in glob.glob(pattern):
        try:
            if os.path.isfile(f) and os.path.getmtime(f) >= cutoff_ts:
                files.append(f)
        except OSError:
            continue

    total = collections.Counter()
    by_model: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    ctx_buckets: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    tool_counts: collections.Counter = collections.Counter()
    single_tool_counts: collections.Counter = collections.Counter()
    batch_dist: collections.Counter = collections.Counter()
    hours: collections.Counter = collections.Counter()
    cold_miss = collections.Counter()
    cold_gaps: collections.Counter = collections.Counter()
    sessions: list[dict[str, Any]] = []

    for f in sorted(files):
        parts = Path(f).parts
        conv_id = parts[-4] if len(parts) >= 4 else os.path.basename(f)
        stats = collections.Counter()
        models: collections.Counter = collections.Counter()
        max_ctx = 0
        is_subagent = False
        prev_ts: datetime.datetime | None = None
        prev_ctx = 0
        ctx_drops = 0

        try:
            fh_ctx = open(f, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh_ctx as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                if obj.get("step_index") == 0:
                    cnt = str(obj.get("content") or "")
                    if obj.get("source") == "SYSTEM" or "<SYSTEM_MESSAGE>" in cnt:
                        is_subagent = True
                if obj.get("type") != "PLANNER_RESPONSE":
                    continue
                ts = parse_iso(obj.get("created_at"))
                if ts is None:
                    continue

                uncached = _as_int(obj.get("input_tokens"))
                cached = _as_int(obj.get("cache_read_tokens"))
                prompt = uncached + cached
                out = _as_int(obj.get("output_tokens"))
                tot = prompt + out

                if cutoff_utc <= ts <= now_utc:
                    model = str(obj.get("model") or "unknown")
                    for c in (stats, total, by_model[model]):
                        c["calls"] += 1
                        c["input"] += prompt
                        c["cached"] += cached
                        c["uncached"] += uncached
                        c["output"] += out
                        c["total"] += tot
                    models[model] += 1
                    if prompt > max_ctx:
                        max_ctx = prompt
                    hours[ts.astimezone(tz_local).strftime("%m-%d %H:00")] += tot

                    if prompt < 100_000:
                        cb = "<100K"
                    elif prompt < 200_000:
                        cb = "100-200K"
                    elif prompt < 300_000:
                        cb = "200-300K"
                    elif prompt < 400_000:
                        cb = "300-400K"
                    elif prompt < 500_000:
                        cb = "400-500K"
                    else:
                        cb = ">=500K"
                    ctx_buckets[cb]["calls"] += 1
                    ctx_buckets[cb]["total"] += tot

                    if prev_ctx > 0 and prompt < prev_ctx * 0.65:
                        ctx_drops += 1

                    if prompt >= 100_000 and uncached >= prompt * 0.5:
                        cold_miss["calls"] += 1
                        cold_miss["uncached"] += uncached
                        if prev_ts is not None:
                            gap_s = (ts - prev_ts).total_seconds()
                            if gap_s < 60:
                                gb = "<1m"
                            elif gap_s < 180:
                                gb = "1-3m"
                            elif gap_s < 300:
                                gb = "3-5m"
                            elif gap_s < 600:
                                gb = "5-10m"
                            elif gap_s < 1800:
                                gb = "10-30m"
                            else:
                                gb = ">=30m"
                            cold_gaps[gb] += 1

                    raw_tcs = obj.get("tool_calls")
                    tcs = [tc for tc in raw_tcs if isinstance(tc, dict)] if isinstance(raw_tcs, list) else []
                    batch_dist[len(tcs)] += 1
                    for tc in tcs:
                        tool_counts[str(tc.get("name") or "unknown")] += 1
                    if len(tcs) == 1:
                        single_tool_counts[str(tcs[0].get("name") or "unknown")] += 1

                prev_ts = ts
                prev_ctx = prompt

        if stats["calls"] > 0:
            sessions.append({
                "id": conv_id,
                "source": "sub" if is_subagent else "main",
                "models": dict(models),
                "calls": stats["calls"],
                "input": stats["input"],
                "cached": stats["cached"],
                "uncached": stats["uncached"],
                "output": stats["output"],
                "total": stats["total"],
                "max_ctx": max_ctx,
                "ctx_drops": ctx_drops,
            })

    return {
        "files_scanned": len(files),
        "total": dict(total),
        "by_model": {k: dict(v) for k, v in by_model.items()},
        "ctx_buckets": {k: dict(v) for k, v in ctx_buckets.items()},
        "cold_miss": dict(cold_miss),
        "cold_gaps": dict(cold_gaps),
        "tool_counts": dict(tool_counts),
        "single_tool_counts": dict(single_tool_counts),
        "batch_dist": dict(batch_dist),
        "hours": dict(hours),
        "sessions": sessions,
    }


def scan_dsh(
    home: str,
    cutoff_utc: datetime.datetime,
    now_utc: datetime.datetime,
) -> dict[str, Any]:
    cutoff_ts = cutoff_utc.timestamp() - 60
    root = os.path.join(home, ".dsh", "sessions")
    files: list[str] = []
    if os.path.exists(root):
        for f in glob.glob(os.path.join(root, "**", "*.zstd"), recursive=True):
            try:
                if os.path.isfile(f) and os.path.getmtime(f) >= cutoff_ts:
                    files.append(f)
            except OSError:
                continue

    if not files:
        return {"files_scanned": 0, "skipped_no_zstd": False, "total": {}, "sessions": []}

    try:
        import zstandard  # type: ignore
    except ImportError:
        return {"files_scanned": len(files), "skipped_no_zstd": True, "total": {}, "sessions": []}

    dctx = zstandard.ZstdDecompressor()
    total = collections.Counter()
    sessions: list[dict[str, Any]] = []

    for f in sorted(files):
        try:
            with open(f, "rb") as fh:
                with dctx.stream_reader(fh) as r:
                    raw = r.read().decode("utf-8", errors="replace")
        except Exception:
            continue

        s = collections.Counter()
        models: set[str] = set()
        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            t_ms = obj.get("time")
            if t_ms is None or isinstance(t_ms, bool):
                continue
            try:
                ts = datetime.datetime.fromtimestamp(float(t_ms) / 1000.0, tz=datetime.timezone.utc)
            except (TypeError, ValueError, OverflowError, OSError):
                continue
            if not (cutoff_utc <= ts <= now_utc):
                continue
            if obj.get("type") == "assistant/message":
                data_d = _as_dict(obj.get("data"))
                msg = _as_dict(data_d.get("message"))
                src = _as_dict(msg.get("source"))
                models.add(str(src.get("model") or "unknown"))
                replay_resp = _as_dict(_as_dict(src.get("replayState")).get("response"))
                usage = (
                    _as_dict(src.get("usage"))
                    or _as_dict(replay_resp.get("usage"))
                    or _as_dict(msg.get("usage"))
                    or _as_dict(data_d.get("usage"))
                )
                if usage:
                    inp = _as_int(usage.get("input", usage.get("input_tokens", usage.get("prompt_tokens", 0))))
                    out = _as_int(usage.get("output", usage.get("output_tokens", usage.get("completion_tokens", 0))))
                    cac = _as_int(usage.get("cacheRead", usage.get("cached_input_tokens", 0)))
                    tot = _as_int(usage.get("totalTokens", usage.get("total_tokens", inp + out)), inp + out) or (inp + out)
                    for c in (s, total):
                        c["calls"] += 1
                        c["input"] += inp
                        c["cached"] += cac
                        c["uncached"] += max(0, inp - cac)
                        c["output"] += out
                        c["total"] += tot
        if s["calls"] > 0:
            sessions.append({
                "id": os.path.basename(os.path.dirname(f)),
                "models": sorted(models),
                "calls": s["calls"],
                "input": s["input"],
                "cached": s["cached"],
                "uncached": s["uncached"],
                "output": s["output"],
                "total": s["total"],
            })

    return {
        "files_scanned": len(files),
        "skipped_no_zstd": False,
        "total": dict(total),
        "sessions": sessions,
    }


def print_text_report(
    args: argparse.Namespace,
    cutoff_utc: datetime.datetime,
    now_utc: datetime.datetime,
    tz_local: datetime.tzinfo,
    ag: dict[str, Any] | None,
    cx: dict[str, Any] | None,
    dsh: dict[str, Any] | None,
) -> None:
    print(f"Window (Local): {cutoff_utc.astimezone(tz_local).strftime('%Y-%m-%d %H:%M')} -> {now_utc.astimezone(tz_local).strftime('%Y-%m-%d %H:%M')} ({args.hours}h)")
    print("=" * 72)

    g_calls = g_tot = g_unc = g_cac = g_out = 0
    for label, data in (("Antigravity", ag), ("Codex", cx), ("DSH", dsh)):
        if data is None:
            continue
        t = data.get("total") or {}
        if data.get("skipped_no_zstd"):
            print(f"{label:12s}: {data['files_scanned']} files (skipped: install `zstandard` to read)")
            continue
        calls = t.get("calls", 0)
        tot = t.get("total", 0)
        inp = t.get("input", 0)
        cac = t.get("cached", 0)
        unc = t.get("uncached", 0)
        out = t.get("output", 0)
        g_calls += calls
        g_tot += tot
        g_unc += unc
        g_cac += cac
        g_out += out
        print(
            f"{label:12s}: sessions={len(data['sessions']):3d} calls={calls:5d} "
            f"total={fmt_k(tot):>8s} uncached={fmt_k(unc):>7s} "
            f"cache={fmt_k(cac):>8s} ({pct(cac, inp):>5s}) out={fmt_k(out):>6s}"
        )

    print("-" * 72)
    print(
        f"{'TOTAL':12s}: {' ':12s} calls={g_calls:5d} "
        f"total={fmt_k(g_tot):>8s} uncached={fmt_k(g_unc):>7s} "
        f"cache={fmt_k(g_cac):>8s} out={fmt_k(g_out):>6s}"
    )

    if ag and ag["sessions"]:
        print("\n[Antigravity Top Sessions]")
        for s in sorted(ag["sessions"], key=lambda x: -x["total"])[: args.top]:
            mstr = ",".join(s["models"].keys())
            print(
                f"  {s['id'][:8]} [{s['source']:4s}] {mstr:22s} calls={s['calls']:4d} "
                f"tot={fmt_k(s['total']):>7s} unc={fmt_k(s['uncached']):>7s} "
                f"hit={pct(s['cached'], s['input']):>5s} maxCtx={fmt_k(s['max_ctx']):>6s} drops={s['ctx_drops']}"
            )
        if args.diagnose:
            print("\n  Context distribution (AG):")
            for b in ("<100K", "100-200K", "200-300K", "300-400K", "400-500K", ">=500K"):
                cb = ag["ctx_buckets"].get(b) or {}
                if cb:
                    print(f"    {b:10s} calls={cb.get('calls', 0):5d} total={fmt_k(cb.get('total', 0)):>8s}")
            cm = ag["cold_miss"]
            if cm:
                print(
                    f"\n  Cold misses (ctx>=100K & <50% cache hit): calls={cm.get('calls', 0)} "
                    f"uncached={fmt_k(cm.get('uncached', 0))} ({pct(cm.get('uncached', 0), ag['total'].get('uncached', 0))} of AG uncached)"
                )
                if ag["cold_gaps"]:
                    ordered = {k: ag["cold_gaps"].get(k, 0) for k in ("<1m", "1-3m", "3-5m", "5-10m", "10-30m", ">=30m") if ag["cold_gaps"].get(k)}
                    print(f"    gap histogram: {ordered}")
            single_total = sum(ag["single_tool_counts"].values())
            print(
                f"\n  Tool batching (AG): single-tool steps={single_total}/{ag['total'].get('calls', 0)} "
                f"({pct(single_total, ag['total'].get('calls', 0))}), "
                f"top single={sorted(ag['single_tool_counts'].items(), key=lambda x: -x[1])[:5]}"
            )

    if cx and cx["sessions"]:
        print("\n[Codex Top Sessions]")
        for s in sorted(cx["sessions"], key=lambda x: -x["total"])[: args.top]:
            mstr = ",".join(s["models"].keys())
            print(
                f"  {s['id'][:12]} [{s['source']:17s}] {mstr:22s} calls={s['calls']:4d} "
                f"tot={fmt_k(s['total']):>7s} unc={fmt_k(s['uncached']):>7s} "
                f"hit={pct(s['cached'], s['input']):>5s} maxCtx={fmt_k(s['max_ctx']):>6s} cmp={s['compacts']}"
            )
        if args.diagnose:
            print("\n  By source (Codex):")
            for src, c in sorted(cx["by_source"].items(), key=lambda x: -x[1]["total"]):
                print(
                    f"    {src:22s} calls={c['calls']:4d} tot={fmt_k(c['total']):>7s} "
                    f"unc={fmt_k(c['uncached']):>7s} hit={pct(c['cached'], c['input']):>5s}"
                )
            print("\n  Cache hit by inter-call gap (Codex):")
            for gb in ("first", "<2m", "2-10m", "10-30m", ">=30m"):
                c = cx["by_gap"].get(gb)
                if c:
                    print(
                        f"    {gb:8s} calls={c['calls']:4d} unc={fmt_k(c['uncached']):>7s} "
                        f"cached={fmt_k(c['cached']):>7s} hit={pct(c['cached'], c['input']):>5s}"
                    )

    if args.hourly:
        print("\n[Hourly Breakdown (Local Time)]")
        ag_h = (ag or {}).get("hours") or {}
        cx_h = (cx or {}).get("hours") or {}
        for h in sorted(set(ag_h) | set(cx_h)):
            a, c = ag_h.get(h, 0), cx_h.get(h, 0)
            print(f"  {h}  AG={fmt_k(a):>8s}  Codex={fmt_k(c):>8s}  Sum={fmt_k(a + c):>8s}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Report local AI session token usage (Antigravity, Codex, DSH).")
    parser.add_argument("--hours", type=float, default=24.0, help="Lookback window in hours (default: 24)")
    parser.add_argument("--top", type=int, default=10, help="Top sessions per source to display (default: 10)")
    parser.add_argument("--source", choices=("all", "antigravity", "codex", "dsh"), default="all", help="Filter source")
    parser.add_argument("--diagnose", action="store_true", help="Include cache-miss, context bucket, and tool-batching diagnostics")
    parser.add_argument("--hourly", action="store_true", help="Include hourly breakdown")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    args = parser.parse_args()

    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    home = str(Path.home())
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    cutoff_utc = now_utc - datetime.timedelta(hours=args.hours)
    tz_local = datetime.datetime.now().astimezone().tzinfo or datetime.timezone.utc

    ag = scan_antigravity(home, cutoff_utc, now_utc, tz_local) if args.source in ("all", "antigravity") else None
    cx = scan_codex(home, cutoff_utc, now_utc, tz_local) if args.source in ("all", "codex") else None
    dsh = scan_dsh(home, cutoff_utc, now_utc) if args.source in ("all", "dsh") else None

    if args.json:
        payload = {
            "window": {
                "hours": args.hours,
                "start_utc": cutoff_utc.isoformat(),
                "end_utc": now_utc.isoformat(),
            },
            "antigravity": ag,
            "codex": cx,
            "dsh": dsh,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print_text_report(args, cutoff_utc, now_utc, tz_local, ag, cx, dsh)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
