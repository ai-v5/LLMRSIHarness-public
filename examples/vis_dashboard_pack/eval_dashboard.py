import argparse
import os
import html.parser
import json
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


class HtmlStructureParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.has_html = False
        self.has_body = False
        self.script_open = 0
        self.script_close = 0
        self.in_script = False
        self.scripts = []
        self.external_urls = []
        self.errors = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "html":
            self.has_html = True
        elif t == "body":
            self.has_body = True
        elif t == "script":
            self.script_open += 1
            self.in_script = True
            src = attr_map.get("src", "")
            if src.startswith(("http://", "https://", "//")):
                self.external_urls.append(src)
        elif t == "link":
            href = attr_map.get("href", "")
            if href.startswith(("http://", "https://", "//")):
                self.external_urls.append(href)

    def handle_endtag(self, tag):
        if tag.lower() == "script":
            self.script_close += 1
            self.in_script = False

    def handle_data(self, data):
        if self.in_script and data.strip():
            self.scripts.append(data)

    def error(self, message):
        self.errors.append(message)


def resolve_rsi_bin(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p
    here = Path(__file__).resolve()
    repo_root = here.parents[2]
    if installed := os.environ.get("RSI_DASHBOARD_TEST_BIN"):
        return Path(installed).resolve(strict=True)
    for rel in (
        "target/debug/rsi.exe",
        "target/release/rsi.exe",
        "target/debug/rsi",
        "target/release/rsi",
    ):
        cand = repo_root / rel
        if cand.is_file():
            return cand
    raise RuntimeError("Could not locate compiled 'rsi' binary in target/debug or target/release")


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def seed_fixture_runtime(rsi_bin: Path, tmp_dir: Path, holdout: dict) -> tuple[Path, str]:
    data_dir = tmp_dir / "data"
    tok_path = tmp_dir / "owner.token"
    eval_dir = tmp_dir / "eval"
    data_dir.mkdir(parents=True, exist_ok=True)
    eval_dir.mkdir(parents=True, exist_ok=True)

    def run_cli(*args):
        res = subprocess.run(
            [str(rsi_bin), "--data-dir", str(data_dir), "--allow-in-repo-data-dir", *args],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if res.returncode != 0:
            raise RuntimeError(f"rsi {' '.join(args)} failed: {res.stderr or res.stdout}")
        return res.stdout

    run_cli("init", "--owner-token-out", str(tok_path))
    auth = ["--principal-kind", "owner", "--owner-token-file", str(tok_path)]
    run_cli(
        *auth,
        "task",
        "create",
        "--id",
        "TASK-000",
        "--title",
        "Self Improvement Kernel",
        "--objective",
        "Improve harness recovery speed",
        "--kind",
        "long-running",
        "--priority",
        "100",
    )
    run_cli(
        *auth,
        "task",
        "create",
        "--id",
        "TASK-OP",
        "--title",
        "RMSNorm Operator Optimization",
        "--objective",
        "Minimize runtime_ms from O0 baseline",
        "--kind",
        "long-running",
        "--priority",
        "90",
    )
    run_cli(
        *auth,
        "task",
        "create",
        "--id",
        "TASK-SCHED",
        "--title",
        "Scheduler Replay Tuning",
        "--objective",
        "Minimize p95_completion_ticks",
        "--kind",
        "long-running",
        "--priority",
        "80",
    )
    run_cli(
        *auth,
        "provider",
        "register-agent",
        "--id",
        "agt_impl",
        "--name",
        "dsh-implementer",
        "--provider-id",
        "dsh",
        "--role",
        "implementer",
    )
    run_cli(
        *auth,
        "provider",
        "register-agent",
        "--id",
        "agt_presenter",
        "--name",
        "dsh-presenter",
        "--provider-id",
        "dsh",
        "--role",
        "presenter",
    )

    h_task = holdout.get("holdout_task", {})
    h_tid = h_task.get("id", "TASK-HOLDOUT-VIS")
    h_title = h_task.get("title", "Holdout Heterogeneous Task")
    h_obj = h_task.get("objective", "Optimize multi-metric quality under holdout budget")
    run_cli(
        *auth,
        "task",
        "create",
        "--id",
        h_tid,
        "--title",
        h_title,
        "--objective",
        h_obj,
        "--kind",
        "one-shot",
        "--priority",
        "70",
    )

    spec_obj = holdout.get("presenter_spec")
    if isinstance(spec_obj, dict):
        spec_obj["task_id"] = h_tid
        spec_path = tmp_dir / "holdout_view.json"
        spec_path.write_text(json.dumps(spec_obj), encoding="utf-8")
        run_cli("target", "publish-view", "--task-id", h_tid, "--spec", str(spec_path))

    return data_dir, h_tid


def http_get(url: str, timeout: float = 3.0) -> tuple[int, str, str]:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        ctype = resp.headers.get("Content-Type", "")
        return resp.status, ctype, resp.read().decode("utf-8", errors="replace")


def check_live_sse_latency(port: int, db_path: Path) -> tuple[bool, float, str]:
    url = f"http://127.0.0.1:{port}/api/stream"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        got_first = False
        while True:
            line = resp.readline().decode("utf-8", errors="replace")
            if not line:
                return False, 9999.0, "SSE closed before initial snapshot"
            if line.startswith("data: "):
                got_first = True
                break
        if not got_first:
            return False, 9999.0, "missing first SSE data frame"

        t0 = time.perf_counter()
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        try:
            conn.execute(
                "INSERT INTO events (entity_type, entity_id, event_type, payload_json, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
                ("Task", "TASK-OP", "LiveProbePing", json.dumps({"probe": 1})),
            )
            conn.commit()
        finally:
            conn.close()

        while time.perf_counter() - t0 < 2.0:
            line = resp.readline().decode("utf-8", errors="replace")
            if line.startswith("data: "):
                dt_ms = (time.perf_counter() - t0) * 1000.0
                return dt_ms < 1500.0, dt_ms, f"sse_push_ms={dt_ms:.1f}"
        return False, 2000.0, "SSE update timeout > 2000ms"


def evaluate_candidate(rsi_bin: Path, cand_path: Path, samples: int, holdout: dict) -> dict:
    if not cand_path.is_file():
        return {
            "samples": [0.0] * max(3, samples),
            "constraints_passed": False,
            "holdout_passed": False,
            "constraint_details": {"file_exists": False},
            "secondary_metrics": {"sse_latency_ms": 9999.0},
            "message": f"candidate file missing: {cand_path}",
        }

    # The dashboard serves the original bytes, including Windows line endings.
    html_text = cand_path.read_bytes().decode("utf-8", errors="replace")
    parser = HtmlStructureParser()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception as exc:
        parser.errors.append(str(exc))

    parse_ok = (
        len(parser.errors) == 0
        and parser.has_body
        and parser.script_open > 0
        and parser.script_open == parser.script_close
    )
    no_cdn = len(parser.external_urls) == 0
    script_body = "\n".join(parser.scripts)

    lower = html_text.lower()
    has_sse = "eventsource" in lower and "/api/stream" in html_text
    has_per_task_routing = "/api/tasks/" in html_text
    has_svg_graph = "<svg" in lower and ("agent_graph" in html_text or ("nodes" in html_text and "edges" in html_text))
    has_metric_chart = (
        ("experiments" in html_text or "round_history" in html_text)
        and ("polyline" in lower or "rect" in lower or "path" in lower)
    )
    has_process_timeline = (
        ("work_items" in html_text or "events" in html_text)
        and ("runs" in html_text or "operations" in html_text)
    )
    has_presenter_renderer = (
        "presenter_view" in html_text
        and "kpis" in html_text
        and ("table" in html_text and "series" in html_text and "flow" in html_text and "callout" in html_text)
    )
    has_safe_escaping = (
        ("textcontent" in lower)
        or ("escapehtml" in lower)
        or ("esc(" in lower and "&lt;" in html_text)
    )
    unsafe_patterns = ("document.write(" in lower) or bool(re.search(r"\beval\s*\(", lower))
    no_hardcoded_task = ("TASK-OP" not in html_text) and ("TASK-000" not in html_text)

    # Feature score (baseline O0 stays valid at ~15; full interactive UI scores 85..100)
    score = 15.0
    if has_sse:
        score += 18.0
    if has_per_task_routing:
        score += 14.0
    if has_svg_graph:
        score += 18.0
    if has_metric_chart:
        score += 14.0
    if has_process_timeline:
        score += 10.0
    if has_presenter_renderer:
        score += 11.0
    if has_safe_escaping:
        pass  # baseline + good both satisfy safety cleanly

    # Live HTTP + SSE verification using real `rsi dashboard` binary
    live_ok = False
    holdout_api_ok = False
    sse_lat_ms = 9999.0
    live_msg = "not run"

    with tempfile.TemporaryDirectory() as td:
        tmp_dir = Path(td)
        data_dir, h_tid = seed_fixture_runtime(rsi_bin, tmp_dir, holdout)
        port = free_tcp_port()
        proc = subprocess.Popen(
            [
                str(rsi_bin),
                "--data-dir",
                str(data_dir),
                "--allow-in-repo-data-dir",
                "dashboard",
                "--bind",
                "127.0.0.1",
                "--port",
                str(port),
                # Measure push latency in live mode, without the CLI overview cache.
                "--overview-refresh-secs",
                "0",
                "--poll-ms",
                "150",
                "--ui-override",
                str(cand_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ready = False
            for _ in range(40):
                if proc.poll() is not None:
                    break
                try:
                    st, _, body = http_get(f"http://127.0.0.1:{port}/api/health", timeout=0.5)
                    if st == 200 and '"ok":true' in body.replace(" ", ""):
                        ready = True
                        break
                except Exception:
                    time.sleep(0.1)
            if ready:
                st_root, ct_root, body_root = http_get(f"http://127.0.0.1:{port}/")
                st_ov, _, body_ov = http_get(f"http://127.0.0.1:{port}/api/overview")
                st_op, _, body_op = http_get(f"http://127.0.0.1:{port}/api/tasks/TASK-OP")
                st_ho, _, body_ho = http_get(f"http://127.0.0.1:{port}/api/tasks/{h_tid}")

                ov_json = json.loads(body_ov)
                op_json = json.loads(body_op)
                ho_json = json.loads(body_ho)

                sse_ok, sse_lat_ms, sse_msg = check_live_sse_latency(port, data_dir / "state.db")
                live_ok = (
                    st_root == 200
                    and "text/html" in ct_root
                    and body_root == html_text
                    and st_ov == 200
                    and len(ov_json.get("tasks", [])) >= 4
                    and st_op == 200
                    and "agent_graph" in op_json
                    and sse_ok
                )
                holdout_api_ok = (
                    st_ho == 200
                    and ho_json.get("presenter_view", {}).get("task_id") == h_tid
                    and ho_json.get("presenter_view_source") == "agent_artifact"
                )
                live_msg = sse_msg
            else:
                live_msg = "dashboard server did not become ready"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    constraints_passed = bool(
        parse_ok
        and no_cdn
        and not unsafe_patterns
        and len(script_body.strip()) > 20
        and live_ok
        and has_safe_escaping
    )
    holdout_passed = bool(
        constraints_passed
        and holdout_api_ok
        and no_hardcoded_task
    )

    n = max(3, samples)
    out_samples = [float(score) for _ in range(n)] if constraints_passed else [0.0 for _ in range(n)]
    return {
        "samples": out_samples,
        "constraints_passed": constraints_passed,
        "holdout_passed": holdout_passed,
        "constraint_details": {
            "html_valid": parse_ok,
            "zero_external_cdn": no_cdn,
            "safe_escaping": has_safe_escaping,
            "no_unsafe_js": not unsafe_patterns,
            "live_http_and_sse": live_ok,
            "holdout_task_view": holdout_api_ok,
            "no_hardcoded_visible_task": no_hardcoded_task,
        },
        "secondary_metrics": {
            "sse_latency_ms": round(sse_lat_ms, 2),
            "payload_bytes": float(len(html_text.encode("utf-8"))),
            "ui_quality_score": float(score),
            "has_sse": 1.0 if has_sse else 0.0,
            "has_svg_graph": 1.0 if has_svg_graph else 0.0,
            "has_presenter_renderer": 1.0 if has_presenter_renderer else 0.0,
        },
        "message": (
            f"score={score:.1f}, live={live_ok}, holdout={holdout_passed}, "
            f"sse={live_msg}, cdn_ok={no_cdn}, safe={has_safe_escaping}"
        ),
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", required=True, choices=["single", "abba"])
    p.add_argument("--cand", required=True)
    p.add_argument("--base")
    p.add_argument("--samples", type=int, default=5)
    p.add_argument("--holdout-file")
    p.add_argument("--holdout-stdin", action="store_true")
    p.add_argument("--rsi-bin")
    args = p.parse_args()

    holdout = {}
    if args.holdout_stdin:
        raw = sys.stdin.read()
        if raw.strip():
            holdout = json.loads(raw)
    elif args.holdout_file:
        holdout = json.loads(Path(args.holdout_file).read_text(encoding="utf-8"))

    rsi_bin = resolve_rsi_bin(args.rsi_bin)
    cand_res = evaluate_candidate(rsi_bin, Path(args.cand), args.samples, holdout)
    if args.mode == "single":
        print(json.dumps({"mode": "single", "cand": cand_res}))
        return

    base_res = evaluate_candidate(rsi_bin, Path(args.base), args.samples, holdout)
    print(json.dumps({"mode": "abba", "base": base_res, "cand": cand_res}))


if __name__ == "__main__":
    main()
