"""Read-only local HTML dashboard and bounded JSONL audit summaries."""
import argparse
import html
import json
import os
import sys
import tempfile
import time
from collections import Counter, deque
from pathlib import Path

from .advisor import MAX_LINE, PROBES, unique_object

METRICS = ("events", "windows", "provider_calls", "provider_errors", "suppressed",
           "proposals", "skipped_windows", "probe_changes", "discarded_events",
           "invalid_records")
RECORDS = {
    "event", "finding", "control_proposal", "advisor_summary", "advisor_plan",
    "advisor_error", "adaptive_metrics", "adaptive_skip", "adaptive_probe_state",
    "probe_attached", "probe_detached", "probe_status", "probe_lost", "probe_error",
    "control_review", "control_approved", "control_attached", "control_detached",
    "control_interrupted",
}
TIMELINE = RECORDS - {"event", "adaptive_metrics", "advisor_summary"}


class Dashboard:
    def __init__(self):
        self.counts = Counter()
        self.timeline = deque(maxlen=30)
        self.metrics = {}
        self.active = None
        self.lost = 0
        self.invalid = 0

    def ingest(self, record):
        if not isinstance(record, dict):
            self.invalid += 1
            return
        kind = record.get("type")
        if not isinstance(kind, str) or kind not in RECORDS:
            self.invalid += 1
            return
        self.counts[kind] += 1
        if kind in ("probe_attached", "probe_detached", "probe_status",
                    "adaptive_probe_state", "adaptive_metrics"):
            active = record.get("active")
            if (isinstance(active, list) and len(active) <= len(PROBES)
                    and all(isinstance(p, str) and p in PROBES for p in active)):
                self.active = sorted(set(active))
        if kind == "adaptive_metrics":
            for key in METRICS:
                value = record.get(key)
                if type(value) is int and 0 <= value <= 2**63 - 1:
                    self.metrics[key] = value
        if kind == "probe_lost":
            count = record.get("count")
            if type(count) is int and 0 <= count <= 2**63 - 1:
                self.lost += count
        if kind in TIMELINE:
            # Store only recognized labels, not raw process data or LLM rationale.
            label = kind.replace("_", " ")
            probe = record.get("probe")
            if isinstance(probe, str) and probe in PROBES:
                label += ": " + probe
            if kind == "advisor_plan":
                proposals = record.get("proposals")
                if isinstance(proposals, list):
                    label += ": " + str(len(proposals)) + " proposal(s)"
            self.timeline.append((sum(self.counts.values()), label))

    def snapshot(self):
        return {
            "records": sum(self.counts.values()),
            "counts": dict(self.counts),
            "adaptive_metrics": dict(self.metrics),
            "active_probes": self.active,
            "reported_lost_events": self.lost,
            "invalid_records": self.invalid,
            "recent_activity": list(self.timeline),
        }


def render(state, refresh=False):
    esc = lambda value: html.escape(str(value), quote=True)
    active = state["active_probes"]
    probes = ", ".join(active) if active else ("none" if active == [] else "unknown")
    cards = [
        ("Audit records", state["records"]),
        ("Active probes", probes),
        ("Raw events received", state["counts"].get("event", 0)),
        ("Reported lost events", state["reported_lost_events"]),
        ("Adaptive windows", state["adaptive_metrics"].get("windows", "—")),
        ("Provider errors", state["counts"].get("advisor_error", 0)),
    ]
    tiles = "".join("<section><small>" + esc(name) + "</small><strong>" +
                    esc(value) + "</strong></section>" for name, value in cards)
    def rows(items):
        return "".join("<tr><td>" + esc(k) + "</td><td>" + esc(v) + "</td></tr>"
                       for k, v in items)
    timeline = rows(reversed(state["recent_activity"]))
    meta = '<meta http-equiv="refresh" content="5">' if refresh else ""
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
""" + meta + """<title>eBPF Guardian | Observability</title>
<style>
:root {color-scheme:dark; font:16px system-ui,sans-serif;background:#101827;color:#e5edf8}
body{max-width:1050px;margin:auto;padding:24px} h1{margin-bottom:4px}
p,small{color:#b0c0d4} .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
section,article{background:#192538;border:1px solid #34465f;border-radius:10px;padding:18px}
strong{display:block;font-size:26px;margin-top:10px;overflow-wrap:anywhere}
article{margin-top:16px}table{width:100%;border-collapse:collapse}
td,th{padding:9px;text-align:left;border-bottom:1px solid #34465f}
td:last-child{text-align:right} h2{font-size:18px}
</style></head><body><header><h1>eBPF Guardian</h1>
<p>Read-only runtime security audit · local snapshot · no enforcement authority</p></header>
<div class="grid">""" + tiles + """</div>
<article><h2>Adaptive metrics (latest reported snapshot)</h2><table>""" + rows(
        state["adaptive_metrics"].items()) + """</table></article>
<article><h2>Audit record counts</h2><table>""" + rows(
        sorted(state["counts"].items())) + """</table><p>Invalid input records: """ + esc(
        state["invalid_records"]) + """</p></article>
<article><h2>Recent activity (last 30)</h2><table>
<thead><tr><th>Record #</th><th>Activity</th></tr></thead><tbody>""" + timeline + """
</tbody></table></article><p>Counts reflect only supplied records; a reported
attachment is not proof of current kernel state. Zero observed events does not
establish that the system is safe.</p></body></html>"""


def atomic_write(path, content):
    path = Path(path)
    # Replace atomically so readers never see a half-written HTML document.
    fd, temporary = tempfile.mkstemp(prefix=".guardian-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(content)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def consume(stream, dashboard, on_record=lambda: None):
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            return
        if len(line) > MAX_LINE:
            raise ValueError("audit input line too large")
        try:
            record = json.loads(line, object_pairs_hook=unique_object)
        except (ValueError, RecursionError):
            dashboard.invalid += 1
        else:
            dashboard.ingest(record)
        on_record()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", type=Path, help="write a local HTML snapshot")
    parser.add_argument("--refresh", action="store_true",
                        help="update HTML as records arrive, at most once per second")
    args = parser.parse_args(argv)
    if args.refresh and not args.html:
        parser.error("--refresh requires --html")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print("dashboard: run as an unprivileged user when possible", file=sys.stderr)
    dashboard = Dashboard()
    last_write = None
    def update(force=False):
        nonlocal last_write
        now = time.monotonic()
        if args.html and (force or (args.refresh and
                                    (last_write is None or now - last_write >= 1))):
            atomic_write(args.html, render(dashboard.snapshot(), args.refresh))
            last_write = now
    code = 0
    try:
        if args.refresh:
            update(force=True)
        consume(sys.stdin, dashboard, update)
    except KeyboardInterrupt:
        code = 130
    except (ValueError, OSError) as exc:
        print(f"dashboard: {exc}", file=sys.stderr)
        return 1
    try:
        update(force=True)
    except OSError as exc:
        print(f"dashboard: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(dashboard.snapshot()), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
