# Observability dashboard

The dashboard is a read-only, dependency-free HTML report generated locally
from trusted Guardian audit JSONL. It tracks known record counts, active probes,
reported loss, latest adaptive metrics and the last 30 activity labels.
It does not retain raw process names, identifiers, payloads or model rationale.
Unknown or malformed records are counted, and input lines are bounded.

```sh
python3 -m guardian --simulate |
  python3 -m guardian.adaptive --mock --window-size 1 |
  python3 -m guardian.dashboard --html dashboard.html
```

Open dashboard.html in a local browser. No HTTP server, JavaScript, network
requests or privileged endpoints are required. To include raw observer counts
and adaptive records, capture them separately with tee and concatenate
the protected captures before rendering. Do not treat concatenated records
as a verified chronological audit trail.

For a continuous stream, --refresh updates the file atomically as records
arrive (at most once per second plus the final snapshot), and the browser
reloads every five seconds. A sparse stream may show a stale snapshot until
the next record or EOF. Keep the file private and run the dashboard without
sudo. Counts are observations from input, not authenticated kernel state.
A static report does not implement a monitoring service or alert delivery.
