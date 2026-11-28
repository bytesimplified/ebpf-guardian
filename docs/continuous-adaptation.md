# Continuous adaptive defense (advisory MVP)

The unprivileged adaptive loop consumes observer JSONL until EOF or Ctrl-C.
It tracks probe lifecycle records, resets partially filled windows on probe
changes, analyzes aggregate telemetry, and emits validated plans and counters.
Repeated actions are suppressed for a configurable number of windows.
The provider has a minimum call interval and a hard per-process call budget;
after exhaustion the loop continues collecting metrics but emits no new advice.

```sh
printf 'status\nattach exec\nstatus\nquit\n' |
  python3 -m guardian.dynamic --simulate |
  python3 -m guardian.adaptive --mock --active-probe connect --window-size 1
```

Optional --model uses the same opt-in API backend as guardian.advisor; never
run it with sudo. Set OPENAI_API_KEY separately. Only aggregate metadata is
transmitted. Prefer replay of protected JSONL captures for now: synchronous
provider calls can backpressure a live stream. Input is assumed to originate
from a trusted observer; JSONL does not authenticate its source. Sparse
streams flush partial windows only at EOF. The default model call interval
is 30 seconds; the default maximum call count is 100.

Probe changes remain operator-controlled through guardian.dynamic. A plan
with a deny_connect4 proposal can be selected and reviewed with
guardian.approval. Neither the continuous loop nor its provider can load
kernel code, execute shell commands or enforce a mitigation. Human feedback
is manual, not a fully autonomous closed loop. Audit metrics are cumulative
for one process and not persistent.
