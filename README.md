# eBPF Guardian

A Python prototype of an adaptive Linux runtime security agent: observe kernel events, evaluate policy, propose targeted controls, and optionally enforce an explicitly approved mitigation.

## Architecture

```mermaid
flowchart LR
    K[Linux kernel] --> O[Generated eBPF probes]
    O --> A[Python guardian / policy analyzer]
    A --> G[Validated control generator]
    G --> C[Audit or approved cgroup control]
    C --> K
```

## Quick start (no root, no dependencies)

Python 3.10+.

```sh
python3 -m guardian --simulate
python3 -m unittest discover -s tests -v
```

The simulation emits synthetic process execution and connection attempts, including a connection to policy port 4444. JSON lines include events, findings and dry-run control proposals. Port 4444 is an example policy, not inherently malicious.

## Live observation (Ubuntu/Debian Linux)

Use a disposable Linux VM with BPF, syscall tracepoints and suitable kernel headers enabled. Install the distribution's BCC Python bindings (not the unrelated PyPI bcc package):

```sh
sudo apt-get update
sudo apt-get install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
sudo /usr/bin/python3 -m guardian --observe
```

Run from the repository root. Select probes with `--probe exec` or `--probe connect` (repeatable; default both). The exec probe reports execve attempts, not successful executions; connect observes IPv4/IPv6 destination ports, not successful connections. Neither collects command arguments, addresses or packet payloads. Tracepoints are host-wide. Lost events are reported to stderr. Ctrl-C detaches probes.

## Optional enforcement experiment

Only on a disposable VM with cgroup v2, BCC cgroup socket-address support, and appropriate privileges. Create a dedicated, otherwise unused cgroup named guardian-demo; do not move production services into it.

```sh
sudo mkdir /sys/fs/cgroup/guardian-demo
sudo /usr/bin/python3 -m guardian --observe --enforce-cgroup /sys/fs/cgroup/guardian-demo
```

This explicitly installs a generated IPv4 connect-port deny control in that cgroup for the configured `--deny-port` (default 4444), before observing. It applies to processes in the cgroup and descendants, not the whole host. It is not triggered automatically by a finding. IPv6 and unconnected UDP sends are not blocked. In a separate terminal, a disposable test process can be moved into the cgroup to attempt a connection:

```sh
sudo sh -c 'echo $$ > /sys/fs/cgroup/guardian-demo/cgroup.procs; exec python3 -c "import socket; socket.create_connection((\"127.0.0.1\",4444), timeout=2)"'
```

Expect a permission error while the control is attached; compare with a local listener before enabling enforcement. Ctrl-C in the guardian detaches its control; then remove the empty cgroup using `sudo rmdir /sys/fs/cgroup/guardian-demo`. Abrupt termination (SIGKILL, crash) can leave the cgroup attachment active; inspect with `sudo bpftool cgroup show /sys/fs/cgroup/guardian-demo` and clean up in the disposable VM if needed. No programs are pinned by this prototype.

## Policy

```sh
python3 -m guardian --simulate --deny-port 4444
```

The analyzer produces a finding for a configured destination port. This is a deterministic baseline, not AI-based threat detection. The generator accepts only an enumerated probe and a validated integer port, never free-form C. The kernel verifier additionally validates loaded BPF instructions; verification does not establish policy correctness.

## Status and limitations

Experimental MVP. Python simulation and unit tests require no kernel access. Live BCC and cgroup enforcement require Linux integration testing before relying on them. No autonomous enforcement, persistence, network payload capture, general syscall blocking, or production hardening is implemented. Do not use as a production security boundary.

Next: live Linux integration tests, richer policy context, IPv6 enforcement, authenticated audit sources, nonblocking telemetry delivery and production hardening.

References: [BCC Python developer tutorial](https://github.com/iovisor/bcc/blob/master/docs/tutorial_bcc_python_developer.md), [cgroup socket address hooks](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK_ADDR/).

## LLM-assisted advisor (experimental)

The advisor is a separate unprivileged process. It consumes Guardian JSONL,
aggregates only counts and configured policy metadata, and emits validated
plans. It cannot attach probes, enforce policy, or execute generated code.
No model is called unless `--model` is explicitly selected.

### Offline demonstration (no API key)

```sh
python3 -m guardian --simulate --probe connect | python3 -m guardian.advisor --mock --active-probe connect
```

This produces an aggregate summary and a mock advisory plan requesting the
missing exec probe and proposing an IPv4 policy control if evidence exists.
Templates are rendered locally and identified by SHA-256. Proposals are never
applied automatically. Mock mode is deterministic, not an actual LLM.

### OpenAI-backed analysis (optional)

Set OPENAI_API_KEY in your unprivileged shell and select a model available to
your API account that supports Chat Completions JSON mode and
max_completion_tokens. API access and charges are separate from ChatGPT.
For example, set OPENAI_MODEL to a compatible model ID, then:

```sh
python3 -m guardian --simulate --probe connect | python3 -m guardian.advisor --model "$OPENAI_MODEL" --active-probe connect
```

With explicit model opt-in, aggregate event counts, IPv4/IPv6 policy match
counts, the configured destination port, and active probe names are sent to
OpenAI. Raw process names, IDs, addresses and payloads are not forwarded.
Output rationale is untrusted advisory text; never treat it as a command.
No automatic retries; malformed responses and provider errors result in
an audit error record, without disclosing API credentials or response bodies.

Live observation is possible by piping the observer's stdout to the
unprivileged advisor. Do not run the advisor with sudo or pass API keys
to the privileged observer. Specify the same --active-probe set and
--deny-port as the observer. The advisor processes fixed event-count windows
(default 32 events, at most 5 windows) and flushes a partial window on EOF.
Sparse live streams may take time to fill a window; there is no wall-clock
flush yet. A slow provider can backpressure a live pipe and cause lost
events; for this prototype, prefer replaying a protected JSONL capture.
No live API or kernel integration testing is claimed.

To accept a probe suggestion, review it and restart the observer with the
additional explicit --probe option. To apply a control, use the existing
dedicated demo cgroup procedure. The deterministic Guardian remains unchanged.

## Roadmap prototype modules

- [Dynamic instrumentation](docs/dynamic-instrumentation.md) — independent
  runtime probe handles and operator commands.
- [Approval and mitigation](docs/approval-mitigation.md) — explicit digest
  approval and timed demo-cgroup mitigation.
- [Continuous adaptation](docs/continuous-adaptation.md) — long-running
  unprivileged advisory loop, deduplication and provider budgets.
- [Observability dashboard](docs/observability-dashboard.md) — local HTML
  snapshot and audit counters.

Integrated offline demo:

```sh
printf 'status\nattach exec\nstatus\nquit\n' |
  python3 -m guardian.dynamic --simulate |
  python3 -m guardian.adaptive --mock --active-probe connect --window-size 1 |
  python3 -m guardian.dashboard --html dashboard.html
python3 -m unittest discover -s tests -v
```

Open dashboard.html locally. All components are experimental; the closed
loop is human-supervised and does not autonomously enforce model advice.
