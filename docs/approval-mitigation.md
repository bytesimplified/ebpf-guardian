# Approval and mitigation lifecycle

The advisor is untrusted. It cannot apply its plans. The approval CLI
validates a single unapplied advisor plan, restricts the control to the existing
IPv4 connect-port template and dedicated demo cgroup, checks the source hash,
and computes a digest covering port, duration, cgroup and source hash.

Offline review (Python 3.10+, no root):

```sh
python3 -m guardian --simulate --probe connect |
  python3 -m guardian.advisor --mock --active-probe connect |
  grep '"type": "advisor_plan"' > plan.json
python3 -m guardian.approval --duration 30 < plan.json
```

On a disposable VM only, review the port, cgroup, source hash and duration.
Create an empty dedicated cgroup as described in README. To explicitly
approve that exact control, replace REVIEWED_DIGEST with the review output:

```sh
sudo /usr/bin/python3 -m guardian.approval --duration 30 --apply --approve REVIEWED_DIGEST < plan.json
```

The existing controller attaches and detaches the program within a bounded
1–300 second lease, logging approval, attachment and detachment as JSONL.
SIGINT/SIGTERM attempt cleanup; interrupted or failed cleanup is reported as
uncertain. A process crash, SIGKILL or stalled cleanup can leave the control
attached; inspect with bpftool and clean up in the VM. The lease is userspace,
not a kernel-enforced TTL. The digest binds configuration, not operator identity
or source telemetry authenticity. This is not a signed approval or replay
protection system. Do not run the advisor as root. Probe proposals are reviewed
and applied separately using the dynamic instrumentation commands.

There is no automatic application, persistence or production enforcement.
Live kernel behavior remains unverified.
