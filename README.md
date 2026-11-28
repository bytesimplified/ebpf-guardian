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

Experimental MVP. Python simulation and unit tests require no kernel access. Live BCC and cgroup enforcement require Linux integration testing before relying on them. No LLM integration, persistence, automatic enforcement, network payload capture, general syscall blocking, or production hardening is implemented. Do not use as a production security boundary.

Next: structured LLM proposals (no direct code loading), richer policy context, bounded event processing and metrics, IPv6 enforcement, integration tests in an isolated VM, and approval/rollback workflows.

References: [BCC Python developer tutorial](https://github.com/iovisor/bcc/blob/master/docs/tutorial_bcc_python_developer.md), [cgroup socket address hooks](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK_ADDR/).
