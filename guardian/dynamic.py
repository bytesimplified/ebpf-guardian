"""Operator-controlled probe lifecycle; independent BCC instances per probe."""
import argparse
import json
import select
import sys
import time
from contextlib import contextmanager

from .agent import Guardian, report
from .generator import instrument_source
from .models import Event
from .validator import validate_probes, validate_port


class BCCProbe:
    def __init__(self, name, emit):
        from bcc import BPF
        self.bpf = BPF(text=instrument_source((name,)))
        try:
            def received(cpu, data, size):
                raw = self.bpf["events"].event(data)
                kind = "exec" if raw.kind == 1 else "connect"
                emit(Event(kind, int(raw.pid), int(raw.uid),
                           bytes(raw.comm).split(b"\0", 1)[0].decode("utf-8", "replace"),
                           int(raw.port) if kind == "connect" else None,
                           int(raw.family) if kind == "connect" else None))
            def lost(cpu, count):
                report("probe_lost", {"probe": name, "count": count})
            self.bpf["events"].open_perf_buffer(received, lost_cb=lost)
        except BaseException:
            self.bpf.cleanup()
            raise

    def poll(self):
        self.bpf.perf_buffer_poll(timeout=0)

    def close(self):
        self.bpf.cleanup()


class SimProbe:
    def __init__(self, name, emit):
        self.name = name
        self.emit = emit
        self.pending = True

    def poll(self):
        if self.pending:
            self.pending = False
            self.emit(Event("exec", 1001, 1000, "demo") if self.name == "exec"
                      else Event("connect", 1001, 1000, "demo", 4444, 2))

    def close(self):
        pass


class ProbeManager:
    def __init__(self, factory, emit, audit=report):
        self.factory, self.emit, self.audit = factory, emit, audit
        self.handles = {}

    @property
    def active(self):
        return tuple(sorted(self.handles))

    def attach(self, name):
        validate_probes((name,))
        if name in self.handles:
            return False
        # Do not publish state before successful attachment.
        handle = self.factory(name, self.emit)
        self.handles[name] = handle
        self.audit("probe_attached", {"probe": name, "active": self.active})
        return True

    def detach(self, name):
        validate_probes((name,))
        if name not in self.handles:
            return False
        # Retain handle on failure, allowing cleanup to be retried.
        self.handles[name].close()
        del self.handles[name]
        self.audit("probe_detached", {"probe": name, "active": self.active})
        return True

    def poll(self):
        for handle in tuple(self.handles.values()):
            handle.poll()

    def close(self):
        failures = []
        for name in self.active:
            try:
                self.detach(name)
            except Exception as exc:
                failures.append(name)
        if failures:
            raise RuntimeError("cleanup failed for: " + ", ".join(failures))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def command(manager, line):
    fields = line.strip().split()
    if fields == ["quit"]:
        return False
    if fields == ["status"]:
        manager.audit("probe_status", {"active": manager.active})
    elif len(fields) == 2 and fields[0] in ("attach", "detach"):
        getattr(manager, fields[0])(fields[1])
    else:
        raise ValueError("expected attach PROBE, detach PROBE, status, or quit")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--simulate", action="store_true")
    mode.add_argument("--observe", action="store_true")
    parser.add_argument("--probe", action="append", choices=["exec", "connect"])
    parser.add_argument("--deny-port", type=int, default=4444)
    args = parser.parse_args(argv)
    try:
        validate_port(args.deny_port)
    except ValueError as exc:
        parser.error(str(exc))
    if args.observe and not sys.stdin.isatty():
        parser.error("live probe commands require an interactive operator terminal")
    agent = Guardian(args.deny_port)
    try:
        with ProbeManager(SimProbe if args.simulate else BCCProbe, agent.handle) as manager:
            for name in args.probe or ["connect"]:
                manager.attach(name)
            # Simulation accepts scripted commands; live mode accepts only a tty.
            while True:
                manager.poll()
                if args.simulate or select.select([sys.stdin], [], [], 0.1)[0]:
                    line = sys.stdin.readline(1025)
                    if not line:
                        break
                    if len(line) > 1024:
                        raise ValueError("command too long")
                    try:
                        if not command(manager, line):
                            break
                    except ValueError as exc:
                        report("probe_error", {"reason": str(exc)})
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        print(f"dynamic: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
