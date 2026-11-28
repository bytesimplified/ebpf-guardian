"""Synthetic and BCC event sources."""
import sys
from collections.abc import Callable

from .generator import instrument_source
from .models import Event


def simulate(emit: Callable[[Event], None], probes: tuple[str, ...]) -> None:
    events = (
        Event("exec", 1001, 1000, "python3"),
        Event("connect", 1001, 1000, "python3", 443, 2),
        Event("connect", 1002, 1000, "demo-client", 4444, 2),
        Event("connect", 1002, 1000, "demo-client", 4444, 10),
    )
    for event in events:
        if event.kind in probes:
            emit(event)


def observe(emit: Callable[[Event], None], probes: tuple[str, ...]) -> None:
    from bcc import BPF

    bpf = BPF(text=instrument_source(probes))
    try:
        def received(cpu, data, size):
            raw = bpf["events"].event(data)
            kind = "exec" if raw.kind == 1 else "connect"
            emit(Event(
                kind, int(raw.pid), int(raw.uid),
                bytes(raw.comm).split(b"\0", 1)[0].decode("utf-8", "replace"),
                int(raw.port) if kind == "connect" else None,
                int(raw.family) if kind == "connect" else None,
            ))

        def lost(cpu, count):
            print(f"lost {count} events", file=sys.stderr, flush=True)

        bpf["events"].open_perf_buffer(received, lost_cb=lost)
        while True:
            bpf.perf_buffer_poll(timeout=200)
    finally:
        bpf.cleanup()
