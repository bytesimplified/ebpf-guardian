"""Continuous, unprivileged observe/reason/propose loop over trusted JSONL."""
import argparse
import json
import os
import sys
import time

from .advisor import (MAX_LINE, PROBES, Window, mock_advice, openai_advice,
                      render_plan, unique_object, validate_advice)
from .validator import validate_port


class AdaptiveLoop:
    def __init__(self, provider, emit, *, active, deny_port=4444,
                 window_size=32, cooldown_windows=5, min_interval=0,
                 max_provider_calls=100, clock=time.monotonic):
        validate_port(deny_port)
        if not active or not set(active) <= PROBES:
            raise ValueError("invalid initial probes")
        if not 1 <= window_size <= 1000 or not 1 <= cooldown_windows <= 1000:
            raise ValueError("invalid window size or cooldown")
        if not 0 <= min_interval <= 3600 or not 1 <= max_provider_calls <= 10000:
            raise ValueError("invalid provider budget")
        self.provider, self.emit, self.clock = provider, emit, clock
        self.active, self.port = set(active), deny_port
        self.window_size, self.cooldown = window_size, cooldown_windows
        self.min_interval, self.max_calls = min_interval, max_provider_calls
        self.window, self.index, self.calls = Window(), 0, 0
        self.last_call = None
        self.last_proposed = {}
        self.metrics = {"events": 0, "windows": 0, "provider_calls": 0,
                        "provider_errors": 0, "suppressed": 0, "proposals": 0,
                        "skipped_windows": 0, "probe_changes": 0,
                        "discarded_events": 0, "invalid_records": 0}

    def consume(self, record):
        if not isinstance(record, dict):
            self.metrics["invalid_records"] += 1
            return
        if record.get("type") in ("probe_attached", "probe_detached", "probe_status"):
            active = record.get("active")
            if (not isinstance(active, list) or len(active) > len(PROBES)
                    or any(not isinstance(p, str) or p not in PROBES for p in active)
                    or len(set(active)) != len(active)):
                self.metrics["invalid_records"] += 1
                return
            new = set(active)
            if new != self.active:
                # A window must not mix observations from different probe sets.
                self.metrics["discarded_events"] += self.window.events
                self.window = Window()
                self.active = new
                self.metrics["probe_changes"] += 1
                self.last_proposed.clear()
                self.emit({"type": "adaptive_probe_state", "active": sorted(new)})
            return
        if self.window.add(record, self.port, self.active):
            self.metrics["events"] += 1
            if self.window.events >= self.window_size:
                self.flush()

    def flush(self):
        if not self.window.events:
            return
        summary = self.window.summary(self.port, self.active)
        self.window = Window()
        self.index += 1
        self.metrics["windows"] += 1
        self.emit({"type": "advisor_summary", "window": self.index, **summary})
        now = self.clock()
        if (self.calls >= self.max_calls or
                (self.last_call is not None and now - self.last_call < self.min_interval)):
            self.metrics["skipped_windows"] += 1
            self.emit({"type": "adaptive_skip", "window": self.index,
                       "reason": "provider_budget_or_interval"})
            return
        self.calls += 1
        self.metrics["provider_calls"] += 1
        self.last_call = now
        try:
            advice = validate_advice(self.provider(summary), summary)
            plan = render_plan(advice, summary)
        except Exception:
            self.metrics["provider_errors"] += 1
            self.emit({"type": "advisor_error", "window": self.index,
                       "reason": "provider_or_validation_failure", "applied": False})
            return
        fresh = []
        for proposal in plan["proposals"]:
            key = (proposal["action"], proposal.get("probe"), proposal.get("port"))
            previous = self.last_proposed.get(key)
            if previous is not None and self.index - previous < self.cooldown:
                self.metrics["suppressed"] += 1
                continue
            self.last_proposed[key] = self.index
            fresh.append(proposal)
        plan["proposals"] = fresh
        plan["window"] = self.index
        self.metrics["proposals"] += len(fresh)
        self.emit(plan)

    def snapshot(self):
        return {"type": "adaptive_metrics", **self.metrics,
                "active": sorted(self.active)}


def run(stream, loop):
    try:
        while True:
            line = stream.readline(MAX_LINE + 1)
            if not line:
                loop.flush()
                return
            if len(line) > MAX_LINE:
                raise ValueError("input line too large")
            try:
                record = json.loads(line, object_pairs_hook=unique_object)
            except (ValueError, RecursionError):
                loop.metrics["invalid_records"] += 1
                continue
            loop.consume(record)
            if loop.metrics["windows"] and loop.window.events == 0:
                # Emit periodic snapshots only when a window has completed.
                if loop.metrics["windows"] != getattr(loop, "_reported", 0):
                    loop.emit(loop.snapshot())
                    loop._reported = loop.metrics["windows"]
    finally:
        loop.emit(loop.snapshot())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument("--mock", action="store_true")
    backend.add_argument("--model")
    parser.add_argument("--active-probe", action="append", choices=sorted(PROBES))
    parser.add_argument("--deny-port", type=int, default=4444)
    parser.add_argument("--window-size", type=int, default=32)
    parser.add_argument("--cooldown-windows", type=int, default=5)
    parser.add_argument("--min-interval", type=float)
    parser.add_argument("--max-provider-calls", type=int, default=100)
    args = parser.parse_args(argv)
    if args.model:
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            parser.error("OPENAI_API_KEY must be set")
        provider = lambda summary: openai_advice(summary, args.model, key)
    else:
        provider = mock_advice
    interval = args.min_interval if args.min_interval is not None else (30 if args.model else 0)
    try:
        loop = AdaptiveLoop(provider, lambda o: print(json.dumps(o), flush=True),
                            active=set(args.active_probe or PROBES),
                            deny_port=args.deny_port, window_size=args.window_size,
                            cooldown_windows=args.cooldown_windows,
                            min_interval=interval, max_provider_calls=args.max_provider_calls)
        run(sys.stdin, loop)
    except KeyboardInterrupt:
        return 130
    except ValueError as exc:
        print(f"adaptive: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
