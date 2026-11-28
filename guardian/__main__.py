import argparse
import signal
import sys
from contextlib import nullcontext

from .agent import Guardian, report
from .controller import enforce_connect4
from .observer import observe, simulate
from .validator import validate_port, validate_probes


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Experimental eBPF Guardian")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--simulate", action="store_true")
    mode.add_argument("--observe", action="store_true")
    parser.add_argument("--probe", action="append", choices=["exec", "connect"])
    parser.add_argument("--deny-port", type=int, default=4444)
    parser.add_argument("--enforce-cgroup")
    args = parser.parse_args(argv)
    try:
        port = validate_port(args.deny_port)
        probes = validate_probes(tuple(args.probe or ["exec", "connect"]))
    except ValueError as exc:
        parser.error(str(exc))
    if args.enforce_cgroup and not args.observe:
        parser.error("--enforce-cgroup requires --observe")
    agent = Guardian(port)

    def stop(signum, frame):
        raise KeyboardInterrupt

    old_handler = signal.signal(signal.SIGTERM, stop)
    try:
        if args.simulate:
            simulate(agent.handle, probes)
        else:
            context = (enforce_connect4(args.enforce_cgroup, port)
                       if args.enforce_cgroup else nullcontext())
            with context:
                if args.enforce_cgroup:
                    report("control_attached", {"port": port, "family": "IPv4",
                                               "cgroup": args.enforce_cgroup})
                observe(agent.handle, probes)
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        print(f"guardian: {exc}", file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, old_handler)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
