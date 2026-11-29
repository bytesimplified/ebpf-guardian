"""Review one advisory control and apply it only with explicit digest approval."""
import argparse
import hashlib
import json
import signal
import sys
import time
from dataclasses import asdict, dataclass
from typing import Callable

from .advisor import unique_object
from .controller import enforce_connect4
from .generator import control_source
from .validator import validate_port

DEMO_CGROUP = "/sys/fs/cgroup/guardian-demo"
MAX_INPUT = 65536


@dataclass(frozen=True)
class ApprovedControl:
    port: int
    duration: int
    cgroup: str
    source_sha256: str

    @property
    def digest(self):
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True,
                                         separators=(",", ":")).encode()).hexdigest()


def review(plan, duration):
    if type(duration) is not int or not 1 <= duration <= 300:
        raise ValueError("duration must be 1 to 300 seconds")
    if not isinstance(plan, dict) or plan.get("type") != "advisor_plan" or plan.get("applied") is not False:
        raise ValueError("expected unapplied advisor plan")
    proposals = plan.get("proposals")
    if not isinstance(proposals, list) or len(proposals) > 2:
        raise ValueError("invalid proposal list")
    controls = []
    for item in proposals:
        if not isinstance(item, dict):
            raise ValueError("invalid proposal")
        if item.get("action") == "request_probe":
            if set(item) != {"action", "probe", "source_sha256"} or item["probe"] not in ("exec", "connect"):
                raise ValueError("invalid probe request")
            continue  # probe requests must be approved separately by the operator
        if (set(item) != {"action", "port", "scope", "source_sha256"}
                or item.get("action") != "deny_connect4"
                or item.get("scope") != "dedicated demo cgroup only"):
            raise ValueError("unsupported control")
        port = validate_port(item["port"])
        source_hash = hashlib.sha256(control_source(port).encode()).hexdigest()
        if item["source_sha256"] != source_hash:
            raise ValueError("source hash mismatch")
        controls.append(ApprovedControl(port, duration, DEMO_CGROUP, source_hash))
    if len(controls) != 1:
        raise ValueError("exactly one deny control is required")
    return controls[0]


def execute(control, digest, *, factory=enforce_connect4, wait=time.sleep, emit: Callable):
    if not isinstance(control, ApprovedControl) or control.cgroup != DEMO_CGROUP:
        raise ValueError("invalid control scope")
    validate_port(control.port)
    if type(control.duration) is not int or not 1 <= control.duration <= 300:
        raise ValueError("invalid duration")
    if hashlib.sha256(control_source(control.port).encode()).hexdigest() != control.source_sha256:
        raise ValueError("source changed")
    if digest != control.digest:
        raise ValueError("approval digest mismatch")
    emit({"type": "control_approved", "digest": digest, **asdict(control)})
    attached = False
    try:
        with factory(control.cgroup, control.port):
            attached = True
            emit({"type": "control_attached", "digest": digest})
            wait(control.duration)
    except BaseException:
        emit({"type": "control_interrupted", "digest": digest,
              "attached_during_run": attached,
              "note": "verify cgroup attachment state before retrying"})
        raise
    else:
        emit({"type": "control_detached", "digest": digest})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration", type=int, default=30)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--approve", help="digest from an earlier review")
    args = parser.parse_args(argv)
    if args.apply != bool(args.approve):
        parser.error("--apply and --approve must be supplied together")
    emit = lambda obj: print(json.dumps(obj), flush=True)
    try:
        raw = sys.stdin.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("plan too large")
        plan = json.loads(raw, object_pairs_hook=unique_object)
        control = review(plan, args.duration)
        emit({"type": "control_review", "digest": control.digest,
              **asdict(control), "applied": False})
        if args.apply:
            def stop(signum, frame):
                raise KeyboardInterrupt
            previous = signal.signal(signal.SIGTERM, stop)
            try:
                execute(control, args.approve, emit=emit)
            finally:
                signal.signal(signal.SIGTERM, previous)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"approval: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
