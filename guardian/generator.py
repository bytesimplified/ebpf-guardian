"""Render fixed, reviewed templates; never interpolate arbitrary source."""
from pathlib import Path

from .validator import validate_port, validate_probes

ROOT = Path(__file__).resolve().parent.parent / "ebpf"


def instrument_source(probes: tuple[str, ...]) -> str:
    selected = validate_probes(probes)
    parts = [(ROOT / "instruments" / "common.c").read_text()]
    parts.extend((ROOT / "instruments" / (p + ".c")).read_text() for p in selected)
    return "\n".join(parts)


def control_source(port: int) -> str:
    port = validate_port(port)
    return (ROOT / "controls" / "deny_connect4.c").read_text().replace(
        "GUARDIAN_DENY_PORT", str(port)
    )
