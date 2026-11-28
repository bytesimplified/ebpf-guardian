from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class Event:
    kind: Literal["exec", "connect"]
    pid: int
    uid: int
    comm: str
    port: int | None = None
    family: int | None = None


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    reason: str
    event: Event


@dataclass(frozen=True)
class ControlProposal:
    action: str
    port: int
    scope: str = "dedicated cgroup (IPv4 only)"
