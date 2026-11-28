from pathlib import Path


def validate_port(port: int) -> int:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be an integer between 1 and 65535")
    return port


def validate_probes(probes: tuple[str, ...]) -> tuple[str, ...]:
    if not probes or any(p not in {"exec", "connect"} for p in probes):
        raise ValueError("select only exec and/or connect probes")
    return tuple(dict.fromkeys(probes))


def validate_cgroup(path: str) -> Path:
    # Deliberately restrict this experiment to one dedicated demo group.
    root = Path("/sys/fs/cgroup")
    expected = root / "guardian-demo"
    supplied = Path(path)
    if supplied != expected or supplied.resolve() != expected:
        raise ValueError("enforcement requires /sys/fs/cgroup/guardian-demo")
    if not (root / "cgroup.controllers").is_file():
        raise ValueError("cgroup v2 is required")
    if not (supplied / "cgroup.procs").is_file():
        raise ValueError("create the dedicated demo cgroup first")
    return supplied
