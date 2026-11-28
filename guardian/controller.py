"""Explicit, scoped enforcement; no automatic attachment from findings."""
import os
from contextlib import contextmanager

from .generator import control_source
from .validator import validate_cgroup


@contextmanager
def enforce_connect4(path: str, port: int):
    from bcc import BPF, BPFAttachType

    group = validate_cgroup(path)
    source = control_source(port)
    fd = os.open(group, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        bpf = BPF(text=source)
        try:
            fn = bpf.load_func("deny_connect4", BPF.CGROUP_SOCK_ADDR)
            attach_type = BPFAttachType.CGROUP_INET4_CONNECT
            # BPF_F_ALLOW_MULTI: do not replace other attached controls.
            bpf.attach_func(fn, fd, attach_type, 2)
            try:
                yield
            finally:
                bpf.detach_func(fn, fd, attach_type)
        finally:
            bpf.cleanup()
    finally:
        os.close(fd)
