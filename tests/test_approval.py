import hashlib
import unittest
from contextlib import contextmanager

from guardian.approval import DEMO_CGROUP, execute, review
from guardian.generator import control_source


def plan():
    return {"type": "advisor_plan", "applied": False, "proposals": [{
        "action": "deny_connect4", "port": 4444,
        "scope": "dedicated demo cgroup only",
        "source_sha256": hashlib.sha256(control_source(4444).encode()).hexdigest(),
    }]}


class ApprovalTests(unittest.TestCase):
    def test_digest_binds_duration(self):
        self.assertNotEqual(review(plan(), 30).digest, review(plan(), 31).digest)
        self.assertEqual(review(plan(), 30).cgroup, DEMO_CGROUP)

    def test_reject_tampering(self):
        for key, value in (("port", 443), ("scope", "host"), ("source_sha256", "x")):
            p = plan()
            p["proposals"][0][key] = value
            with self.assertRaises(ValueError):
                review(p, 30)
        for duration in (0, 301, True):
            with self.assertRaises(ValueError):
                review(plan(), duration)

    def test_approval_and_cleanup(self):
        calls, audit = [], []
        @contextmanager
        def factory(path, port):
            calls.append(("attach", path, port))
            try:
                yield
            finally:
                calls.append(("detach",))
        c = review(plan(), 5)
        with self.assertRaises(ValueError):
            execute(c, "wrong", factory=factory, wait=lambda n: None, emit=audit.append)
        self.assertEqual(calls, [])
        execute(c, c.digest, factory=factory, wait=lambda n: calls.append(("wait", n)),
                emit=audit.append)
        self.assertEqual(calls, [("attach", DEMO_CGROUP, 4444), ("wait", 5), ("detach",)])
        self.assertEqual(audit[-1]["type"], "control_detached")

    def test_interruption_rolls_back(self):
        closed, audit = [], []
        @contextmanager
        def factory(*args):
            try:
                yield
            finally:
                closed.append(True)
        def interrupt(n):
            raise KeyboardInterrupt
        c = review(plan(), 5)
        with self.assertRaises(KeyboardInterrupt):
            execute(c, c.digest, factory=factory, wait=interrupt, emit=audit.append)
        self.assertEqual(closed, [True])
        self.assertEqual(audit[-1]["type"], "control_interrupted")
