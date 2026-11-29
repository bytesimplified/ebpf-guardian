import unittest

from guardian.dynamic import ProbeManager, SimProbe, command


class DynamicTests(unittest.TestCase):
    def test_lifecycle(self):
        events, records = [], []
        with ProbeManager(SimProbe, events.append, lambda k, p: records.append(k)) as m:
            self.assertTrue(m.attach("connect"))
            self.assertFalse(m.attach("connect"))
            m.poll()
            self.assertTrue(command(m, "attach exec"))
            m.poll()
            self.assertEqual([e.kind for e in events], ["connect", "exec"])
            self.assertTrue(m.detach("connect"))
            self.assertFalse(m.detach("connect"))
            self.assertEqual(m.active, ("exec",))
            self.assertFalse(command(m, "quit"))
        self.assertEqual(m.active, ())
        self.assertEqual(records.count("probe_detached"), 2)

    def test_reject_invalid_probe_and_command(self):
        with ProbeManager(SimProbe, lambda e: None) as m:
            for line in ("attach shell", "exec ls", "detach ../x"):
                with self.assertRaises(ValueError):
                    command(m, line)
            self.assertEqual(m.active, ())

    def test_failed_attach_does_not_publish(self):
        def fail(*args):
            raise RuntimeError("load failed")
        with ProbeManager(fail, lambda e: None) as m:
            with self.assertRaises(RuntimeError):
                m.attach("exec")
            self.assertEqual(m.active, ())

    def test_cleanup_attempts_every_handle(self):
        closed = []
        class Handle:
            def __init__(self, name, emit):
                self.name = name
            def close(self):
                closed.append(self.name)
                if self.name == "connect":
                    raise RuntimeError("failed")
        m = ProbeManager(Handle, lambda e: None, lambda k, p: None)
        m.attach("connect")
        m.attach("exec")
        with self.assertRaises(RuntimeError):
            m.close()
        self.assertEqual(closed, ["connect", "exec"])
        self.assertEqual(m.active, ("connect",))
