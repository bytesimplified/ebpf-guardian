import io
import json
import unittest

from guardian.adaptive import AdaptiveLoop, run
from guardian.advisor import mock_advice


EVENT = {"type": "event", "kind": "connect", "port": 4444, "family": 2}


class AdaptiveTests(unittest.TestCase):
    def make(self, **kwargs):
        output = []
        loop = AdaptiveLoop(mock_advice, output.append, active={"connect"},
                            window_size=1, **kwargs)
        return loop, output

    def test_cooldown_and_reproposal(self):
        loop, out = self.make(cooldown_windows=2)
        for _ in range(3):
            loop.consume(EVENT)
        plans = [r for r in out if r["type"] == "advisor_plan"]
        self.assertEqual([len(r["proposals"]) for r in plans], [2, 0, 2])
        self.assertEqual(loop.metrics["suppressed"], 2)
        self.assertTrue(all(not r["applied"] for r in plans))

    def test_probe_state_updates(self):
        loop, out = self.make()
        loop.consume(EVENT)
        loop.consume({"type": "probe_attached", "active": ["connect", "exec"]})
        loop.consume(EVENT)
        self.assertEqual(out[-1]["proposals"][0]["action"], "deny_connect4")
        self.assertEqual(len(out[-1]["proposals"]), 1)
        loop.consume({"type": "probe_status", "active": ["shell"]})
        self.assertEqual(loop.active, {"connect", "exec"})

    def test_rate_and_call_budget(self):
        now = [0]
        loop, out = self.make(min_interval=10, max_provider_calls=2, clock=lambda: now[0])
        loop.consume(EVENT)
        loop.consume(EVENT)
        now[0] = 11
        loop.consume(EVENT)
        now[0] = 22
        loop.consume(EVENT)
        self.assertEqual(loop.metrics["provider_calls"], 2)
        self.assertEqual(loop.metrics["skipped_windows"], 2)

    def test_failure_does_not_stop_loop(self):
        out = []
        def fail(summary):
            raise RuntimeError("secret")
        loop = AdaptiveLoop(fail, out.append, active={"connect"}, window_size=1)
        run(io.StringIO(json.dumps(EVENT) + "\n" + json.dumps(EVENT)), loop)
        self.assertEqual(loop.metrics["provider_errors"], 2)
        self.assertNotIn("secret", json.dumps(out))
        self.assertEqual(out[-1]["type"], "adaptive_metrics")

    def test_flush_partial_and_reset(self):
        out = []
        loop = AdaptiveLoop(mock_advice, out.append, active={"connect"}, window_size=3)
        loop.consume(EVENT)
        loop.consume({"type": "probe_attached", "active": ["exec", "connect"]})
        run(io.StringIO(json.dumps(EVENT)), loop)
        self.assertEqual(loop.metrics["discarded_events"], 1)
        self.assertEqual(loop.metrics["windows"], 1)
        self.assertEqual(loop.metrics["events"], 2)
