import contextlib
import io
import json
import unittest

from guardian.__main__ import main
from guardian.analyzer import Analyzer
from guardian.generator import control_source, instrument_source
from guardian.models import Event
from guardian.validator import validate_port, validate_probes, validate_cgroup


class GuardianTests(unittest.TestCase):
    def test_policy_matches_only_configured_connect_port(self):
        analyzer = Analyzer(4444)
        self.assertIsNone(analyzer.analyze(Event("exec", 1, 0, "demo")))
        self.assertIsNone(analyzer.analyze(Event("connect", 1, 0, "demo", 443, 2)))
        finding = analyzer.analyze(Event("connect", 1, 0, "demo", 4444, 2))
        self.assertIsNotNone(finding)
        self.assertEqual(analyzer.propose(finding).port, 4444)

    def test_ipv6_finding_has_no_ipv4_control_proposal(self):
        analyzer = Analyzer()
        finding = analyzer.analyze(Event("connect", 1, 0, "demo", 4444, 10))
        self.assertIsNotNone(finding)
        self.assertIsNone(analyzer.propose(finding))

    def test_validation(self):
        for bad in (0, -1, 65536, True, "4444"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_port(bad)
        with self.assertRaises(ValueError):
            validate_probes(("arbitrary",))
        with self.assertRaises(ValueError):
            validate_cgroup("/sys/fs/cgroup")
        self.assertEqual(validate_probes(("exec", "exec")), ("exec",))

    def test_template_generation(self):
        source = instrument_source(("exec",))
        self.assertIn("sys_enter_execve", source)
        self.assertNotIn("sys_enter_connect", source)
        self.assertIn("bpf_htons(4444)", control_source(4444))
        self.assertNotIn("GUARDIAN_DENY_PORT", control_source(4444))

    def test_simulation(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["--simulate"]), 0)
        records = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(sum(r["type"] == "event" for r in records), 4)
        self.assertEqual(sum(r["type"] == "finding" for r in records), 2)
        proposals = [r for r in records if r["type"] == "control_proposal"]
        self.assertEqual(len(proposals), 1)
        self.assertFalse(proposals[0]["applied"])

    def test_enforcement_not_allowed_in_simulation(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["--simulate", "--enforce-cgroup", "/sys/fs/cgroup/guardian-demo"])


if __name__ == "__main__":
    unittest.main()
