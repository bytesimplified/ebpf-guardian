import io
import json
import tempfile
import unittest
from pathlib import Path

from guardian.dashboard import Dashboard, atomic_write, consume, render


class DashboardTests(unittest.TestCase):
    def test_aggregation(self):
        d = Dashboard()
        d.ingest({"type": "event", "comm": "private"})
        d.ingest({"type": "probe_attached", "probe": "connect", "active": ["connect"]})
        d.ingest({"type": "probe_lost", "count": 9})
        d.ingest({"type": "adaptive_metrics", "windows": 4, "provider_errors": 1})
        d.ingest({"type": "advisor_plan", "rationale": "<script>private</script>",
                  "proposals": [{}]})
        s = d.snapshot()
        self.assertEqual(s["records"], 5)
        self.assertEqual(s["active_probes"], ["connect"])
        self.assertEqual(s["reported_lost_events"], 9)
        self.assertEqual(s["adaptive_metrics"]["windows"], 4)
        self.assertNotIn("private", json.dumps(s))
        self.assertNotIn("<script>", render(s))

    def test_bounded_timeline(self):
        d = Dashboard()
        for i in range(100):
            d.ingest({"type": "finding"})
        self.assertEqual(len(d.timeline), 30)
        self.assertEqual(d.counts["finding"], 100)

    def test_invalid_input(self):
        d = Dashboard()
        consume(io.StringIO('not json\n[]\n{"type":"unknown"}\n'), d)
        self.assertEqual(d.invalid, 3)
        with self.assertRaises(ValueError):
            consume(io.StringIO("x" * 16385), d)

    def test_html_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dashboard.html"
            atomic_write(path, render(Dashboard().snapshot(), refresh=True))
            content = path.read_text()
            self.assertIn("eBPF Guardian", content)
            self.assertIn('http-equiv="refresh"', content)
            self.assertEqual(list(Path(directory).iterdir()), [path])
