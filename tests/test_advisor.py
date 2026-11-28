import io
import json
import unittest
from unittest.mock import patch

from guardian.advisor import Window, mock_advice, run, validate_advice, openai_advice


def event(port=4444, family=2):
    return {"type": "event", "kind": "connect", "port": port, "family": family,
            "pid": 123, "uid": 0, "comm": "DO NOT SEND THIS"}


class AdvisorTests(unittest.TestCase):
    def test_mock_plan_and_privacy(self):
        seen, output = [], []
        def provider(summary):
            seen.append(summary)
            return mock_advice(summary)
        data = "\n".join(map(json.dumps, [event(), event(443), {"type": "finding"}]))
        run(io.StringIO(data), provider, active={"connect"}, emit=output.append)
        self.assertEqual(seen[0]["events"], 2)
        self.assertNotIn("DO NOT SEND", json.dumps(seen))
        self.assertNotIn("pid", seen[0])
        self.assertEqual([p["action"] for p in output[-1]["proposals"]],
                         ["request_probe", "deny_connect4"])
        self.assertFalse(output[-1]["applied"])
        self.assertEqual(len(output[-1]["proposals"][0]["source_sha256"]), 64)

    def test_ipv6_does_not_authorize_ipv4_control(self):
        window = Window()
        window.add(event(family=10), 4444, {"connect"})
        summary = window.summary(4444, {"connect"})
        advice = json.loads(mock_advice(summary))
        self.assertFalse(advice["propose_deny"])
        advice["propose_deny"] = True
        with self.assertRaises(ValueError):
            validate_advice(json.dumps(advice), summary)

    def test_reject_untrusted_actions(self):
        summary = Window().summary(4444, {"connect"})
        valid = json.loads(mock_advice(summary))
        for changed in ({"request_probe": "shell"}, {"request_probe": "connect"},
                        {"propose_deny": "true"}, {"code": "arbitrary"},
                        {"assessment": "critical"}, {"rationale": "x" * 501}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                validate_advice(json.dumps({**valid, **changed}), summary)
        with self.assertRaises(ValueError):
            validate_advice('{"assessment":"normal","assessment":"review"}', summary)

    def test_budget_and_provider_failure(self):
        output = []
        def fail(summary):
            raise RuntimeError("private API credential")
        data = "\n".join(json.dumps(event()) for _ in range(8))
        run(io.StringIO(data), fail, active={"connect"}, window_size=2,
            max_windows=2, emit=output.append)
        self.assertEqual(len(output), 4)
        self.assertEqual(output[-1]["type"], "advisor_error")
        self.assertNotIn("credential", json.dumps(output))
        self.assertFalse(output[-1]["applied"])

    def test_bad_records_and_oversized_line(self):
        output = []
        data = "\n".join(["bad json", "[]", json.dumps(event(port=True)),
                           json.dumps(event(family=99)), json.dumps(event())])
        run(io.StringIO(data), mock_advice, active={"connect"}, emit=output.append)
        self.assertEqual(output[0]["events"], 1)
        with self.assertRaises(ValueError):
            run(io.StringIO("x" * 16385), mock_advice, active={"connect"},
                emit=output.append)

    def test_provider_request_without_network(self):
        response = {"choices": [{"finish_reason": "stop",
                                 "message": {"content": "{}"}}]}
        with patch("guardian.advisor.urllib.request.build_opener") as build:
            opener = build.return_value
            opener.open.return_value.__enter__.return_value.read.return_value = (
                json.dumps(response).encode())
            self.assertEqual(openai_advice({"events": 1}, "test-model", "test-key"), "{}")
            req = opener.open.call_args.args[0]
            self.assertEqual(req.full_url, "https://api.openai.com/v1/chat/completions")
            self.assertEqual(json.loads(req.data)["response_format"]["type"], "json_object")


if __name__ == "__main__":
    unittest.main()
