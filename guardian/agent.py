import json
from dataclasses import asdict

from .analyzer import Analyzer
from .models import Event


def report(kind: str, payload: dict) -> None:
    print(json.dumps({"type": kind, **payload}), flush=True)


class Guardian:
    def __init__(self, deny_port: int = 4444):
        self.analyzer = Analyzer(deny_port)

    def handle(self, event: Event) -> None:
        report("event", asdict(event))
        finding = self.analyzer.analyze(event)
        if finding is not None:
            report("finding", asdict(finding))
            proposal = self.analyzer.propose(finding)
            if proposal is not None:
                report("control_proposal", {**asdict(proposal), "applied": False})
