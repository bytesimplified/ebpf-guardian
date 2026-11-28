from .models import ControlProposal, Event, Finding
from .validator import validate_port


class Analyzer:
    def __init__(self, deny_port: int = 4444):
        self.deny_port = validate_port(deny_port)

    def analyze(self, event: Event) -> Finding | None:
        if event.kind == "connect" and event.port == self.deny_port:
            return Finding(
                "configured-destination-port", "medium",
                f"Connection attempt matches configured port {self.deny_port}",
                event,
            )
        return None

    def propose(self, finding: Finding) -> ControlProposal | None:
        if (finding.rule == "configured-destination-port"
                and finding.event.family == 2
                and finding.event.port == self.deny_port):
            return ControlProposal("deny_connect4", self.deny_port)
        return None
