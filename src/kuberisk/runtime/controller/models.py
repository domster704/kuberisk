from dataclasses import dataclass, field
from typing import Any

Json = dict[str, Any]


@dataclass(slots=True)
class SourceBatch:
    """Partial result of reading one telemetry source."""

    records: list[tuple[str, Json]] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    audit_agents: dict[str, tuple[bool, str]] = field(default_factory=dict)
    loss_markers: list[tuple[str, int]] = field(default_factory=list)
    healthy: bool = False

    @property
    def detail(self) -> str:
        return "; ".join(self.issues[:8]) if self.issues else "ok"
