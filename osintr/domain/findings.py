"""Finding di dominio, indipendenti da renderer e fonti concrete."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class Finding:
    """Evidenza o limite analitico con forma serializzabile stabile."""

    code: str
    severity: str
    confidence: str
    kind: str
    area: str
    basis: str = ""
    params: Mapping[str, Any] = field(default_factory=dict)
    title: str = ""
    detail: str = ""
    id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "params", MappingProxyType(dict(self.params)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "confidence": self.confidence,
            "kind": self.kind,
            "area": self.area,
            "basis": self.basis,
            "params": dict(self.params),
            "title": self.title,
            "detail": self.detail,
            "id": self.id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Finding":
        return cls(
            code=str(data["code"]),
            severity=str(data["severity"]),
            confidence=str(data["confidence"]),
            kind=str(data["kind"]),
            area=str(data.get("area", "manual")),
            basis=str(data.get("basis", "")),
            params=data.get("params", {}) or {},
            title=str(data.get("title", "")),
            detail=str(data.get("detail", "")),
            id=str(data.get("id", "")),
        )


SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_W = {"critical": 5, "high": 3, "medium": 2, "low": 1, "info": 0}
CONF_W = {"high": 1.0, "medium-high": 0.8, "medium": 0.6, "low": 0.3}
KINDS = ("fact", "interpretation", "limit")


def assess(findings: Iterable[Finding]) -> tuple[str, float]:
    """Overall level (critical|high|medium|low) and score.

    ``limit`` findings do not count.  It is a heuristic synthesis: the final
    decision belongs to the analyst.
    """

    scored = [f for f in findings if f.kind != "limit"]
    score = sum(
        SEV_W.get(f.severity, 0) * CONF_W.get(f.confidence, 0.3) for f in scored
    )
    strong_crit = sum(
        1
        for f in scored
        if f.severity == "critical" and CONF_W.get(f.confidence, 0.3) >= 0.8
    )
    if strong_crit >= 2 or score >= 12:
        level = "critical"
    elif strong_crit >= 1 or score >= 7:
        level = "high"
    elif score >= 3:
        level = "medium"
    else:
        level = "low"
    return level, round(score, 1)
