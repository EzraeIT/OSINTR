"""Correlazioni tipizzate tra target e identificatori osservati."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping


@dataclass(frozen=True)
class Correlation:
    """Un collegamento tra almeno due target, con affidabilità esplicita."""

    type: str
    value: str
    targets: tuple[str, ...]
    strength: str = "strong"
    roles: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "targets", tuple(self.targets))
        object.__setattr__(self, "roles", tuple(self.roles))
        object.__setattr__(self, "sources", tuple(self.sources))
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "type": self.type,
            "value": self.value,
            "targets": list(self.targets),
            "strength": self.strength,
        }
        if self.roles:
            data["roles"] = list(self.roles)
        if self.sources:
            data["sources"] = list(self.sources)
        if self.metadata:
            data["metadata"] = dict(self.metadata)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Correlation":
        return cls(
            type=str(data["type"]),
            value=str(data["value"]),
            targets=tuple(str(item) for item in data.get("targets", [])),
            strength=str(data.get("strength", "strong")),
            roles=tuple(str(item) for item in data.get("roles", [])),
            sources=tuple(str(item) for item in data.get("sources", [])),
            metadata=data.get("metadata", {}) or {},
        )


@dataclass(frozen=True)
class CorrelationIndex:
    """Indice immutabile di correlazioni per identificatore."""

    correlations: tuple[Correlation, ...] = ()
    by_target: Mapping[str, tuple[Correlation, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        items = tuple(self.correlations)
        grouped: dict[str, tuple[Correlation, ...]]
        if self.by_target:
            grouped = {key: tuple(value) for key, value in self.by_target.items()}
        else:
            grouped = {}
            for correlation in items:
                for target in correlation.targets:
                    grouped[target] = grouped.get(target, ()) + (correlation,)
        object.__setattr__(self, "correlations", items)
        object.__setattr__(self, "by_target", MappingProxyType(grouped))

    def for_target(self, target: str) -> tuple[Correlation, ...]:
        return self.by_target.get(target, ())

    def to_list(self) -> list[dict[str, Any]]:
        return [correlation.to_dict() for correlation in self.correlations]

    @classmethod
    def from_dicts(cls, data: list[Mapping[str, Any]]) -> "CorrelationIndex":
        return cls(tuple(Correlation.from_dict(item) for item in data))
