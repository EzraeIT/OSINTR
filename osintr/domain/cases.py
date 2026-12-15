"""Documento di caso forense come modello di dominio puro."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping

from .findings import Finding


def _mapping(value: Mapping[str, Any] | None) -> Mapping[str, Any]:
    return MappingProxyType(dict(value or {}))


def _optional_mapping(value: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    return None if value is None else _mapping(value)


@dataclass(frozen=True)
class CaseDocument:
    """Forma immutabile del caso, senza acquisizione, rete o rendering."""

    meta: Mapping[str, Any] = field(default_factory=dict)
    findings: tuple[Finding, ...] = ()
    manual_findings: tuple[Finding, ...] = ()
    wallets: tuple[Mapping[str, Any], ...] = ()
    flow: Mapping[str, Any] | None = None
    victim_tx: Mapping[str, Any] | None = None
    site: Mapping[str, Any] | None = None
    domain: Mapping[str, Any] | None = None
    entity: Mapping[str, Any] | None = None
    evidence: tuple[Mapping[str, Any], ...] = ()
    sources_used: tuple[str, ...] = ()
    source_status: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    assessment: Mapping[str, Any] | None = None
    errors: tuple[Mapping[str, Any], ...] = ()
    extra: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "meta", _mapping(self.meta))
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "manual_findings", tuple(self.manual_findings))
        object.__setattr__(
            self, "wallets", tuple(_mapping(item) for item in self.wallets)
        )
        object.__setattr__(self, "flow", _optional_mapping(self.flow))
        object.__setattr__(self, "victim_tx", _optional_mapping(self.victim_tx))
        object.__setattr__(self, "site", _optional_mapping(self.site))
        object.__setattr__(self, "domain", _optional_mapping(self.domain))
        object.__setattr__(self, "entity", _optional_mapping(self.entity))
        object.__setattr__(
            self, "evidence", tuple(_mapping(item) for item in self.evidence)
        )
        object.__setattr__(self, "sources_used", tuple(self.sources_used))
        object.__setattr__(
            self,
            "source_status",
            MappingProxyType(
                {key: _mapping(value) for key, value in self.source_status.items()}
            ),
        )
        object.__setattr__(self, "assessment", _optional_mapping(self.assessment))
        object.__setattr__(
            self, "errors", tuple(_mapping(item) for item in self.errors)
        )
        object.__setattr__(self, "extra", _mapping(self.extra))

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = dict(self.extra)
        result.update(
            {
                "findings": [finding.to_dict() for finding in self.findings],
                "manual_findings": [
                    finding.to_dict() for finding in self.manual_findings
                ],
                "wallets": [dict(wallet) for wallet in self.wallets],
                "flow": None if self.flow is None else dict(self.flow),
                "victim_tx": None if self.victim_tx is None else dict(self.victim_tx),
                "site": None if self.site is None else dict(self.site),
                "domain": None if self.domain is None else dict(self.domain),
                "entity": None if self.entity is None else dict(self.entity),
                "evidence": [dict(item) for item in self.evidence],
                "sources_used": list(self.sources_used),
                "source_status": {
                    key: dict(value) for key, value in self.source_status.items()
                },
                "meta": dict(self.meta),
                "errors": [dict(item) for item in self.errors],
            }
        )
        if self.assessment is not None:
            result["assessment"] = dict(self.assessment)
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CaseDocument":
        known = {
            "meta",
            "findings",
            "manual_findings",
            "wallets",
            "flow",
            "victim_tx",
            "site",
            "domain",
            "entity",
            "evidence",
            "sources_used",
            "source_status",
            "assessment",
            "errors",
        }
        return cls(
            meta=data.get("meta", {}),
            findings=tuple(
                Finding.from_dict(item) for item in data.get("findings", [])
            ),
            manual_findings=tuple(
                Finding.from_dict(item) for item in data.get("manual_findings", [])
            ),
            wallets=tuple(data.get("wallets", [])),
            flow=data.get("flow"),
            victim_tx=data.get("victim_tx"),
            site=data.get("site"),
            domain=data.get("domain"),
            entity=data.get("entity"),
            evidence=tuple(data.get("evidence", [])),
            sources_used=tuple(data.get("sources_used", [])),
            source_status=data.get("source_status", {}),
            assessment=data.get("assessment"),
            errors=tuple(data.get("errors", [])),
            extra={key: value for key, value in data.items() if key not in known},
        )
