"""Contratti immutabili per risultati di scansione e stato delle fonti."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping


SCHEMA_VERSION = "1.0"
_META_KEYS = {
    "target",
    "type",
    "scanned_at",
    "schema_version",
    "target_info",
    "target_raw",
    "target_normalized",
    "classification_reason",
    "findings",
    "errors",
    "source_status",
}


@dataclass(frozen=True)
class SourceStatus:
    """Stato normalizzato di una fonte senza confondere errore e assenza."""

    status: str
    error: str | None = None
    reason: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))

    def to_dict(self) -> dict[str, Any]:
        data = dict(self.metadata)
        data["status"] = self.status
        if self.error is not None:
            data["error"] = self.error
        if self.reason is not None:
            data["reason"] = self.reason
        return data


@dataclass(frozen=True)
class ResultTarget:
    raw: str
    normalized: str
    target_class: str

    def to_dict(self) -> dict[str, str]:
        return {
            "raw": self.raw,
            "normalized": self.normalized,
            "class": self.target_class,
        }


@dataclass(frozen=True)
class ScanResult:
    """Vista tipizzata del risultato, mantenendo intatto il payload legacy."""

    target: ResultTarget
    findings: tuple[Mapping[str, Any], ...] = ()
    errors: tuple[Mapping[str, Any], ...] = ()
    source_status: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    legacy: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "findings", tuple(dict(item) for item in self.findings)
        )
        object.__setattr__(self, "errors", tuple(dict(item) for item in self.errors))
        object.__setattr__(
            self, "source_status", MappingProxyType(dict(self.source_status))
        )
        object.__setattr__(self, "legacy", MappingProxyType(dict(self.legacy)))

    def to_dict(self) -> dict[str, Any]:
        return build_result(
            self.legacy,
            raw=self.target.raw,
            normalized=self.target.normalized,
            target_class=self.target.target_class,
        )


def _source_status(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {"status": "ok"}
    if value.get("error"):
        return {"status": "error", "error": str(value["error"])}
    if value.get("skipped"):
        return {"status": "skipped", "reason": str(value["skipped"])}
    return {"status": "ok"}


def _contract_errors(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    errors = data.get("errors")
    if isinstance(errors, list):
        return [error for error in errors if isinstance(error, dict)]
    return [
        {"source": source, "message": str(value["error"])}
        for source, value in data.items()
        if source not in _META_KEYS and isinstance(value, dict) and value.get("error")
    ]


def build_result(
    data: Mapping[str, Any],
    *,
    raw: str | None = None,
    normalized: str | None = None,
    target_class: str | None = None,
) -> dict[str, Any]:
    """Aggiunge l'envelope T04 senza rimuovere o riscrivere chiavi legacy."""
    result = dict(data)
    normalized = normalized or str(
        result.get("target_normalized") or result.get("target") or ""
    )
    raw = raw or str(result.get("target_raw") or normalized)
    target_class = target_class or str(result.get("type") or "unknown")
    result.setdefault("schema_version", SCHEMA_VERSION)
    result.setdefault("target_raw", raw)
    result.setdefault("target_normalized", normalized)
    result.setdefault(
        "target_info", {"raw": raw, "normalized": normalized, "class": target_class}
    )
    if not isinstance(result.get("findings"), list):
        result["findings"] = []
    result.setdefault("errors", _contract_errors(result))
    result.setdefault(
        "source_status",
        {
            key: _source_status(value)
            for key, value in result.items()
            if key not in _META_KEYS and isinstance(value, dict)
        },
    )
    return result


def result_from_dict(data: Mapping[str, Any]) -> ScanResult:
    result = build_result(data)
    target = ResultTarget(
        raw=str(result["target_raw"]),
        normalized=str(result["target_normalized"]),
        target_class=str(result.get("type", "unknown")),
    )
    return ScanResult(
        target=target,
        findings=tuple(result["findings"]),
        errors=tuple(result["errors"]),
        source_status=dict(result["source_status"]),
        legacy=result,
    )
