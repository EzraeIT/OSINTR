"""Use cases for correlating already persisted multi-target results."""

from __future__ import annotations

from dataclasses import dataclass
from os import PathLike
from pathlib import Path
from typing import Any, Iterable, Mapping

from ..analysis.correlation import correlation_index, find_correlations
from ..domain.correlations import CorrelationIndex
from ..ports.persistence import ResultStore


def load_all_reports(
    paths: Iterable[str | PathLike[str]], store: ResultStore
) -> dict[str, dict[str, Any]]:
    """Load the latest report for each target through the persistence port."""

    reports: dict[str, dict[str, Any]] = {}
    for raw_path in sorted((Path(path) for path in paths), key=lambda item: str(item)):
        if raw_path.name.startswith(("albero_", "correlazioni_")):
            continue
        try:
            value = store.read(raw_path)
        except (OSError, ValueError, TypeError):
            continue
        if not isinstance(value, Mapping):
            continue
        target = value.get("target") or value.get("target_normalized")
        if not target:
            target_info = value.get("target_info")
            if isinstance(target_info, Mapping):
                target = target_info.get("normalized") or target_info.get("raw")
        if not target:
            continue
        target_key = str(target)
        timestamp = str(value.get("scanned_at", ""))
        current = reports.get(target_key)
        if current is None or timestamp > str(current.get("_scanned_at", "")):
            loaded = dict(value)
            loaded["_scanned_at"] = timestamp
            loaded["_source_file"] = str(raw_path)
            reports[target_key] = loaded
    return reports


@dataclass(frozen=True)
class CorrelationWorkflow:
    """Correlate persisted results without rescanning any target."""

    min_shared: int = 2

    def run(
        self, reports: Mapping[str, Mapping[str, Any]]
    ) -> tuple[list[dict[str, Any]], CorrelationIndex]:
        correlations = find_correlations(reports, self.min_shared)
        return correlations, correlation_index(reports, self.min_shared)


def correlate_reports(
    reports: Mapping[str, Mapping[str, Any]], min_shared: int = 2
) -> list[dict[str, Any]]:
    """Convenience entry point for the JSON-compatible correlation result."""

    return find_correlations(reports, min_shared)


__all__ = ["CorrelationWorkflow", "correlate_reports", "load_all_reports"]
