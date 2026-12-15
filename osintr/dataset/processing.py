"""Elaborazione di dataset strutturati: schema, dedup, merge, export, lineage.

Funzioni pure, solo libreria standard, nessun I/O. ``ValueError`` su
input non validi. Ogni trasformazione conserva la provenienza
(``_source``) quando presente e la lineage registra le operazioni.
"""

from __future__ import annotations

import csv
import io
import json
import math
import statistics
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence
from xml.sax.saxutils import escape as xml_escape

__all__ = [
    "DataLineage",
    "attribute_sources",
    "dataset_statistics",
    "deduplicate_dataset",
    "detect_anomalies",
    "export_dataset_csv",
    "export_dataset_json",
    "export_dataset_xml",
    "merge_datasets",
    "resolve_conflicts",
    "transform_dataset",
    "validate_schema",
]

Record = dict[str, Any]
_TYPES: dict[str, type] = {"str": str, "int": int, "float": float, "bool": bool, "list": list, "dict": dict}


def _require_records(records: Any, nome: str = "records") -> list[Record]:
    if not isinstance(records, (list, tuple)) or not records:
        raise ValueError(f"{nome} deve essere una lista non vuota di record")
    out: list[Record] = []
    for record in records:
        if not isinstance(record, Mapping):
            raise ValueError("ogni record deve essere un mapping")
        out.append(dict(record))
    return out


def validate_schema(records: Sequence[Mapping[str, Any]], schema: Mapping[str, Any]) -> dict[str, Any]:
    """Valida record contro uno schema ``{campo: tipo_o_dict}``.

    Tipo: stringa tra ``str/int/float/bool/list/dict`` oppure dict con
    ``type`` e ``required`` (bool). Restituisce errori per record.
    """
    records = _require_records(records)
    if not isinstance(schema, Mapping) or not schema:
        raise ValueError("schema deve essere un mapping non vuoto")
    errors: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        for field_name, spec in schema.items():
            required = spec.get("required", False) if isinstance(spec, Mapping) else False
            type_name = spec.get("type") if isinstance(spec, Mapping) else spec
            if type_name not in _TYPES:
                raise ValueError(f"tipo non supportato nello schema: {type_name!r}")
            if field_name not in record or record[field_name] is None:
                if required:
                    errors.append({"record": index, "field": field_name, "error": "campo obbligatorio mancante"})
                continue
            expected = _TYPES[type_name]  # type: ignore[index]
            value = record[field_name]
            if type_name == "float" and isinstance(value, (int, float)) and not isinstance(value, bool):
                continue
            if type_name == "int" and isinstance(value, bool):
                errors.append({"record": index, "field": field_name, "error": "bool non e' int"})
            elif not isinstance(value, expected):
                errors.append({"record": index, "field": field_name,
                               "error": f"atteso {type_name}, trovato {type(value).__name__}"})
    return {"valid": not errors, "errors": errors, "record_count": len(records)}


def deduplicate_dataset(records: Sequence[Mapping[str, Any]], keys: Sequence[str]) -> list[Record]:
    """Rimuove duplicati per chiave (tiene la prima occorrenza)."""
    records = _require_records(records)
    if not keys:
        raise ValueError("keys non puo' essere vuoto")
    seen: set[tuple[Any, ...]] = set()
    out: list[Record] = []
    for record in records:
        key = tuple(record.get(k) for k in keys)
        if any(k not in record for k in keys):
            raise ValueError(f"chiave mancante in un record: {keys}")
        if key not in seen:
            seen.add(key)
            out.append(record)
    return out


def transform_dataset(
    records: Sequence[Mapping[str, Any]],
    rename: Mapping[str, str] | None = None,
    transforms: Mapping[str, Callable[[Any], Any]] | None = None,
    drop: Sequence[str] | None = None,
) -> list[Record]:
    """Rinomina campi, applica trasformazioni per campo, elimina campi."""
    records = _require_records(records)
    rename = dict(rename or {})
    transforms = dict(transforms or {})
    drop = set(drop or [])
    out: list[Record] = []
    for record in records:
        new: Record = {}
        for key, value in record.items():
            if key in drop:
                continue
            new_key = rename.get(key, key)
            if new_key in transforms:
                try:
                    value = transforms[new_key](value)
                except Exception as exc:
                    raise ValueError(f"trasformazione fallita per {new_key!r}: {exc}") from None
            new[new_key] = value
        out.append(new)
    return out


def merge_datasets(
    left: Sequence[Mapping[str, Any]], right: Sequence[Mapping[str, Any]],
    key: str, strategy: str = "left",
) -> list[Record]:
    """Unisce due dataset per chiave. Strategie: ``left`` (vince sinistra),
    ``right`` (vince destra), ``keep_both`` (record separati con suffisso)."""
    left_r, right_r = _require_records(left, "left"), _require_records(right, "right")
    if not key:
        raise ValueError("key non puo' essere vuota")
    if strategy not in ("left", "right", "keep_both"):
        raise ValueError(f"strategy non supportata: {strategy!r}")
    by_key: dict[Any, Record] = {}
    order: list[Any] = []
    for record in left_r:
        if key not in record:
            raise ValueError(f"chiave {key!r} mancante in left")
        by_key[record[key]] = dict(record)
        order.append(record[key])
    for record in right_r:
        if key not in record:
            raise ValueError(f"chiave {key!r} mancante in right")
        k = record[key]
        if k in by_key:
            if strategy == "right":
                by_key[k] = {**by_key[k], **dict(record)}
            elif strategy == "keep_both":
                by_key[k] = {**by_key[k], **{f"{kk}_right": vv for kk, vv in record.items() if kk != key}}
            # left: tiene il record di sinistra
        else:
            by_key[k] = dict(record)
            order.append(k)
    return [by_key[k] for k in order]


def resolve_conflicts(
    grouped: Mapping[Any, Sequence[Mapping[str, Any]]], strategy: str = "most_recent"
) -> dict[Any, Record]:
    """Risolve record in conflitto per gruppo. Strategie: ``most_recent``
    (campo ``updated_at``/``timestamp`` piu' recente), ``most_common``
    (valore piu' frequente per campo), ``first``.
    """
    if not isinstance(grouped, Mapping) or not grouped:
        raise ValueError("grouped deve essere un mapping non vuoto")
    if strategy not in ("most_recent", "most_common", "first"):
        raise ValueError(f"strategy non supportata: {strategy!r}")
    resolved: dict[Any, Record] = {}
    for group_key, items in grouped.items():
        items = _require_records(list(items), f"gruppo {group_key!r}")
        if strategy == "first":
            resolved[group_key] = items[0]
        elif strategy == "most_recent":
            def _ts(r: Record) -> str:
                return str(r.get("updated_at") or r.get("timestamp") or "")
            resolved[group_key] = max(items, key=_ts)
        else:
            merged: Record = {}
            fields = {k for r in items for k in r}
            for f in fields:
                values = [r[f] for r in items if f in r]
                if not values:
                    merged[f] = None
                    continue
                encoded = Counter(json.dumps(v, sort_keys=True, default=str) for v in values)
                merged[f] = json.loads(encoded.most_common(1)[0][0])
            resolved[group_key] = merged
    return resolved


def export_dataset_csv(records: Sequence[Mapping[str, Any]]) -> str:
    """Esporta record in CSV (stringa)."""
    records = _require_records(records)
    fields = sorted({k for r in records for k in r})
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for record in records:
        writer.writerow({k: record.get(k, "") for k in fields})
    return buffer.getvalue()


def export_dataset_json(records: Sequence[Mapping[str, Any]]) -> str:
    """Esporta record in JSON (stringa)."""
    return json.dumps(_require_records(records), indent=2, ensure_ascii=False, default=str)


def export_dataset_xml(records: Sequence[Mapping[str, Any]], root: str = "dataset") -> str:
    """Esporta record in XML (stringa)."""
    records = _require_records(records)
    if not root.isidentifier():
        raise ValueError("root deve essere un nome XML valido")
    lines = [f"<{root}>"]
    for record in records:
        lines.append("  <record>")
        for key, value in record.items():
            tag = str(key).replace(" ", "_")
            lines.append(f"    <{tag}>{xml_escape(str(value))}</{tag}>")
        lines.append("  </record>")
    lines.append(f"</{root}>")
    return "\n".join(lines) + "\n"


def dataset_statistics(records: Sequence[Mapping[str, Any]], numeric_fields: Sequence[str] | None = None) -> dict[str, Any]:
    """Statistiche descrittive: conteggi, valori mancanti, min/max/media per campi numerici."""
    records = _require_records(records)
    fields = sorted({k for r in records for k in r})
    missing = {f: sum(1 for r in records if r.get(f) is None) for f in fields}
    numeric: dict[str, dict[str, float]] = {}
    candidates = list(numeric_fields) if numeric_fields else fields
    for f in candidates:
        values = [float(r[f]) for r in records
                  if isinstance(r.get(f), (int, float)) and not isinstance(r.get(f), bool)]
        if values:
            numeric[f] = {"count": len(values), "min": min(values), "max": max(values),
                          "mean": round(statistics.fmean(values), 4),
                          "median": statistics.median(values),
                          "stdev": round(statistics.pstdev(values), 4) if len(values) > 1 else 0.0}
    return {"record_count": len(records), "fields": fields, "missing_counts": missing,
            "numeric": numeric}


def detect_anomalies(
    records: Sequence[Mapping[str, Any]], field_name: str, method: str = "zscore", threshold: float = 3.0
) -> list[dict[str, Any]]:
    """Anomalie su un campo numerico: ``zscore`` (|z| > soglia) o ``iqr``
    (fuori da [Q1-1.5*IQR, Q3+1.5*IQR]). Segnala valori, non cause.
    """
    records = _require_records(records)
    if not field_name:
        raise ValueError("field_name non puo' essere vuoto")
    if method not in ("zscore", "iqr"):
        raise ValueError(f"method non supportato: {method!r}")
    if threshold <= 0:
        raise ValueError("threshold deve essere positiva")
    values = [(i, float(r[field_name])) for i, r in enumerate(records)
              if isinstance(r.get(field_name), (int, float)) and not isinstance(r.get(field_name), bool)]
    if len(values) < 4:
        raise ValueError("servono almeno 4 valori numerici")
    nums = [v for _, v in values]
    anomalies: list[dict[str, Any]] = []
    if method == "zscore":
        mean, stdev = statistics.fmean(nums), statistics.pstdev(nums)
        if stdev == 0:
            return []
        for index, value in values:
            z = (value - mean) / stdev
            if abs(z) > threshold:
                anomalies.append({"record": index, "field": field_name, "value": value,
                                  "score": round(z, 3), "method": method})
    else:
        quartiles = statistics.quantiles(nums, n=4, method="inclusive")
        q1, q3 = quartiles[0], quartiles[2]
        iqr = q3 - q1
        low, high = q1 - 1.5 * iqr, q3 + 1.5 * iqr
        for index, value in values:
            if value < low or value > high:
                anomalies.append({"record": index, "field": field_name, "value": value,
                                  "score": round(value, 3), "method": method,
                                  "bounds": [round(low, 3), round(high, 3)]})
    return anomalies


def attribute_sources(records: Sequence[Mapping[str, Any]], source: str) -> list[Record]:
    """Aggiunge provenienza (``_source``) a ogni record, senza sovrascrivere."""
    records = _require_records(records)
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source deve essere una stringa non vuota")
    out: list[Record] = []
    for record in records:
        new = dict(record)
        new.setdefault("_source", source.strip())
        out.append(new)
    return out


@dataclass
class DataLineage:
    """Tracciamento di trasformazioni e origini di un dataset."""

    dataset_name: str
    steps: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.dataset_name.strip():
            raise ValueError("dataset_name non puo' essere vuoto")

    def record(self, operation: str, source: str = "", detail: str = "") -> None:
        if not operation.strip():
            raise ValueError("operation non puo' essere vuota")
        self.steps.append({"step": len(self.steps) + 1, "operation": operation,
                           "source": source, "detail": detail})

    def to_dict(self) -> dict[str, Any]:
        return {"dataset": self.dataset_name, "step_count": len(self.steps),
                "steps": list(self.steps)}
