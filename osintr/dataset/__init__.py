"""Elaborazione di dataset strutturati: validazione, merge, export, lineage."""

from .processing import (
    DataLineage,
    attribute_sources,
    dataset_statistics,
    deduplicate_dataset,
    detect_anomalies,
    export_dataset_csv,
    export_dataset_json,
    export_dataset_xml,
    merge_datasets,
    resolve_conflicts,
    transform_dataset,
    validate_schema,
)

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
