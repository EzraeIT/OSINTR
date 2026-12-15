"""Modelli e regole pure condivisi dal runtime OSINTR."""

from .cases import CaseDocument
from .correlations import Correlation, CorrelationIndex
from .findings import Finding
from .results import (
    ResultTarget,
    ScanResult,
    SourceStatus,
    build_result,
    result_from_dict,
)
from .targets import (
    AcquiredTarget,
    Classification,
    Target,
    TargetType,
    acquire_targets,
    classify_target,
    classify_target_details,
    normalize_target,
)

__all__ = [
    "AcquiredTarget",
    "CaseDocument",
    "Classification",
    "Correlation",
    "CorrelationIndex",
    "Finding",
    "ResultTarget",
    "ScanResult",
    "SourceStatus",
    "Target",
    "TargetType",
    "acquire_targets",
    "build_result",
    "classify_target",
    "classify_target_details",
    "normalize_target",
    "result_from_dict",
]
