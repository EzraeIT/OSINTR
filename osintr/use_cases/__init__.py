"""Use case applicativi del runtime nuovo."""

from .scan_target import ScanDispatcher, dispatch_scan, scan_target
from .correlate import CorrelationWorkflow, correlate_reports, load_all_reports
from .diff import DiffWorkflow, compute_diff, diff_lists
from .follow_leads import FollowLeadsWorkflow, identify_leads, investigate_recursive
from .pivot import (
    PivotConfig,
    PivotEngine,
    PivotEntity,
    extract_entities,
    extract_entities_detailed,
    network_verdict,
    render_pivot_tree,
)
from .scan_network import NetworkEntry, build_network_case, run_network_scan

__all__ = [
    "CorrelationWorkflow",
    "DiffWorkflow",
    "FollowLeadsWorkflow",
    "NetworkEntry",
    "PivotConfig",
    "PivotEngine",
    "PivotEntity",
    "ScanDispatcher",
    "build_network_case",
    "compute_diff",
    "correlate_reports",
    "diff_lists",
    "dispatch_scan",
    "extract_entities",
    "extract_entities_detailed",
    "identify_leads",
    "investigate_recursive",
    "load_all_reports",
    "network_verdict",
    "render_pivot_tree",
    "run_network_scan",
    "scan_target",
]
