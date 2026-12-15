"""Read access to the directory of saved scan reports."""

from __future__ import annotations

import glob
import json
import os
import re
from typing import Any

from .json_store import read_result


def _safe(target: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._+-]", "_", target)


def report_paths(output_dir: str) -> list[str]:
    return sorted(glob.glob(os.path.join(output_dir, "*.json")))


def load_last_n_scans(
    target: str, output_dir: str, n: int = 2
) -> list[tuple[str, dict[str, Any]]]:
    """Last ``n`` saved scans of one target, oldest first."""

    candidates = sorted(glob.glob(os.path.join(output_dir, f"{_safe(target)}_*.json")))
    candidates = [
        c
        for c in candidates
        if not os.path.basename(c).startswith(("albero_", "correlazioni_", "diff_"))
        and not c.endswith(("_caso.json", "_correlazioni.json"))
    ]
    scans: list[tuple[str, dict[str, Any]]] = []
    for path in candidates[-n:]:
        with open(path, encoding="utf-8") as handle:
            scans.append((path, json.load(handle)))
    return scans


def load_cached_scan(target: str, output_dir: str) -> dict[str, Any] | None:
    scans = load_last_n_scans(target, output_dir, n=1)
    return scans[0][1] if scans else None


__all__ = ["load_cached_scan", "load_last_n_scans", "read_result", "report_paths"]
