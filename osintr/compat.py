"""Documented compatibility API of the historical ``osint_recon`` module.

``scan_person(name, do_analyze)`` and ``is_person_target(target)`` are the two
symbols the project promised to keep importable.  They are thin adapters over
the new runtime: no business logic lives here.
"""

from __future__ import annotations

import re
from typing import Any

from .app import Runtime, build_runtime
from .domain.targets import Target, TargetType
from .domain.targets import is_person_target as _is_person_target
from .scanners.person import PersonScanner


def is_person_target(target: str) -> bool:
    """True when ``target`` looks like a full personal name (a phrase)."""

    return _is_person_target(target)


def scan_person(
    name: str, do_analyze: bool = False, runtime: Runtime | None = None
) -> dict[str, Any]:
    """Search a full name in public sources; the name is kept as one phrase."""

    phrase = re.sub(r"\s+", " ", name.strip())
    rt = runtime or build_runtime()
    target = Target(phrase, phrase, TargetType.PERSON)
    return dict(PersonScanner(rt.services()).scan(target, do_analyze))


__all__ = ["is_person_target", "scan_person"]
