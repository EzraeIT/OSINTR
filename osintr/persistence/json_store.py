"""Atomic JSON storage with legacy result adaptation."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Mapping

from ..domain.results import build_result


def _atomic_bytes(path: str | os.PathLike[str], content: bytes) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        try:
            directory_fd = os.open(destination.parent, os.O_DIRECTORY)
        except (AttributeError, OSError):
            pass
        else:
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def write_json_atomic(path: str | os.PathLike[str], value: Any) -> None:
    """Serialize and publish JSON without exposing a partial destination."""
    content = json.dumps(value, indent=2, ensure_ascii=False, default=str) + "\n"
    _atomic_bytes(path, content.encode("utf-8"))


def read_json(path: str | os.PathLike[str]) -> Any:
    with Path(path).open(encoding="utf-8") as handle:
        return json.load(handle)


def write_result(
    path: str | os.PathLike[str],
    data: Mapping[str, Any],
    **target: str,
) -> dict[str, Any]:
    result = build_result(data, **target)
    write_json_atomic(path, result)
    return result


def read_result(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read legacy JSON and add the T04 envelope in memory when needed."""
    value = read_json(path)
    if not isinstance(value, dict):
        raise ValueError("il risultato JSON deve essere un oggetto")
    return build_result(value)


class JsonStore:
    """Generic atomic JSON store for raw results and intermediate documents."""

    def write(self, path: str | os.PathLike[str], value: Any) -> None:
        write_json_atomic(path, value)

    def read(self, path: str | os.PathLike[str]) -> Any:
        return read_json(path)


class JsonResultStore(JsonStore):
    """Result store preserving the versioned and pre-T04 JSON contracts."""

    def write_result(
        self,
        path: str | os.PathLike[str],
        data: Mapping[str, Any],
        **target: str,
    ) -> dict[str, Any]:
        return write_result(path, data, **target)

    def read_result(self, path: str | os.PathLike[str]) -> dict[str, Any]:
        return read_result(path)


__all__ = [
    "JsonResultStore",
    "JsonStore",
    "read_json",
    "read_result",
    "write_json_atomic",
    "write_result",
]
