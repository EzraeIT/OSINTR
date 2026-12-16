"""Salute provider: Retry-After, quota dichiarata e cooldown per host.

Solo metadati operativi (host, status, attese, contatori): mai URL con
query, header di richiesta o chiavi. Un 429 e' una lacuna di copertura,
non un segnale sul target; rispettare l'attesa dichiarata evita di
consumare altra quota e di allungare la cascata con retry immediati.
"""

from __future__ import annotations

import email.utils
import math
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import timezone
from typing import Mapping

MAX_RETRY_AFTER_SECONDS = 86400.0
DEFAULT_RATE_LIMIT_COOLDOWN = 30.0

_REMAINING_HEADERS = (
    "x-ratelimit-remaining", "ratelimit-remaining",
    "x-rate-limit-remaining", "x-ratelimit-remaining-requests",
    "ratelimit-remaining-requests",
)
_LIMIT_HEADERS = (
    "x-ratelimit-limit", "ratelimit-limit", "x-rate-limit-limit",
    "x-ratelimit-limit-requests", "ratelimit-limit-requests",
)
_RESET_HEADERS = (
    "x-ratelimit-reset", "ratelimit-reset", "x-rate-limit-reset",
    "x-ratelimit-reset-requests", "ratelimit-reset-requests",
)


def _header(headers: Mapping[str, str] | None, names: tuple[str, ...]) -> str | None:
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    for name in names:
        if name in lowered and lowered[name].strip():
            return lowered[name].strip()
    return None


def _finite_float(value: object) -> float | None:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def parse_retry_after(
    headers: Mapping[str, str] | None, *, now: float | None = None
) -> float | None:
    """Secondi di attesa da Retry-After (delta o HTTP-date), clampati."""
    raw = _header(headers, ("retry-after",))
    if raw is None:
        return None
    delta = _finite_float(raw)
    if delta is not None:
        return max(0.0, min(delta, MAX_RETRY_AFTER_SECONDS))
    try:
        moment = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    wait = moment.timestamp() - (time.time() if now is None else now)
    return max(0.0, min(wait, MAX_RETRY_AFTER_SECONDS))


def parse_quota_headers(
    headers: Mapping[str, str] | None, *, now: float | None = None
) -> dict[str, float | int]:
    """Quota dichiarata negli header comuni; reset normalizzato in secondi.

    I provider usano convenzioni diverse: reset puo' essere epoch
    (secondi o millisecondi) oppure delta. Valori ambigui/negativi/NaN
    vengono scartati, mai indovinati come quota esaurita.
    """
    out: dict[str, float | int] = {}
    remaining = _finite_float(_header(headers, _REMAINING_HEADERS))
    if remaining is not None and remaining >= 0:
        out["quota_remaining"] = int(remaining)
    limit = _finite_float(_header(headers, _LIMIT_HEADERS))
    if limit is not None and limit > 0:
        out["quota_limit"] = int(limit)
    reset = _finite_float(_header(headers, _RESET_HEADERS))
    if reset is not None and reset >= 0:
        current = time.time() if now is None else now
        if reset > 10_000_000_000:  # epoch millisecondi
            wait = reset / 1000.0 - current
        elif reset > current - 60 and reset > 1_000_000_000:  # epoch secondi
            wait = reset - current
        else:  # delta secondi
            wait = reset
        if math.isfinite(wait):
            out["quota_reset_seconds"] = round(
                max(0.0, min(wait, MAX_RETRY_AFTER_SECONDS)), 3
            )
    retry_after = parse_retry_after(headers, now=now)
    if retry_after is not None:
        out["retry_after_seconds"] = round(retry_after, 3)
    return out


@dataclass
class _HostHealth:
    host: str
    state: str = "unknown"  # ok | degraded | rate_limit | auth | error
    last_status: int = 0
    requests: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    cooldown_until: float = 0.0
    quota_remaining: int | None = None
    quota_limit: int | None = None
    quota_reset_seconds: float | None = None
    retry_after_seconds: float | None = None
    last_seen_monotonic: float = 0.0


@dataclass
class ProviderHealthTracker:
    """Stato per host, thread-safe, senza segreti ne' URL completi."""

    _hosts: dict[str, _HostHealth] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @staticmethod
    def host_of(url: str) -> str:
        return (urllib.parse.urlsplit(url).hostname or "").lower()

    def cooldown_remaining(self, host: str, *, now: float | None = None) -> float:
        if not host:
            return 0.0
        current = time.monotonic() if now is None else now
        with self._lock:
            entry = self._hosts.get(host.lower())
            if entry is None:
                return 0.0
            return max(0.0, entry.cooldown_until - current)

    def record(
        self,
        url: str,
        status: int,
        headers: Mapping[str, str] | None = None,
        *,
        now: float | None = None,
        wall_now: float | None = None,
    ) -> dict[str, object]:
        host = self.host_of(url)
        if not host:
            return {}
        current = time.monotonic() if now is None else now
        quota = parse_quota_headers(headers, now=wall_now)
        with self._lock:
            if host not in self._hosts and len(self._hosts) >= 512:
                oldest = min(
                    self._hosts,
                    key=lambda name: self._hosts[name].last_seen_monotonic,
                )
                self._hosts.pop(oldest, None)
            entry = self._hosts.setdefault(host, _HostHealth(host))
            entry.requests += 1
            entry.last_status = int(status or 0)
            entry.last_seen_monotonic = current
            if "quota_remaining" in quota:
                entry.quota_remaining = int(quota["quota_remaining"])
            if "quota_limit" in quota:
                entry.quota_limit = int(quota["quota_limit"])
            entry.quota_reset_seconds = (
                float(quota["quota_reset_seconds"])
                if "quota_reset_seconds" in quota else None
            )
            entry.retry_after_seconds = (
                float(quota["retry_after_seconds"])
                if "retry_after_seconds" in quota else None
            )
            if 200 <= status < 400:
                entry.state = "ok"
                entry.consecutive_failures = 0
                # Quota dichiarata esaurita: cooldown fino al reset,
                # anche se questa risposta e' andata a buon fine.
                if entry.quota_remaining == 0 and entry.quota_reset_seconds:
                    entry.state = "rate_limit"
                    entry.cooldown_until = max(
                        entry.cooldown_until,
                        current + entry.quota_reset_seconds,
                    )
                elif entry.cooldown_until <= current:
                    entry.cooldown_until = 0.0
            elif status == 429:
                entry.state = "rate_limit"
                entry.failures += 1
                entry.consecutive_failures += 1
                wait = entry.retry_after_seconds
                if wait is None:
                    wait = entry.quota_reset_seconds
                if wait is None:
                    wait = DEFAULT_RATE_LIMIT_COOLDOWN
                entry.cooldown_until = max(entry.cooldown_until, current + wait)
            elif status in (401, 403):
                entry.state = "auth"
                entry.failures += 1
                entry.consecutive_failures += 1
            elif status == 0 or status >= 500:
                entry.state = "degraded" if status else "error"
                entry.failures += 1
                entry.consecutive_failures += 1
                if entry.retry_after_seconds:
                    entry.cooldown_until = max(
                        entry.cooldown_until,
                        current + entry.retry_after_seconds,
                    )
            else:
                entry.state = "degraded"
                entry.failures += 1
                entry.consecutive_failures += 1
            return self._snapshot_entry(entry, current)

    @staticmethod
    def _snapshot_entry(entry: _HostHealth, now: float) -> dict[str, object]:
        out: dict[str, object] = {
            "host": entry.host,
            "state": entry.state,
            "last_status": entry.last_status,
            "requests": entry.requests,
            "failures": entry.failures,
            "consecutive_failures": entry.consecutive_failures,
            "cooldown_remaining_seconds": round(
                max(0.0, entry.cooldown_until - now), 3
            ),
        }
        if entry.quota_remaining is not None:
            out["quota_remaining"] = entry.quota_remaining
        if entry.quota_limit is not None:
            out["quota_limit"] = entry.quota_limit
        if entry.quota_reset_seconds is not None:
            out["quota_reset_seconds"] = entry.quota_reset_seconds
        if entry.retry_after_seconds is not None:
            out["retry_after_seconds"] = entry.retry_after_seconds
        return out

    def snapshot(self, *, now: float | None = None) -> dict[str, dict[str, object]]:
        current = time.monotonic() if now is None else now
        with self._lock:
            return {
                host: self._snapshot_entry(entry, current)
                for host, entry in sorted(self._hosts.items())
            }


__all__ = [
    "DEFAULT_RATE_LIMIT_COOLDOWN",
    "ProviderHealthTracker",
    "parse_quota_headers",
    "parse_retry_after",
]
