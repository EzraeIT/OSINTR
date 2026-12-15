"""Gestione di provider/API esterni: limiti, retry, cache, fallback e costi.

Modulo puro e senza rete: descrive e calcola politiche (token bucket,
backoff, TTL, fallback) e normalizza risposte già ottenute altrove. Le
chiamate reali restano negli adapter in ``sources/``; qui si lavora solo su
strutture dati e su callable forniti dal chiamante (mock nei test).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional

RETRYABLE_STATUSES = {408, 425, 429, 500, 502, 503, 504}


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} deve essere una stringa non vuota")
    return value.strip()


def _positive_number(value: Any, name: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} deve essere un numero")
    if number <= 0:
        raise ValueError(f"{name} deve essere > 0")
    return number


@dataclass
class RateLimitManager:
    """Token bucket in memoria: limita le chiamate verso un provider."""

    rate_per_second: float
    burst: int
    _tokens: float = field(default=0.0, repr=False)
    _last_refill: float = field(default=0.0, repr=False)
    _clock: Callable[[], float] = field(default=time.monotonic, repr=False)

    def __post_init__(self) -> None:
        self.rate_per_second = _positive_number(self.rate_per_second, "rate_per_second")
        if not isinstance(self.burst, int) or self.burst < 1:
            raise ValueError("burst deve essere un intero >= 1")
        self._tokens = float(self.burst)
        self._last_refill = self._clock()

    def _refill(self) -> None:
        now = self._clock()
        elapsed = max(0.0, now - self._last_refill)
        self._tokens = min(float(self.burst),
                           self._tokens + elapsed * self.rate_per_second)
        self._last_refill = now

    def try_acquire(self, tokens: int = 1) -> bool:
        """True se i token richiesti sono disponibili (e li consuma)."""
        if not isinstance(tokens, int) or tokens < 1:
            raise ValueError("tokens deve essere un intero >= 1")
        self._refill()
        if self._tokens >= tokens:
            self._tokens -= tokens
            return True
        return False

    def wait_seconds(self, tokens: int = 1) -> float:
        """Secondi da attendere prima che i token siano disponibili (0 se ok)."""
        if not isinstance(tokens, int) or tokens < 1:
            raise ValueError("tokens deve essere un intero >= 1")
        self._refill()
        if self._tokens >= tokens:
            return 0.0
        return (tokens - self._tokens) / self.rate_per_second

    def available(self) -> float:
        self._refill()
        return round(self._tokens, 3)


@dataclass
class RetryManager:
    """Retry controllati con backoff esponenziale e jitter opzionale."""

    max_attempts: int = 3
    base_delay_seconds: float = 1.0
    max_delay_seconds: float = 60.0
    retryable_statuses: frozenset[int] = frozenset(RETRYABLE_STATUSES)

    def __post_init__(self) -> None:
        if not isinstance(self.max_attempts, int) or self.max_attempts < 1:
            raise ValueError("max_attempts deve essere un intero >= 1")
        self.base_delay_seconds = _positive_number(
            self.base_delay_seconds, "base_delay_seconds")
        self.max_delay_seconds = _positive_number(
            self.max_delay_seconds, "max_delay_seconds")
        if self.max_delay_seconds < self.base_delay_seconds:
            raise ValueError("max_delay_seconds deve essere >= base_delay_seconds")

    def delay_for(self, attempt: int) -> float:
        """Ritardo prima del tentativo ``attempt`` (1-based): 0 per il primo."""
        if not isinstance(attempt, int) or attempt < 1:
            raise ValueError("attempt deve essere un intero >= 1")
        if attempt == 1:
            return 0.0
        return min(self.max_delay_seconds,
                   self.base_delay_seconds * (2 ** (attempt - 2)))

    def should_retry(self, attempt: int, status: int | None = None,
                     error: Exception | None = None) -> bool:
        if attempt >= self.max_attempts:
            return False
        if status is not None:
            return status in self.retryable_statuses
        return error is not None

    def execute(self, func: Callable[[], Any],
                sleep: Callable[[float], None] | None = None) -> Any:
        """Esegue ``func`` con retry; ``sleep`` è iniettabile (nei test: no-op).

        ``func`` può sollevare un'eccezione con attributo ``status`` intero.
        """
        if not callable(func):
            raise ValueError("func deve essere callable")
        last_error: Exception | None = None
        for attempt in range(1, self.max_attempts + 1):
            try:
                return func()
            except Exception as exc:  # noqa: BLE001 - il retry è generico
                last_error = exc
                status = getattr(exc, "status", None)
                status = status if isinstance(status, int) else None
                if not self.should_retry(attempt, status=status, error=exc):
                    raise
                delay = self.delay_for(attempt + 1)
                if sleep is not None:
                    sleep(delay)
        assert last_error is not None
        raise last_error


@dataclass
class TimeoutManager:
    """Timeout per provider, con default e massimi globali."""

    default_seconds: float = 30.0
    max_seconds: float = 120.0
    _per_provider: dict[str, float] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self.default_seconds = _positive_number(
            self.default_seconds, "default_seconds")
        self.max_seconds = _positive_number(self.max_seconds, "max_seconds")
        if self.max_seconds < self.default_seconds:
            raise ValueError("max_seconds deve essere >= default_seconds")

    def set_provider_timeout(self, provider: str, seconds: float) -> None:
        provider = _require_str(provider, "provider")
        seconds = _positive_number(seconds, "seconds")
        if seconds > self.max_seconds:
            raise ValueError(f"timeout {seconds} supera il massimo {self.max_seconds}")
        self._per_provider[provider] = seconds

    def effective_timeout(self, provider: str = "") -> float:
        if provider:
            return self._per_provider.get(provider.strip(), self.default_seconds)
        return self.default_seconds


@dataclass
class _CacheEntry:
    value: Any
    expires_at: float


class CacheManager:
    """Cache in memoria con TTL (secondi) e statistiche di hit/miss."""

    def __init__(self, default_ttl_seconds: float = 300.0,
                 clock: Callable[[], float] | None = None) -> None:
        self.default_ttl_seconds = _positive_number(
            default_ttl_seconds, "default_ttl_seconds")
        self._clock = clock or time.monotonic
        self._store: dict[str, _CacheEntry] = {}
        self.hits = 0
        self.misses = 0

    def set(self, key: str, value: Any, ttl_seconds: float | None = None) -> None:
        key = _require_str(key, "key")
        ttl = self.default_ttl_seconds if ttl_seconds is None else _positive_number(
            ttl_seconds, "ttl_seconds")
        self._store[key] = _CacheEntry(value=value, expires_at=self._clock() + ttl)

    def get(self, key: str) -> Any:
        key = _require_str(key, "key")
        entry = self._store.get(key)
        if entry is None or self._clock() >= entry.expires_at:
            self._store.pop(key, None)
            self.misses += 1
            return None
        self.hits += 1
        return entry.value

    def invalidate(self, key: str) -> bool:
        return self._store.pop(_require_str(key, "key"), None) is not None

    def clear(self) -> None:
        self._store.clear()

    def stats(self) -> dict[str, Any]:
        return {"entries": len(self._store), "hits": self.hits,
                "misses": self.misses}


class ProviderFallbackEngine:
    """Passaggio ordinato a provider alternativi dopo fallimenti."""

    def __init__(self, providers: Iterable[str],
                 max_failures_before_fallback: int = 1) -> None:
        ordered = [_require_str(p, "provider") for p in providers]
        if not ordered:
            raise ValueError("providers non può essere vuoto")
        if len(set(ordered)) != len(ordered):
            raise ValueError("providers contiene duplicati")
        if not isinstance(max_failures_before_fallback, int) \
                or max_failures_before_fallback < 1:
            raise ValueError("max_failures_before_fallback deve essere un intero >= 1")
        self.providers = ordered
        self.max_failures_before_fallback = max_failures_before_fallback
        self._failures: dict[str, int] = {p: 0 for p in ordered}
        self._current = 0

    def current(self) -> str:
        return self.providers[self._current]

    def record_failure(self, provider: str) -> str:
        """Registra un fallimento; restituisce il provider attivo dopo il passaggio."""
        provider = _require_str(provider, "provider")
        if provider not in self._failures:
            raise ValueError(f"provider sconosciuto: {provider!r}")
        self._failures[provider] += 1
        if self._failures[provider] >= self.max_failures_before_fallback:
            self._current = (self._current + 1) % len(self.providers)
        return self.current()

    def record_success(self, provider: str) -> None:
        provider = _require_str(provider, "provider")
        if provider not in self._failures:
            raise ValueError(f"provider sconosciuto: {provider!r}")
        self._failures[provider] = 0

    def next_provider(self, after: str) -> str:
        after = _require_str(after, "after")
        if after not in self.providers:
            raise ValueError(f"provider sconosciuto: {after!r}")
        idx = self.providers.index(after)
        return self.providers[(idx + 1) % len(self.providers)]

    def status(self) -> dict[str, Any]:
        return {"providers": list(self.providers), "current": self.current(),
                "failures": dict(self._failures)}


def normalize_api_response(response: Mapping[str, Any],
                           provider: str = "") -> dict[str, Any]:
    """Normalizza una risposta API già ottenuta in forma canonica.

    Forma canonica: {provider, status, ok, data, error, meta}.
    ``status`` mancante ma con ``error`` -> 500; con ``data`` -> 200.
    """
    if not isinstance(response, Mapping):
        raise ValueError("response deve essere una mapping")
    status = response.get("status")
    if status is None:
        status = 500 if response.get("error") else 200
    try:
        status = int(status)
    except (TypeError, ValueError):
        raise ValueError(f"status non numerico: {status!r}")
    if not 100 <= status <= 599:
        raise ValueError(f"status HTTP non valido: {status}")
    error = response.get("error")
    data = response.get("data", response.get("result"))
    return {"provider": provider.strip() or str(response.get("provider", "")),
            "status": status, "ok": 200 <= status < 300,
            "data": data, "error": str(error) if error is not None else None,
            "meta": dict(response.get("meta", {}) or {})}


class APICostTracker:
    """Traccia i costi stimati delle chiamate API per provider e budget."""

    def __init__(self, budget: float | None = None) -> None:
        if budget is not None:
            budget = _positive_number(budget, "budget")
        self.budget = budget
        self._costs: dict[str, float] = {}
        self._calls: dict[str, int] = {}

    def record_call(self, provider: str, cost: float) -> None:
        provider = _require_str(provider, "provider")
        try:
            cost = float(cost)
        except (TypeError, ValueError):
            raise ValueError("cost deve essere un numero")
        if cost < 0:
            raise ValueError("cost non può essere negativo")
        self._costs[provider] = self._costs.get(provider, 0.0) + cost
        self._calls[provider] = self._calls.get(provider, 0) + 1

    def total_cost(self, provider: str = "") -> float:
        if provider:
            return round(self._costs.get(_require_str(provider, "provider"), 0.0), 6)
        return round(sum(self._costs.values()), 6)

    def total_calls(self, provider: str = "") -> int:
        if provider:
            return self._calls.get(_require_str(provider, "provider"), 0)
        return sum(self._calls.values())

    def budget_exceeded(self) -> bool:
        return self.budget is not None and self.total_cost() > self.budget

    def summary(self) -> dict[str, Any]:
        return {"total_cost": self.total_cost(), "total_calls": self.total_calls(),
                "by_provider": {p: {"cost": round(c, 6), "calls": self._calls[p]}
                                for p, c in self._costs.items()},
                "budget": self.budget, "budget_exceeded": self.budget_exceeded()}


def check_api_compatibility(provider_spec: Mapping[str, Any],
                            required: Iterable[str]) -> dict[str, Any]:
    """Verifica che la specifica di un provider copra le capacità richieste."""
    if not isinstance(provider_spec, Mapping):
        raise ValueError("provider_spec deve essere una mapping")
    capabilities = provider_spec.get("capabilities", [])
    if not isinstance(capabilities, Iterable) or isinstance(capabilities, str):
        raise ValueError("capabilities deve essere una lista")
    available = {str(c) for c in capabilities}
    needed = [_require_str(r, "required capability") for r in required]
    missing = [r for r in needed if r not in available]
    return {"provider": str(provider_spec.get("name", "")),
            "compatible": not missing, "missing": missing,
            "available": sorted(available)}


class IntegrationTestEngine:
    """Esegue test di integrazione contro provider mock (callable forniti)."""

    def __init__(self) -> None:
        self._mocks: dict[str, Callable[..., Any]] = {}

    def register_mock(self, name: str, func: Callable[..., Any]) -> None:
        name = _require_str(name, "name")
        if not callable(func):
            raise ValueError("func deve essere callable")
        self._mocks[name] = func

    def run_case(self, mock_name: str, args: tuple = (),
                 expected: Any = None) -> dict[str, Any]:
        mock = self._mocks.get(_require_str(mock_name, "mock_name"))
        if mock is None:
            raise ValueError(f"mock sconosciuto: {mock_name!r}")
        try:
            result = mock(*args)
        except Exception as exc:  # noqa: BLE001 - il risultato del test è l'errore
            return {"mock": mock_name, "passed": False, "result": None,
                    "error": f"{type(exc).__name__}: {exc}"}
        passed = expected is None or result == expected
        return {"mock": mock_name, "passed": passed, "result": result,
                "error": None if passed else f"atteso {expected!r}, ottenuto {result!r}"}

    def run_suite(self, cases: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
        results = [self.run_case(str(c.get("mock", "")),
                                 tuple(c.get("args", ())),
                                 c.get("expected"))
                   for c in cases]
        passed = sum(1 for r in results if r["passed"])
        return {"total": len(results), "passed": passed,
                "failed": len(results) - passed, "results": results}


@dataclass
class ProviderDocumentation:
    """Struttura per documentare un'integrazione con un provider."""

    name: str
    base_url: str
    auth: str
    capabilities: list[str] = field(default_factory=list)
    notes: str = ""

    def __post_init__(self) -> None:
        self.name = _require_str(self.name, "name")
        self.base_url = _require_str(self.base_url, "base_url")
        if self.auth not in ("none", "api_key", "oauth2", "bearer", "basic"):
            raise ValueError(f"auth non valido: {self.auth!r}")

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "base_url": self.base_url, "auth": self.auth,
                "capabilities": list(self.capabilities), "notes": self.notes}

    def to_markdown(self) -> str:
        lines = [f"# {self.name}", "", f"- Base URL: `{self.base_url}`",
                 f"- Autenticazione: {self.auth}"]
        if self.capabilities:
            lines.append(f"- Capacità: {', '.join(self.capabilities)}")
        if self.notes:
            lines.extend(["", self.notes])
        return "\n".join(lines)


class ProviderDocumentationRegistry:
    """Registro di documentazione delle integrazioni."""

    def __init__(self) -> None:
        self._docs: dict[str, ProviderDocumentation] = {}

    def add(self, doc: ProviderDocumentation) -> None:
        if doc.name in self._docs:
            raise ValueError(f"documentazione già presente: {doc.name!r}")
        self._docs[doc.name] = doc

    def get(self, name: str) -> ProviderDocumentation:
        doc = self._docs.get(_require_str(name, "name"))
        if doc is None:
            raise ValueError(f"documentazione sconosciuta: {name!r}")
        return doc

    def list_names(self) -> list[str]:
        return sorted(self._docs)

    def to_json(self) -> str:
        return json.dumps({n: d.to_dict() for n, d in self._docs.items()},
                          indent=2, sort_keys=True)


__all__ = [
    "RETRYABLE_STATUSES", "RateLimitManager", "RetryManager", "TimeoutManager",
    "CacheManager", "ProviderFallbackEngine", "APICostTracker",
    "IntegrationTestEngine", "ProviderDocumentation",
    "ProviderDocumentationRegistry",
    "normalize_api_response", "check_api_compatibility",
]
