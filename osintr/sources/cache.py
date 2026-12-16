"""Cache locale SQLite per risposte HTTP idempotenti (solo GET).

Obiettivo: non rifare chiamate costose/lente a ogni scansione, senza mai
salvare segreti. Regole:

* si cachano solo GET con status 200 e corpo entro il limite dichiarato;
* URL con parametri sensibili (key/token/password/secret/auth/session...)
  NON vengono cachati affatto; richieste con header Authorization o
  Cookie NON vengono cachate; header di risposta sensibili
  (Set-Cookie, Authorization...) vengono redatti prima del salvataggio;
* la chiave di cache e' l'hash di metodo+URL normalizzato: nessuna
  chiave API finisce in cache o nei log;
* TTL per tipo di fonte (storico/registri lunghi, default breve);
* modalita': ``on`` (leggi+scrivi), ``refresh`` (ignora in lettura,
  riscrive), ``off`` (--no-cache).

Solo stdlib (sqlite3): gira su iSH. Un errore di cache non blocca mai
la scansione: si degrada a richiesta diretta con nota nelle statistiche.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from ..ports.http import HttpClient
from .http_client import HttpResponse

SENSITIVE_PARAMS = frozenset(
    {
        "key", "api_key", "apikey", "api-key", "token", "access_token",
        "auth", "authorization", "password", "passwd", "secret",
        "session", "sessionid", "cookie", "signature", "sig",
        "x-api-key", "client_secret", "private_key", "code",
        "x-amz-signature", "x-amz-credential", "x-amz-security-token",
        "awsaccesskeyid", "googleaccessid", "expires", "policy",
        "x-goog-signature", "x-goog-credential", "oauth_token",
        "refresh_token", "id_token", "jwt", "bearer",
    }
)
SENSITIVE_HEADERS = frozenset({
    "set-cookie", "cookie", "authorization", "proxy-authorization",
    "x-api-key", "api-key", "apikey", "x-goog-api-key", "x-key",
    "x-auth-token", "auth-token", "access-token", "x-access-token",
    "x-session-token", "x-amz-security-token",
})

# TTL in secondi per host/fonte. Storico e registri cambiano piano;
# il default resta prudente per non servire dati vecchi come freschi.
TTL_BY_HOST: dict[str, int] = {
    "web.archive.org": 7 * 24 * 3600,
    "archive.org": 7 * 24 * 3600,
    "index.commoncrawl.org": 7 * 24 * 3600,
    "crt.sh": 24 * 3600,
    "www.esma.europa.eu": 24 * 3600,
    "api.gleif.org": 24 * 3600,
    "brasilapi.com.br": 24 * 3600,
    "minhareceita.org": 24 * 3600,
    "www.einforma.pt": 24 * 3600,
    "offshoreleaks.icij.org": 24 * 3600,
    "urlscan.io": 6 * 3600,
    "otx.alienvault.com": 6 * 3600,
}
DEFAULT_TTL = 3600
MAX_BODY_BYTES = 2_000_000
MAX_CACHE_ENTRIES = 5_000


def default_cache_path() -> Path:
    return Path.home() / ".osintr" / "cache.db"


def ttl_for_url(url: str) -> int:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return TTL_BY_HOST.get(host, DEFAULT_TTL)


def _has_sensitive_params(url: str) -> bool:
    query = urllib.parse.urlsplit(url).query
    names = {name.lower() for name, _ in urllib.parse.parse_qsl(query)}
    return bool(names & SENSITIVE_PARAMS) or any(
        marker in name for name in names
        for marker in ("token", "secret", "password", "signature", "credential")
    )


def _normalized_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(parts.query)))
    host = (parts.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    scheme = parts.scheme.lower()
    if (scheme, port) in {("http", 80), ("https", 443)}:
        port = None
    # Mai userinfo nella chiave/URL persistito: puo' contenere credenziali.
    netloc = host + (f":{port}" if port else "")
    return urllib.parse.urlunsplit(
        (scheme, netloc, parts.path, query, "")
    )


def _has_userinfo(url: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return True
    return parts.username is not None or parts.password is not None


def cache_key(
    method: str,
    url: str,
    variant_headers: Mapping[str, str] | None = None,
) -> str:
    # Le risposte possono variare per Accept/Language/User-Agent ecc.:
    # gli header di richiesta non sensibili fanno parte della variante,
    # altrimenti un thread potrebbe ricevere la risposta di un altro.
    variants = "\n".join(
        f"{str(k).strip().lower()}:{str(v).strip()}"
        for k, v in sorted(
            (variant_headers or {}).items(), key=lambda item: str(item[0]).lower()
        )
        if str(k).strip().lower() not in SENSITIVE_HEADERS
    )
    raw = f"{method.upper()}\n{_normalized_url(url)}\n{variants}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def redact_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    return {
        str(k): ("[redatto]" if str(k).lower() in SENSITIVE_HEADERS else str(v))
        for k, v in (headers or {}).items()
    }


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    stores: int = 0
    skipped_sensitive: int = 0
    errors: int = 0
    _lock: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False, compare=False
    )

    def increment(self, name: str) -> None:
        with self._lock:
            setattr(self, name, int(getattr(self, name)) + 1)

    def to_dict(self) -> dict[str, int]:
        with self._lock:
            return {
                "hit": self.hits,
                "miss": self.misses,
                "salvate": self.stores,
                "saltate_sensibili": self.skipped_sensitive,
                "errori_cache": self.errors,
            }


class HttpCache:
    """Cache SQLite thread-safe (una connessione, lock esplicito)."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else default_cache_path()
        self.stats = CacheStats()
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._closed = False
        try:
            if str(self.path) != ":memory:":
                self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                str(self.path), check_same_thread=False, timeout=5.0
            )
            # busy_timeout: un secondo processo osintr non deve far
            # fallire subito letture/scritture con "database is locked".
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS http_cache ("
                "key TEXT PRIMARY KEY, url_host TEXT, status INTEGER, "
                "final_url TEXT, headers TEXT, body BLOB, "
                "stored_at REAL, ttl INTEGER)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_http_cache_stored "
                "ON http_cache(stored_at)"
            )
            self._conn.commit()
            if str(self.path) != ":memory:":
                for suffix in ("", "-wal", "-shm"):
                    try:
                        os.chmod(str(self.path) + suffix, 0o600)
                    except OSError:
                        pass
        except (OSError, sqlite3.Error):
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
            self._conn = None
            self.stats.increment("errors")

    @property
    def available(self) -> bool:
        return self._conn is not None

    def get(
        self,
        method: str,
        url: str,
        *,
        allow_stale: bool = False,
        variant_headers: Mapping[str, str] | None = None,
    ) -> HttpResponse | None:
        if method.upper() != "GET":
            return None
        if _has_sensitive_params(url) or _has_userinfo(url):
            self.stats.increment("skipped_sensitive")
            return None
        key = cache_key(method, url, variant_headers)
        with self._lock:
            if self._conn is None or self._closed:
                return None
            try:
                row = self._conn.execute(
                    "SELECT status, final_url, headers, body, stored_at, ttl "
                    "FROM http_cache WHERE key = ?",
                    (key,),
                ).fetchone()
            except sqlite3.Error:
                self.stats.increment("errors")
                return None
            if row is None:
                self.stats.increment("misses")
                return None
            status, final_url, headers_json, body, stored_at, ttl = row
            try:
                status_i = int(status)
                stored_f = float(stored_at)
                ttl_f = float(ttl)
                if (
                    isinstance(status, bool)
                    or not math.isfinite(stored_f)
                    or not math.isfinite(ttl_f)
                    or ttl_f < 0
                    or not isinstance(body, (bytes, bytearray, memoryview))
                    or len(body) > MAX_BODY_BYTES
                ):
                    raise ValueError("riga cache malformata")
                headers = json.loads(headers_json or "{}")
                if not isinstance(headers, dict):
                    raise ValueError("header cache malformati")
            except (TypeError, ValueError, OverflowError):
                # Riga corrotta/manomessa: scartala, non crashare e non
                # servirla come risposta valida.
                try:
                    self._conn.execute(
                        "DELETE FROM http_cache WHERE key = ?", (key,)
                    )
                    self._conn.commit()
                except sqlite3.Error:
                    pass
                self.stats.increment("errors")
                self.stats.increment("misses")
                return None
            age = time.time() - stored_f
            stale = age > ttl_f
            if stale and not allow_stale:
                self.stats.increment("misses")
                return None
            self.stats.increment("hits")
            out_headers = {str(k): str(v) for k, v in headers.items()}
            if stale:
                out_headers["x-osintr-cache-stale"] = "1"
                out_headers["x-osintr-cache-age-seconds"] = str(int(age))
            safe_final = str(final_url or url)
            if _has_sensitive_params(safe_final) or _has_userinfo(safe_final):
                safe_final = _normalized_url(url)
            return HttpResponse(
                url=safe_final,
                status=status_i,
                headers=out_headers,
                body=bytes(body),
                set_cookies=[],
                error="",
            )

    def put(
        self,
        method: str,
        url: str,
        response: Any,
        *,
        variant_headers: Mapping[str, str] | None = None,
    ) -> bool:
        if method.upper() != "GET":
            return False
        final_url = str(getattr(response, "url", url) or url)
        if (
            _has_sensitive_params(url)
            or _has_sensitive_params(final_url)
            or _has_userinfo(url)
            or _has_userinfo(final_url)
        ):
            self.stats.increment("skipped_sensitive")
            return False
        try:
            status = int(getattr(response, "status", 0) or 0)
            raw_body = getattr(response, "body", b"") or b""
            if isinstance(raw_body, str):
                body = raw_body.encode("utf-8")
            elif isinstance(raw_body, (bytes, bytearray, memoryview)):
                body = bytes(raw_body)
            else:
                return False
        except (TypeError, ValueError, OverflowError):
            return False
        if status != 200 or len(body) > MAX_BODY_BYTES:
            return False
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        now = time.time()
        with self._lock:
            if self._conn is None or self._closed:
                return False
            try:
                self._conn.execute(
                    "INSERT OR REPLACE INTO http_cache VALUES (?,?,?,?,?,?,?,?)",
                    (
                        cache_key(method, url, variant_headers),
                        host,
                        status,
                        _normalized_url(final_url),
                        json.dumps(redact_headers(getattr(response, "headers", {}))),
                        body,
                        now,
                        ttl_for_url(url),
                    ),
                )
                # Cache rigenerabile ma non illimitata: via scadute e,
                # oltre il tetto, le piu' vecchie.
                self._conn.execute(
                    "DELETE FROM http_cache WHERE stored_at + ttl < ?", (now,)
                )
                self._conn.execute(
                    "DELETE FROM http_cache WHERE key IN ("
                    "SELECT key FROM http_cache ORDER BY stored_at DESC "
                    "LIMIT -1 OFFSET ?)",
                    (MAX_CACHE_ENTRIES,),
                )
                self._conn.commit()
            except sqlite3.Error:
                try:
                    self._conn.rollback()
                except sqlite3.Error:
                    pass
                self.stats.increment("errors")
                return False
        self.stats.increment("stores")
        return True

    def count(self) -> int:
        with self._lock:
            if self._conn is None or self._closed:
                return 0
            try:
                row = self._conn.execute(
                    "SELECT COUNT(*) FROM http_cache"
                ).fetchone()
                return int(row[0]) if row else 0
            except sqlite3.Error:
                return 0

    def close(self) -> None:
        # Stesso lock di get/put/count: chiusura concorrente non puo'
        # chiudere la connessione mentre un altro thread la usa.
        with self._lock:
            if self._closed:
                return
            self._closed = True
            conn, self._conn = self._conn, None
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass


@dataclass
class CachedHttpClient:
    """Wrapper HttpClient: cache trasparente sulle GET idempotenti."""

    inner: HttpClient
    cache: HttpCache
    mode: str = "on"  # on | refresh | off
    _stats_lock: threading.Lock = field(default_factory=threading.Lock)
    _flight_guard: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False
    )
    _flights: dict[str, list[Any]] = field(
        default_factory=dict, init=False, repr=False
    )

    @property
    def stats(self) -> CacheStats:
        return self.cache.stats

    def _cacheable_request(
        self, method: str, headers: Mapping[str, str] | None
    ) -> bool:
        if self.mode == "off" or method.upper() != "GET":
            return False
        names = {str(k).lower() for k in (headers or {})}
        if names & SENSITIVE_HEADERS:
            self.cache.stats.increment("skipped_sensitive")
            return False
        return True

    def _flight_lock(self, key: str) -> threading.Lock:
        with self._flight_guard:
            entry = self._flights.get(key)
            if entry is None:
                entry = [threading.Lock(), 0]
                self._flights[key] = entry
            entry[1] += 1
            return entry[0]

    def _release_flight(self, key: str) -> None:
        with self._flight_guard:
            entry = self._flights.get(key)
            if entry is None:
                return
            entry[1] -= 1
            if entry[1] <= 0:
                self._flights.pop(key, None)

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        data: bytes | None = None,
    ) -> Any:
        cacheable = data is None and self._cacheable_request(method, headers)
        if not cacheable:
            return self.inner.request(
                url, method=method, headers=headers, data=data
            )
        # Singleflight: N thread sulla stessa GET/variante fanno una
        # sola chiamata di rete; gli altri rileggono la cache. In
        # refresh il primo riscrive e gli altri possono riusare il
        # risultato appena salvato invece di martellare il provider.
        key = cache_key(method, url, headers)
        lock = self._flight_lock(key)
        try:
            with lock:
                if self.mode == "on":
                    hit = self.cache.get(
                        method, url, variant_headers=headers
                    )
                    if hit is not None:
                        return hit
                response = self.inner.request(
                    url, method=method, headers=headers, data=data
                )
                self.cache.put(
                    method, url, response, variant_headers=headers
                )
                host = (urllib.parse.urlsplit(url).hostname or "").lower()
                if (
                    self.mode == "on"
                    and int(getattr(response, "status", 0) or 0) == 0
                    and host in {"brasilapi.com.br", "minhareceita.org"}
                ):
                    stale = self.cache.get(
                        method, url, allow_stale=True,
                        variant_headers=headers,
                    )
                    if stale is not None:
                        return stale
                return response
        finally:
            self._release_flight(key)

    def get(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, object] | None = None,
    ) -> Any:
        if params:
            query = urllib.parse.urlencode(
                {str(k): str(v) for k, v in params.items()}
            )
            sep = "&" if "?" in url else "?"
            return self.request(f"{url}{sep}{query}", method="GET", headers=headers)
        return self.request(url, method="GET", headers=headers)

    def post(
        self,
        url: str,
        data: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, object] | None = None,
        json: Mapping[str, object] | None = None,
    ) -> Any:
        # Le POST non sono idempotenti: mai in cache.
        try:
            return self.inner.post(url, data=data, headers=headers, params=params, json=json)
        except TypeError:
            # Adapter/fake legacy senza params/json: codifica qui.
            if json is not None and data is None:
                import json as _json
                data = _json.dumps(json).encode("utf-8")
                headers = {"Content-Type": "application/json", **dict(headers or {})}
            if params:
                query = urllib.parse.urlencode({str(k): str(v) for k, v in params.items()})
                url = f"{url}{'&' if '?' in url else '?'}{query}"
            return self.inner.post(url, data=data, headers=headers)

    def get_json(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, object] | None = None,
    ) -> Any:
        response = self.get(url, headers=headers, params=params)
        if not (200 <= int(getattr(response, "status", 0) or 0) < 300):
            return None
        try:
            return response.json()
        except (ValueError, AttributeError):
            return None

    def __getattr__(self, name: str) -> Any:
        # get_json/post_json/... dell'adapter reale restano raggiungibili;
        # le GET JSON passano comunque da request() dell'inner, quindi per
        # beneficiare della cache i nuovi moduli usano get()/request().
        return getattr(self.inner, name)


__all__ = [
    "CachedHttpClient",
    "CacheStats",
    "HttpCache",
    "cache_key",
    "default_cache_path",
    "redact_headers",
    "ttl_for_url",
]
