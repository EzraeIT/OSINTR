"""Minimal HTTP port used by sources and scanners."""

from __future__ import annotations

from typing import Mapping, Protocol, Sequence


class HttpResponse(Protocol):
    """Response shape exposed to the application layer (read-only members)."""

    @property
    def url(self) -> str: ...

    @property
    def status(self) -> int: ...

    @property
    def headers(self) -> Mapping[str, str]: ...

    @property
    def body(self) -> bytes: ...

    @property
    def set_cookies(self) -> Sequence[str]: ...

    @property
    def error(self) -> str: ...

    @property
    def ok(self) -> bool: ...

    @property
    def text(self) -> str: ...

    def json(self) -> object: ...


class HttpClient(Protocol):
    """Safe HTTP operations; implementations own DNS, TLS and redirects."""

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        data: bytes | None = None,
    ) -> HttpResponse: ...

    def get(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, object] | None = None,
    ) -> HttpResponse: ...

    def post(
        self,
        url: str,
        data: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse: ...
