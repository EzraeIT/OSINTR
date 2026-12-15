"""Fake HTTP client and process runner implementing the runtime ports.

``FakeHttp`` serves canned responses (exact or prefix routes) and JSON-RPC
handlers; no socket is ever opened.  It is used by the offline tests, the
``selftest`` command and the demo case.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from os import PathLike
from typing import Any, Callable, Mapping, Optional, Sequence

from ..ports.processes import ProcessResult


@dataclass
class FakeResponse:
    url: str
    status: int
    headers: Mapping[str, str]
    body: bytes
    set_cookies: Sequence[str] = field(default_factory=list)
    error: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8", "replace"))


class FakeHttp:
    """Port-compatible HTTP double with route and JSON-RPC registration."""

    def __init__(self) -> None:
        self.routes: list[tuple[str, FakeResponse]] = []
        self.rpc_handlers: dict[str, Callable[[str, list[Any]], object]] = {}
        self.dynamic: list[tuple[str, Callable[[str], Any]]] = []
        self.calls: list[str] = []
        self.delay = 0.0

    # -- registration -------------------------------------------------------
    def add(
        self,
        prefix: str,
        body: Any,
        status: int = 200,
        headers: Optional[Mapping[str, str]] = None,
        cookies: Optional[list[str]] = None,
        exact: bool = True,
    ) -> None:
        if isinstance(body, bytes):
            raw = body
        elif isinstance(body, str):
            raw = body.encode()
        else:
            raw = json.dumps(body).encode()
        response = FakeResponse(
            prefix,
            status,
            {k.lower(): v for k, v in (headers or {}).items()},
            raw,
            list(cookies or []),
        )
        self.routes.append((("=" + prefix) if exact else prefix, response))

    def add_dynamic(self, prefix: str, producer: Callable[[str], Any]) -> None:
        """Serve ``producer(url)`` (JSON-serializable) for URLs starting with prefix."""

        self.dynamic.append((prefix, producer))

    def add_rpc(
        self, url_prefix: str, handler: Callable[[str, list[Any]], object]
    ) -> None:
        self.rpc_handlers[url_prefix] = handler

    # -- port ---------------------------------------------------------------
    def _lookup(self, url: str) -> FakeResponse:
        for prefix, producer in self.dynamic:
            if url.startswith(prefix):
                return FakeResponse(url, 200, {}, json.dumps(producer(url)).encode())
        for prefix, response in sorted(self.routes, key=lambda item: -len(item[0])):
            matched = (
                prefix[1:] == url if prefix.startswith("=") else url.startswith(prefix)
            )
            if matched:
                return FakeResponse(
                    url,
                    response.status,
                    dict(response.headers),
                    response.body,
                    list(response.set_cookies),
                )
        return FakeResponse(url, 404, {}, b"", [], error="404 (fake)")

    def get(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, object] | None = None,
    ) -> FakeResponse:
        if params:
            from urllib.parse import urlencode

            url = url + ("&" if "?" in url else "?") + urlencode(params, doseq=True)
        self.calls.append("GET " + url)
        return self._lookup(url)

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        data: bytes | None = None,
    ) -> FakeResponse:
        return (
            self.post(url, data, headers)
            if method == "POST"
            else self.get(url, headers)
        )

    def post(
        self,
        url: str,
        data: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> FakeResponse:
        payload: dict[str, Any] = {}
        try:
            payload = json.loads(data or b"{}")
        except ValueError:
            payload = {}
        self.calls.append(f"POST {url} {payload.get('method')}")
        for prefix, handler in self.rpc_handlers.items():
            if url.startswith(prefix):
                result = handler(payload.get("method", ""), payload.get("params", []))
                body = json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "result": result}
                ).encode()
                return FakeResponse(url, 200, {}, body)
        found = self._lookup(url)
        return found


class FakeRunner:
    """Process runner double returning canned results per executable name."""

    def __init__(self, outputs: Optional[Mapping[str, ProcessResult]] = None) -> None:
        self.outputs = dict(outputs or {})
        self.commands: list[list[str]] = []

    def run(
        self,
        command: Sequence[str | PathLike[str]],
        *,
        timeout: float,
        label: str = "",
        cwd: str | PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        cmd = [str(item) for item in command]
        self.commands.append(cmd)
        if cmd[0] in self.outputs:
            return self.outputs[cmd[0]]
        return ProcessResult(tuple(cmd), None, error="FileNotFoundError: not installed")


# -- Doppi ermetici: nessuna rete, nessun processo ---------------------------
# InfrastructureSources di default usa resolver DNS di sistema, probe TLS
# reale, zone transfer reale e SubprocessRunner (whois/theHarvester).
# Nei test offline vanno sempre sostituiti: in CI il DNS risolve davvero
# (es. example.com -> IP globale) e fonti keyless come GreyNoise passano
# da "skipped" (nessun IP) a "ok" (404 = IP non osservato), rompendo le
# asserzioni che localmente, dietro proxy/CGNAT, sembravano stabili.

def hermetic_dns_resolver(domain: str, record_type: str, timeout: float) -> tuple:
    """Nessun record, sempre: il DNS di sistema non viene mai interrogato."""
    return ()


def hermetic_host_resolver(host: str) -> str:
    raise OSError(
        f"risoluzione fittizia disabilitata per {host}: "
        "test ermetico, nessuna rete"
    )


def hermetic_tls_probe(domain: str, timeout: float) -> Mapping[str, Any]:
    raise OSError(
        "destinazione TLS non consentita: probe fittizio disabilitato, "
        "test ermetico, nessuna rete"
    )


def hermetic_zone_transfer_probe(
    nameserver: str, domain: str, timeout: float
) -> tuple:
    raise OSError(
        "trasferimento di zona fittizio disabilitato: "
        "test ermetico, nessuna rete"
    )


def hermetic_infrastructure_kwargs() -> dict[str, Any]:
    """Kwargs per InfrastructureSources senza rete ne' processi reali."""
    return {
        "process_runner": FakeRunner(),
        "dns_resolver": hermetic_dns_resolver,
        "tls_probe": hermetic_tls_probe,
        "zone_transfer_probe": hermetic_zone_transfer_probe,
        "host_resolver": hermetic_host_resolver,
    }
