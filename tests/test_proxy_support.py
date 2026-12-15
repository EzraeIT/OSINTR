"""Supporto proxy con allowlist (opt-in): nessun accesso di rete reale.

Verifica che il proxy si attivi solo con opt-in esplicito
(``OSINTR_HTTP_PROXY`` o parametro ``proxy=``), che venga usato solo per
gli host della allowlist chiusa ``PROXY_ALLOWLIST`` e mai per target
forniti dall'utente o host fuori allowlist, e che la guardia anti-SSRF
resti attiva per tutto il resto. Le connessioni (proxy e dirette) sono
simulate con fake: nessun socket reale, nessuna chiamata verso il proxy
del VM ne' verso gli host dei provider.
"""

from __future__ import annotations

import socket
import unittest
from unittest import mock

from osintr.sources.http_client import (
    PROXY_ALLOWLIST,
    HttpClientAdapter,
    is_proxy_allowed_host,
)

PROXY_URL = "http://127.0.0.1:8080"

# Host della allowlist richiesti dal compito (devono esserci tutti).
REQUIRED_ALLOWLIST_HOSTS = {
    "generativelanguage.googleapis.com",
    "api.groq.com",
    "openrouter.ai",
    "api.virustotal.com",
    "otx.alienvault.com",
    "urlscan.io",
    "api.greynoise.io",
    "archive-api.open-meteo.com",
    "api.open-meteo.com",
    "search.censys.io",
    "app.netlas.io",
    "api.abuseipdb.com",
    "api.shodan.io",
    "api.etherscan.io",
    "free.intelx.io",
    "api.company-information.service.gov.uk",
    "api.opensanctions.org",
    "data.trade.gov",
    "api.opencorporates.com",
    "api.github.com",
    "nominatim.openstreetmap.org",
    "overpass-api.de",
}

PUBLIC_ADDR = [
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
]


class FakeResponse:
    """Risposta HTTP simulata."""

    def __init__(self, status=200, body=b'{"ok":true}', headers=()):
        self.status = status
        self._body = body
        self._headers = list(headers)

    def getheaders(self):
        return list(self._headers)

    def read(self, n=-1):
        return self._body if n < 0 else self._body[:n]


class _FakeConnectionBase:
    """Base dei fake: registra istanze e richieste, serve risposte in coda."""

    created: list = []
    # Se impostato, ``request`` solleva questa eccezione (simula un
    # fallimento di rete, es. CONNECT rifiutato o connessione diretta KO).
    fail_with: BaseException | None = None
    # Coda di risposte servite da ``getresponse`` (una per chiamata);
    # se vuota, risponde 200 con corpo JSON fittizio.
    responses: list[FakeResponse] = []

    def __init__(self, host, port, *args, **kwargs):
        self.host = host
        self.port = port
        self.requests: list[tuple] = []
        type(self).created.append(self)

    def request(self, method, url, body=None, headers=None):
        if type(self).fail_with is not None:
            raise type(self).fail_with
        self.requests.append((method, url, body, dict(headers or {})))

    def getresponse(self):
        if type(self).responses:
            return type(self).responses.pop(0)
        return FakeResponse()

    def close(self):
        pass


class FakeProxyConnection(_FakeConnectionBase):
    """Simula ``http.client.HTTP(S)Connection`` verso il proxy."""

    created: list["FakeProxyConnection"] = []
    fail_with: BaseException | None = None
    responses: list[FakeResponse] = []

    def __init__(self, host, port, timeout=None, context=None):
        super().__init__(host, port)
        self.tunnel = None

    def set_tunnel(self, host, port, headers=None):
        self.tunnel = (host, port)


class FakePinnedConnection(_FakeConnectionBase):
    """Simula ``_PinnedHTTP(S)Connection`` diretta verso l'IP validato."""

    created: list["FakePinnedConnection"] = []
    fail_with: BaseException | None = None
    responses: list[FakeResponse] = []

    def __init__(self, host, port, ip, timeout, context=None):
        super().__init__(host, port)
        self.ip = ip


def _reset_fakes():
    for cls in (FakeProxyConnection, FakePinnedConnection):
        cls.created.clear()
        cls.fail_with = None
        cls.responses = []


def _client(**kwargs):
    kwargs.setdefault("timeout", 1)
    kwargs.setdefault("retries", 0)
    kwargs.setdefault("retry_delay", 0)
    kwargs.setdefault("delay", 0)
    # Ambiente vuoto: nessun opt-in accidentale dall'ambiente reale.
    kwargs.setdefault("environ", {})
    return HttpClientAdapter(**kwargs)


class TestProxyOptIn(unittest.TestCase):
    def test_spento_di_default(self):
        client = _client()
        self.assertIsNone(client.proxy_url)
        self.assertFalse(client.proxy_enabled)

    def test_opt_in_via_variabile_ambiente(self):
        client = _client(environ={"OSINTR_HTTP_PROXY": PROXY_URL})
        self.assertTrue(client.proxy_enabled)
        self.assertEqual(client.proxy_url, PROXY_URL)
        self.assertEqual((client._proxy_host, client._proxy_port), ("127.0.0.1", 8080))

    def test_porta_di_default_8080(self):
        client = _client(environ={"OSINTR_HTTP_PROXY": "http://proxy.local"})
        self.assertEqual((client._proxy_host, client._proxy_port), ("proxy.local", 8080))

    def test_variabile_vuota_non_attiva(self):
        client = _client(environ={"OSINTR_HTTP_PROXY": "   "})
        self.assertFalse(client.proxy_enabled)

    def test_parametro_esplicito_vince_sulla_variabile(self):
        client = _client(
            proxy="http://127.0.0.1:9999",
            environ={"OSINTR_HTTP_PROXY": "http://proxy.local:3128"},
        )
        self.assertEqual((client._proxy_host, client._proxy_port), ("127.0.0.1", 9999))

    def test_parametro_vuoto_disattiva_anche_con_variabile(self):
        client = _client(proxy="", environ={"OSINTR_HTTP_PROXY": PROXY_URL})
        self.assertFalse(client.proxy_enabled)

    def test_url_proxy_non_validi_rifiutati(self):
        for bad in (
            "https://proxy.local:8080",  # proxy https non supportato
            "socks5://proxy.local:1080",
            "http://user:pass@proxy.local:8080",  # credenziali vietate
            "http://",  # host mancante
            "http://proxy.local:99999",  # porta fuori intervallo
            "http://proxy.local:abc",  # porta non numerica
            "ftp://proxy.local:21",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                _client(proxy=bad)


class TestProxyAllowlist(unittest.TestCase):
    def test_contiene_tutti_gli_host_richiesti(self):
        missing = REQUIRED_ALLOWLIST_HOSTS - PROXY_ALLOWLIST
        self.assertEqual(missing, set())

    def test_host_utente_e_altri_host_non_in_allowlist(self):
        for host in (
            "example.com",
            "sito-vittima.example",
            "target-scansione.it",
            "www.google.com",  # solo link in output, mai chiamato: fuori
            "api.evil.com",
        ):
            self.assertFalse(is_proxy_allowed_host(host), host)

    def test_match_esatto_senza_wildcard(self):
        self.assertTrue(is_proxy_allowed_host("API.GROQ.COM"))  # maiuscole ok
        self.assertTrue(is_proxy_allowed_host("api.groq.com."))  # punto finale ok
        self.assertFalse(is_proxy_allowed_host("evil-api.groq.com"))
        self.assertFalse(is_proxy_allowed_host("api.groq.com.evil.com"))
        self.assertFalse(is_proxy_allowed_host("notapi.groq.com"))


class TestProxyRouting(unittest.TestCase):
    """Instradamento reale (con connessioni simulate, mai rete vera)."""

    def setUp(self):
        _reset_fakes()

    def _patch_proxy(self):
        for target in ("http.client.HTTPConnection", "http.client.HTTPSConnection"):
            patcher = mock.patch(target, FakeProxyConnection)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _patch_direct(self):
        for target in (
            "osintr.sources.http_client._PinnedHTTPConnection",
            "osintr.sources.http_client._PinnedHTTPSConnection",
        ):
            patcher = mock.patch(target, FakePinnedConnection)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_proxy_usato_per_host_in_allowlist_https(self):
        self._patch_proxy()
        client = _client(proxy=PROXY_URL)
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            side_effect=AssertionError("il proxy risolve il DNS, non il client"),
        ):
            resp = client.get("https://api.groq.com/openai/v1/models")
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(FakeProxyConnection.created), 1)
        conn = FakeProxyConnection.created[0]
        self.assertEqual((conn.host, conn.port), ("127.0.0.1", 8080))
        # CONNECT verso l'host di destinazione (TLS con SNI di api.groq.com).
        self.assertEqual(conn.tunnel, ("api.groq.com", 443))
        # Request-target in forma origin (non assoluta) per HTTPS via proxy.
        self.assertEqual(len(conn.requests), 1)
        method, target, body, _headers = conn.requests[0]
        self.assertEqual((method, target, body), ("GET", "/openai/v1/models", None))

    def test_proxy_usato_per_host_in_allowlist_http(self):
        self._patch_proxy()
        client = _client(proxy=PROXY_URL)
        resp = client.get("http://ip-api.com/json/8.8.8.8")
        self.assertEqual(resp.status, 200)
        conn = FakeProxyConnection.created[0]
        self.assertEqual((conn.host, conn.port), ("127.0.0.1", 8080))
        self.assertIsNone(conn.tunnel)  # niente CONNECT per HTTP in chiaro
        # Per un proxy HTTP in chiaro la request-target e' l'URL assoluto.
        self.assertEqual(conn.requests[0][1], "http://ip-api.com/json/8.8.8.8")

    def test_post_via_proxy(self):
        self._patch_proxy()
        client = _client(proxy=PROXY_URL)
        resp = client.post(
            "https://generativelanguage.googleapis.com/v1beta/models/x:generateContent",
            data=b"{}",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(resp.status, 200)
        conn = FakeProxyConnection.created[0]
        self.assertEqual(conn.tunnel, ("generativelanguage.googleapis.com", 443))
        method, target, body, _headers = conn.requests[0]
        self.assertEqual(
            (method, target, body),
            ("POST", "/v1beta/models/x:generateContent", b"{}"),
        )

    def test_senza_opt_in_host_in_allowlist_va_diretto(self):
        # Senza proxy: la chiamata a un host in allowlist usa la connessione
        # diretta "pinned" all'IP pubblico, mai il proxy.
        self._patch_direct()
        client = _client()
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=PUBLIC_ADDR,
        ):
            resp = client.get("https://api.groq.com/openai/v1/models")
        self.assertEqual(resp.status, 200)
        self.assertEqual(FakeProxyConnection.created, [])
        self.assertEqual(len(FakePinnedConnection.created), 1)
        pinned = FakePinnedConnection.created[0]
        self.assertEqual(pinned.host, "api.groq.com")
        self.assertEqual(pinned.ip, "93.184.216.34")

    def test_host_fuori_allowlist_mai_via_proxy(self):
        self._patch_proxy()
        self._patch_direct()
        FakePinnedConnection.fail_with = OSError("connessione diretta KO (simulata)")
        client = _client(proxy=PROXY_URL)
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=PUBLIC_ADDR,
        ) as getaddrinfo:
            resp = client.get("https://example.com/")
        self.assertEqual(resp.status, 0)  # errore di rete, non via proxy
        # Nessuna connessione verso il proxy: l'host non e' in allowlist.
        self.assertEqual(FakeProxyConnection.created, [])
        # La chiamata e' andata diretta (DNS locale + connessione pinned).
        self.assertEqual(len(FakePinnedConnection.created), 1)
        self.assertEqual(FakePinnedConnection.created[0].host, "example.com")
        getaddrinfo.assert_called_once()
        self.assertEqual(getaddrinfo.call_args.args[0], "example.com")

    def test_target_utente_mai_via_proxy(self):
        self._patch_proxy()
        client = _client(proxy=PROXY_URL)
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            side_effect=socket.gaierror(-2, "Name or service not known"),
        ) as getaddrinfo:
            resp = client.get("https://sito-vittima.example/pagina")
        self.assertEqual(resp.status, 0)
        self.assertIn("DNS", resp.error)
        self.assertEqual(FakeProxyConnection.created, [])  # mai toccato il proxy
        getaddrinfo.assert_called_once()
        self.assertEqual(getaddrinfo.call_args.args[0], "sito-vittima.example")

    def test_guardia_ssrf_attiva_anche_con_proxy(self):
        self._patch_proxy()
        client = _client(proxy=PROXY_URL)
        private_addr = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ]
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=private_addr,
        ):
            resp = client.get("https://example.com/")
        self.assertEqual(resp.status, 0)
        self.assertIn("sicurezza", resp.error.lower())
        self.assertEqual(FakeProxyConnection.created, [])  # bloccato prima del proxy

    def test_redirect_da_allowlist_a_host_esterno_va_diretto(self):
        self._patch_proxy()
        self._patch_direct()
        FakeProxyConnection.responses = [
            FakeResponse(302, b"", [("Location", "https://example.com/x")]),
        ]
        FakePinnedConnection.fail_with = OSError("connessione diretta KO (simulata)")
        client = _client(proxy=PROXY_URL)
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=PUBLIC_ADDR,
        ) as getaddrinfo:
            resp = client.get("https://api.groq.com/openai/v1/models")
        self.assertEqual(resp.status, 0)
        # Un solo hop via proxy (il primo); il redirect esce dalla allowlist.
        self.assertEqual(len(FakeProxyConnection.created), 1)
        self.assertEqual(
            FakeProxyConnection.created[0].tunnel, ("api.groq.com", 443)
        )
        self.assertEqual(len(FakePinnedConnection.created), 1)
        self.assertEqual(FakePinnedConnection.created[0].host, "example.com")
        getaddrinfo.assert_called_once()
        self.assertEqual(getaddrinfo.call_args.args[0], "example.com")

    def test_redirect_tra_host_in_allowlist_resta_sul_proxy(self):
        self._patch_proxy()
        FakeProxyConnection.responses = [
            FakeResponse(302, b"", [("Location", "/altra")]),
            FakeResponse(200, b'{"ok":true}'),
        ]
        client = _client(proxy=PROXY_URL)
        resp = client.get("https://api.groq.com/openai/v1/models")
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(FakeProxyConnection.created), 2)
        for conn in FakeProxyConnection.created:
            self.assertEqual((conn.host, conn.port), ("127.0.0.1", 8080))
            self.assertEqual(conn.tunnel, ("api.groq.com", 443))
        self.assertEqual(FakeProxyConnection.created[1].requests[0][1], "/altra")

    def test_fallimento_proxy_errore_di_rete_tradotto(self):
        self._patch_proxy()
        FakeProxyConnection.fail_with = OSError(
            "Tunnel connection failed: 502 Bad Gateway"
        )
        client = _client(proxy=PROXY_URL)
        resp = client.get("https://api.groq.com/openai/v1/models")
        self.assertEqual(resp.status, 0)
        self.assertTrue(resp.error)  # messaggio tradotto, non eccezione
        self.assertIn("Tunnel connection failed", resp.error_detail)


if __name__ == "__main__":
    unittest.main()
