"""DNS-over-HTTPS e guardia anti-SSRF contro IP CGNAT (10 dicembre 2026).

Contesto: il resolver DNS di sistema di questa macchina risolve ogni host
in indirizzi CGNAT 198.18.x.x (proxy di egresso). Quegli IP non sono gli
indirizzi reali dei servizi: trattarli come reali ha prodotto un'analisi
AI falsa su banca-esempio.com.br ("25 domini su IP sequenziali"). I test qui
verificano, senza rete reale salvo i test live esplicitamente attivati:

- gli IP CGNAT (198.18.0.0/15) e gli IP non globali sono "non verificabili":
  scartati, mai usati come indirizzi reali, segnalati in italiano;
- la risoluzione DoH (Google, poi Cloudflare) restituisce l'IP reale e
  scarta il CGNAT;
- il client HTTP ritenta via DoH quando il DNS di sistema restituisce
  solo CGNAT, e instrada via proxy gli host dello scanner (VirusTotal
  www.virustotal.com, OTX, DoH, backend S3 OFAC).

Test live (solo con ``OSINTR_LIVE_TESTS=1`` e proxy di egresso attivo):
DoH live su banca-esempio.com.br (IP reale atteso 93.184.216.34, mai
198.18.x.x), VirusTotal e OTX live via scanner con le chiavi in config
(lette da ``Config``, mai stampate), download OFAC live via proxy.
Esecuzione live: ``OSINTR_LIVE_TESTS=1 OSINTR_HTTP_PROXY=http://hatch-egress-proxy:3128 python3 -m unittest tests.test_doh -v``
"""

from __future__ import annotations

import json
import os
import socket
import tempfile
import unittest
from unittest import mock

from osintr.sources._common import verifica_ip
from osintr.sources.doh import DohResult, doh_lookup, resolve_doh, resolve_domain
from osintr.sources.http_client import (
    PROXY_ALLOWLIST,
    CGNAT_NETWORK,
    HttpClientAdapter,
    HttpSecurityError,
    UnverifiableDnsError,
    _public_ip,
    _resolve_public,
    classify_ip,
    is_cgnat_ip,
    is_verifiable_ip,
)
from osintr.testing.fakes import FakeHttp

LIVE = os.environ.get("OSINTR_LIVE_TESTS") == "1"
PROXY_URL = "http://127.0.0.1:8080"

REAL_IP = "93.184.216.34"  # banca-esempio.com.br reale (Wix), verificato 10 dic 2026
CGNAT_IP = "198.18.98.252"  # IP del proxy, restituito dal DNS di sistema
CGNAT_IP2 = "198.19.0.7"

GOOGLE_DOH_URL = "https://dns.google/resolve?name=banca-esempio.com.br&type=1"
CLOUDFLARE_DOH_URL = "https://cloudflare-dns.com/dns-query?name=banca-esempio.com.br&type=1"


def _doh_payload(*ips: str, status: int = 0) -> dict:
    return {
        "Status": status,
        "TC": False,
        "RD": True,
        "RA": True,
        "Question": [{"name": "banca-esempio.com.br", "type": 1}],
        "Answer": [
            {"name": "banca-esempio.com.br", "type": 1, "TTL": 300, "data": ip}
            for ip in ips
        ],
    }


# ---------------------------------------------------------------------------
# IP CGNAT / non verificabili
# ---------------------------------------------------------------------------


class TestCgnatClassification(unittest.TestCase):
    def test_blocco_cgnat(self):
        self.assertEqual(str(CGNAT_NETWORK), "198.18.0.0/15")

    def test_is_cgnat_ip(self):
        for ip in ("198.18.0.1", "198.18.98.252", "198.19.255.255", "198.19.0.7"):
            self.assertTrue(is_cgnat_ip(ip), ip)
        for ip in ("198.17.255.255", "198.20.0.1", "93.184.216.34", "8.8.8.8"):
            self.assertFalse(is_cgnat_ip(ip), ip)
        self.assertFalse(is_cgnat_ip("non-un-ip"))

    def test_is_verifiable_ip(self):
        self.assertTrue(is_verifiable_ip("93.184.216.34"))
        self.assertTrue(is_verifiable_ip("8.8.8.8"))
        self.assertFalse(is_verifiable_ip("198.18.98.252"))
        self.assertFalse(is_verifiable_ip("198.19.0.7"))
        self.assertFalse(is_verifiable_ip("10.0.0.1"))
        self.assertFalse(is_verifiable_ip("127.0.0.1"))
        self.assertFalse(is_verifiable_ip("100.64.0.1"))
        self.assertFalse(is_verifiable_ip("::1"))
        self.assertFalse(is_verifiable_ip("non-un-ip"))

    def test_classify_ip(self):
        self.assertEqual(classify_ip("93.184.216.34"), "pubblico")
        self.assertEqual(classify_ip("198.18.98.252"), "cgnat")
        self.assertEqual(classify_ip("10.0.0.1"), "non-pubblico")
        self.assertEqual(classify_ip("???"), "non-valido")

    def test_public_ip_rifiuta_cgnat_con_messaggio_italiano(self):
        with self.assertRaises(HttpSecurityError) as ctx:
            _public_ip("198.18.98.252")
        msg = str(ctx.exception)
        self.assertIn("CGNAT", msg)
        self.assertIn("198.18.98.252", msg)
        self.assertIn("non consentita", msg)
        self.assertIn("DNS-over-HTTPS", msg)

    def test_public_ip_accetta_ip_reale(self):
        self.assertEqual(str(_public_ip("93.184.216.34")), "93.184.216.34")

    def test_verifica_ip_helper(self):
        ok, note = verifica_ip("93.184.216.34")
        self.assertTrue(ok)
        self.assertEqual(note, "")
        ok, note = verifica_ip("198.18.98.252")
        self.assertFalse(ok)
        self.assertIn("CGNAT", note)
        self.assertIn("non va analizzato", note)
        ok, note = verifica_ip("10.0.0.1")
        self.assertFalse(ok)
        self.assertIn("non verificabile", note)


class TestResolvePublic(unittest.TestCase):
    def _answers(self, *ips: str):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips
        ]

    def test_misto_pubblico_e_cgnat_usa_solo_il_pubblico(self):
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=self._answers(CGNAT_IP, REAL_IP),
        ):
            found = _resolve_public("banca-esempio.com.br", 443)
        self.assertEqual(found, [(socket.AF_INET, REAL_IP)])

    def test_solo_cgnat_errore_non_verificabile(self):
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=self._answers(CGNAT_IP, CGNAT_IP2),
        ):
            with self.assertRaises(UnverifiableDnsError) as ctx:
                _resolve_public("banca-esempio.com.br", 443)
        err = ctx.exception
        self.assertTrue(err.cgnat)
        self.assertEqual(err.host, "banca-esempio.com.br")
        self.assertIn("CGNAT", str(err))
        self.assertIn("non verificabili", str(err))
        self.assertIn("198.18.98.252", str(err))
        self.assertIsInstance(err, HttpSecurityError)

    def test_solo_privato_errore_non_verificabile(self):
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=self._answers("127.0.0.1"),
        ):
            with self.assertRaises(UnverifiableDnsError) as ctx:
                _resolve_public("example.com", 443)
        self.assertFalse(ctx.exception.cgnat)
        self.assertIn("non e' verificabile", str(ctx.exception))
        self.assertIn("127.0.0.1", str(ctx.exception))


# ---------------------------------------------------------------------------
# Modulo DoH (HTTP fittizio, nessuna rete)
# ---------------------------------------------------------------------------


class TestDohMock(unittest.TestCase):
    def test_restituisce_ip_reale_e_scarta_cgnat(self):
        http = FakeHttp()
        http.add(GOOGLE_DOH_URL, _doh_payload(REAL_IP, CGNAT_IP))
        result = resolve_doh("banca-esempio.com.br", "A", http)
        self.assertTrue(result.ok)
        self.assertEqual(result.addresses, [REAL_IP])
        self.assertEqual(result.non_verificabili, [CGNAT_IP])
        self.assertEqual(result.provider, "Google")
        self.assertNotIn(CGNAT_IP, result.addresses)

    def test_solo_cgnat_errore_non_verificabile(self):
        http = FakeHttp()
        http.add(GOOGLE_DOH_URL, _doh_payload(CGNAT_IP, CGNAT_IP2))
        result = resolve_doh("banca-esempio.com.br", "A", http)
        self.assertFalse(result.ok)
        self.assertEqual(result.addresses, [])
        self.assertEqual(result.non_verificabili, [CGNAT_IP, CGNAT_IP2])
        self.assertIn("non verificabili", result.error)
        self.assertIn("CGNAT", result.error)

    def test_fallback_google_cloudflare(self):
        http = FakeHttp()
        # Google irraggiungibile (nessuna rotta -> FakeHttp risponde 404):
        # la risoluzione passa a Cloudflare e riesce.
        http.add(CLOUDFLARE_DOH_URL, _doh_payload(REAL_IP))
        result = resolve_doh("banca-esempio.com.br", "A", http)
        self.assertTrue(result.ok)
        self.assertEqual(result.addresses, [REAL_IP])
        self.assertEqual(result.provider, "Cloudflare")

    def test_provider_forzato(self):
        http = FakeHttp()
        http.add(CLOUDFLARE_DOH_URL, _doh_payload(REAL_IP))
        result = resolve_doh("banca-esempio.com.br", "A", http, provider="Cloudflare")
        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "Cloudflare")
        result_bad = resolve_doh("banca-esempio.com.br", "A", http, provider="Inesistente")
        self.assertFalse(result_bad.ok)
        self.assertIn("sconosciuto", result_bad.error)

    def test_nxdomain_definitivo_senza_fallback(self):
        http = FakeHttp()
        http.add(
            "https://dns.google/resolve?name=inesistente-xyz.example&type=1",
            _doh_payload(status=3),
        )
        result = resolve_doh("inesistente-xyz.example", "A", http)
        self.assertFalse(result.ok)
        self.assertIn("NXDOMAIN", result.error)
        # Cloudflare non viene chiamato: una sola chiamata registrata.
        self.assertEqual(len(http.calls), 1)

    def test_dominio_non_valido_nessuna_chiamata(self):
        http = FakeHttp()
        result = resolve_doh("???", "A", http)
        self.assertFalse(result.ok)
        self.assertIn("dominio non valido", result.error)
        self.assertEqual(http.calls, [])

    def test_tipo_record_non_supportato(self):
        http = FakeHttp()
        result = resolve_doh("banca-esempio.com.br", "SRV", http)
        self.assertFalse(result.ok)
        self.assertIn("non supportato", result.error)
        self.assertEqual(http.calls, [])

    def test_risposta_non_json_errore_italiano(self):
        http = FakeHttp()
        http.add(GOOGLE_DOH_URL, b"non-json", status=200)
        http.add(CLOUDFLARE_DOH_URL, b"non-json", status=200)
        result = resolve_doh("banca-esempio.com.br", "A", http)
        self.assertFalse(result.ok)
        self.assertIn("non valida", result.error)

    def test_timeout_rete_errore_italiano(self):
        http = FakeHttp()
        resp = http._lookup("https://inesistente.invalid/")
        resp.status = 0
        resp.error = "TimeoutError: timed out"

        class _TimeoutHttp:
            def get(self, url, headers=None, params=None):
                return resp

        result = resolve_doh("banca-esempio.com.br", "A", _TimeoutHttp())
        self.assertFalse(result.ok)
        self.assertIn("non è raggiungibile", result.error)

    def test_doh_lookup_dict(self):
        http = FakeHttp()
        http.add(GOOGLE_DOH_URL, _doh_payload(REAL_IP, CGNAT_IP))
        out = doh_lookup("banca-esempio.com.br", http)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["indirizzi"], [REAL_IP])
        self.assertEqual(out["indirizzi_non_verificabili"], [CGNAT_IP])
        self.assertIn("DNS-over-HTTPS", out["fonte"])
        self.assertIn("CGNAT", out["_nota"])
        self.assertEqual(json.dumps(out)[:1], "{")  # serializzabile

    def test_resolve_domain_scorciatoia(self):
        http = FakeHttp()
        http.add(GOOGLE_DOH_URL, _doh_payload(REAL_IP))
        result = resolve_domain("banca-esempio.com.br", http)
        self.assertTrue(result.ok)
        self.assertEqual(result.addresses, [REAL_IP])
        self.assertIsInstance(result, DohResult)


# ---------------------------------------------------------------------------
# Proxy: host dello scanner in allowlist + instradamento via proxy
# ---------------------------------------------------------------------------


class TestScannerHostsInAllowlist(unittest.TestCase):
    def test_host_scanner_in_allowlist(self):
        for host in (
            "www.virustotal.com",  # API v3 reale (non api.virustotal.com)
            "api.virustotal.com",
            "otx.alienvault.com",
            "urlscan.io",
            "dns.google",
            "cloudflare-dns.com",
            "www.treasury.gov",
            "sanctionslistservice.ofac.treas.gov",
            "wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com",
        ):
            self.assertIn(host, PROXY_ALLOWLIST, host)


class _FakeResponse:
    def __init__(self, status=200, body=b'{"ok":true}', headers=()):
        self.status = status
        self._body = body
        self._headers = list(headers)

    def getheaders(self):
        return list(self._headers)

    def read(self, n=-1):
        return self._body if n < 0 else self._body[:n]


class _FakeProxyConnection:
    created: list = []
    responses: list = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host = host
        self.port = port
        self.requests: list = []
        self.tunnel = None
        type(self).created.append(self)

    def set_tunnel(self, host, port, headers=None):
        self.tunnel = (host, port)

    def request(self, method, url, body=None, headers=None):
        self.requests.append((method, url, body, dict(headers or {})))

    def getresponse(self):
        if type(self).responses:
            return type(self).responses.pop(0)
        return _FakeResponse()

    def close(self):
        pass


class _FakePinnedConnection:
    created: list = []

    def __init__(self, host, port, ip, timeout, context=None):
        self.host = host
        self.port = port
        self.ip = ip
        self.requests: list = []
        type(self).created.append(self)

    def request(self, method, url, body=None, headers=None):
        self.requests.append((method, url, body, dict(headers or {})))

    def getresponse(self):
        return _FakeResponse()

    def close(self):
        pass


def _client(**kwargs):
    kwargs.setdefault("timeout", 5)
    kwargs.setdefault("retries", 0)
    kwargs.setdefault("retry_delay", 0)
    kwargs.setdefault("delay", 0)
    kwargs.setdefault("environ", {})
    return HttpClientAdapter(**kwargs)


class TestProxyRoutingScannerHosts(unittest.TestCase):
    """VirusTotal / OTX / DoH / OFAC-S3 passano dal proxy (connessioni simulate)."""

    def setUp(self):
        _FakeProxyConnection.created.clear()
        _FakeProxyConnection.responses = []
        _FakePinnedConnection.created.clear()

    def _patch_proxy(self):
        for target in ("http.client.HTTPConnection", "http.client.HTTPSConnection"):
            patcher = mock.patch(target, _FakeProxyConnection)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_virustotal_www_via_proxy(self):
        self._patch_proxy()
        client = _client(proxy=PROXY_URL)
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            side_effect=AssertionError("il proxy risolve il DNS, non il client"),
        ):
            resp = client.get(
                "https://www.virustotal.com/api/v3/domains/example.com",
                headers={"x-apikey": "TEST-KEY-NON-REALE"},
            )
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(_FakeProxyConnection.created), 1)
        conn = _FakeProxyConnection.created[0]
        self.assertEqual(conn.tunnel, ("www.virustotal.com", 443))
        self.assertEqual(conn.requests[0][1], "/api/v3/domains/example.com")

    def test_otx_via_proxy(self):
        self._patch_proxy()
        client = _client(proxy=PROXY_URL)
        resp = client.get(
            "https://otx.alienvault.com/api/v1/indicators/domain/example.com/general"
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(
            _FakeProxyConnection.created[0].tunnel, ("otx.alienvault.com", 443)
        )

    def test_doh_google_via_proxy(self):
        self._patch_proxy()
        client = _client(proxy=PROXY_URL)
        resp = client.get("https://dns.google/resolve?name=example.com&type=1")
        self.assertEqual(resp.status, 200)
        self.assertEqual(_FakeProxyConnection.created[0].tunnel, ("dns.google", 443))

    def test_ofac_s3_via_proxy(self):
        self._patch_proxy()
        client = _client(proxy=PROXY_URL)
        resp = client.get(
            "https://wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com/Published/x/SDN.CSV"
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(
            _FakeProxyConnection.created[0].tunnel,
            ("wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com", 443),
        )


class TestHttpClientDohFallback(unittest.TestCase):
    """DNS di sistema solo-CGNAT -> fallback DoH via proxy -> IP reale."""

    def setUp(self):
        _FakeProxyConnection.created.clear()
        _FakeProxyConnection.responses = [
            _FakeResponse(200, json.dumps(_doh_payload(REAL_IP)).encode())
        ]
        _FakePinnedConnection.created.clear()

    def _patch_all(self):
        for target in ("http.client.HTTPConnection", "http.client.HTTPSConnection"):
            patcher = mock.patch(target, _FakeProxyConnection)
            patcher.start()
            self.addCleanup(patcher.stop)
        for target in (
            "osintr.sources.http_client._PinnedHTTPConnection",
            "osintr.sources.http_client._PinnedHTTPSConnection",
        ):
            patcher = mock.patch(target, _FakePinnedConnection)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_fallback_doh_con_proxy_restituisce_ip_reale(self):
        self._patch_all()
        client = _client(proxy=PROXY_URL)
        cgnat_answers = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (CGNAT_IP, 443))
        ]

        def fake_getaddrinfo(host, port, *args, **kwargs):
            # Il DNS di sistema risolve tutto in CGNAT; dns.google non deve
            # mai arrivarci (passa dal proxy).
            self.assertNotEqual(host, "dns.google")
            return cgnat_answers

        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            side_effect=fake_getaddrinfo,
        ):
            resp = client.get("https://banca-esempio.com.br/")
        self.assertEqual(resp.status, 200)
        # Un hop DoH via proxy + la connessione diretta all'IP reale.
        self.assertEqual(len(_FakeProxyConnection.created), 1)
        self.assertEqual(
            _FakeProxyConnection.created[0].tunnel, ("dns.google", 443)
        )
        self.assertEqual(len(_FakePinnedConnection.created), 1)
        pinned = _FakePinnedConnection.created[0]
        self.assertEqual(pinned.host, "banca-esempio.com.br")
        self.assertEqual(pinned.ip, REAL_IP)  # mai l'IP CGNAT

    def test_senza_proxy_e_doh_irraggiungibile_errore_non_ip_falso(self):
        for target in (
            "osintr.sources.http_client._PinnedHTTPConnection",
            "osintr.sources.http_client._PinnedHTTPSConnection",
        ):
            patcher = mock.patch(target, _FakePinnedConnection)
            patcher.start()
            self.addCleanup(patcher.stop)
        client = _client()  # nessun proxy: DoH diretta cade sullo stesso DNS CGNAT
        cgnat_answers = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (CGNAT_IP, 443))
        ]
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=cgnat_answers,
        ):
            resp = client.get("https://banca-esempio.com.br/")
        self.assertEqual(resp.status, 0)
        self.assertIn("CGNAT", resp.error_detail)
        self.assertEqual(_FakePinnedConnection.created, [])  # nessuna connessione all'IP falso


# ---------------------------------------------------------------------------
# Test live (solo OSINTR_LIVE_TESTS=1, proxy di egresso, chiavi in config)
# ---------------------------------------------------------------------------


@unittest.skipUnless(LIVE, "test live: serve OSINTR_LIVE_TESTS=1")
class TestLiveDoh(unittest.TestCase):
    def test_banca_esempio_ip_reale_non_cgnat(self):
        from osintr.sources.http_client import HttpClientAdapter as _Adapter

        http = _Adapter(timeout=25, retries=1, delay=0)
        result = resolve_doh("banca-esempio.com.br", "A", http)
        self.assertTrue(result.ok, f"DoH fallita: {result.error}")
        self.assertIn(REAL_IP, result.addresses)
        for ip in result.addresses:
            self.assertFalse(is_cgnat_ip(ip), f"indirizzo CGNAT tra i reali: {ip}")
            self.assertTrue(is_verifiable_ip(ip))
        self.assertEqual(result.provider, "Google")

    def test_http_client_fallback_doh_live(self):
        # Il DNS di sistema risolve banca-esempio in CGNAT: il client deve
        # superare il blocco con il fallback DoH e arrivare alla
        # connessione verso l'IP reale. Su QUESTO VM il fetch diretto non
        # puo' comunque riuscire: l'egress reindirizza ogni TCP verso
        # 198.19.0.1:3128 (verificato dal vivo: create_connection verso
        # 8.8.8.8:443, 1.1.1.1:443 e 93.184.216.34:443 finisce sempre
        # sullo stesso peer), quindi l'handshake TLS fallisce con
        # WRONG_VERSION_NUMBER. Quello che si verifica qui e' che il
        # blocco NON e' piu' il DNS CGNAT / la guardia anti-SSRF, ma
        # l'intercettazione di rete: la risoluzione DoH all'IP reale
        # funziona (vedi test_banca_esempio_ip_reale_non_cgnat).
        from osintr.sources.http_client import HttpClientAdapter as _Adapter

        http = _Adapter(timeout=25, retries=0, delay=0)
        resp = http.get("https://banca-esempio.com.br/", headers={"Accept": "text/html"})
        self.assertEqual(resp.status, 0)
        self.assertNotIn("CGNAT", resp.error_detail)
        self.assertNotIn("destinazione non consentita", resp.error_detail)
        self.assertNotIn("DNS di banca-esempio.com.br", resp.error_detail)
        self.assertIn("SSLError", resp.error_detail)


@unittest.skipUnless(LIVE, "test live: serve OSINTR_LIVE_TESTS=1")
class TestLiveScannerProviders(unittest.TestCase):
    def _http(self):
        from osintr.sources.http_client import HttpClientAdapter as _Adapter

        return _Adapter(timeout=30, retries=1, delay=0)

    def _key(self, name: str) -> str:
        from osintr.config import Config

        key = Config().api_key(name)
        if not key:
            self.skipTest(f"chiave {name} assente in config")
        return key

    def test_virustotal_scanner_dati_reali(self):
        from osintr.sources.virustotal import virustotal_lookup

        key = self._key("VIRUSTOTAL_API_KEY")
        out = virustotal_lookup(
            "banca-esempio.com.br", key, self._http(), min_interval_seconds=0.0
        )
        self.assertEqual(
            out["status"], "ok", f"VirusTotal non ok: {out.get('error')}"
        )
        self.assertTrue(out.get("trovato"))
        self.assertIn(out.get("verdetto"), ("pulito", "sospetto", "malevolo"))
        self.assertGreater(out.get("totale_motori", 0), 0)

    def test_otx_scanner_dati_reali(self):
        from osintr.sources.otx import otx_lookup

        key = self._key("OTX_API_KEY")
        out = otx_lookup("banca-esempio.com.br", key, self._http())
        self.assertEqual(out["status"], "ok", f"OTX non ok: {out.get('error')}")
        self.assertIn("numero_pulse", out)
        self.assertIsInstance(out.get("dns_passivo"), list)

    def test_urlscan_search_dati_reali(self):
        from osintr.sources.urlscan import urlscan_search

        res = urlscan_search(self._http(), "banca-esempio.com.br")
        self.assertTrue(res.ok, f"urlscan fallita: {res.status.error}")
        assert res.data is not None
        self.assertEqual(res.data["domain"], "banca-esempio.com.br")
        self.assertIn("total", res.data)

    def test_ofac_download_via_proxy(self):
        from osintr.sources.sanctions import SanctionsCache

        with tempfile.TemporaryDirectory() as tmp:
            cache = SanctionsCache()
            ok = cache.load(self._http(), tmp, max_age_h=24)
            self.assertTrue(ok, f"OFAC non caricata: {cache.source_status}")
            status = cache.source_status.get("ofac", {})
            self.assertEqual(status.get("status"), "verified")
            self.assertGreater(status.get("address_count", 0), 0)


if __name__ == "__main__":
    unittest.main()
