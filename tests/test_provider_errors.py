"""Traduzione degli errori dei provider in italiano chiaro (10 dicembre 2026).

I messaggi grezzi delle API (inglese, ``"status 403"``,
``"credits_insufficient"``) non devono finire nei JSON e nei PDF: il
messaggio visibile deve essere italiano, il testo grezzo resta nel campo
``dettaglio_tecnico`` dei metadati. Nessuna rete, nessuna chiave vera.
"""

import json
import unittest

from osintr.providers.errors import translate_provider_error
from osintr.sources._common import http_failure
from osintr.sources.infrastructure import (
    InfrastructureConfig,
    InfrastructureSources,
)
from osintr.testing.fakes import (
    FakeHttp,
    FakeResponse,
    hermetic_infrastructure_kwargs,
)

FAKE_KEY = "TEST-KEY-NON-REALE"


def _infra(http: FakeHttp, **kwargs) -> InfrastructureSources:
    return InfrastructureSources(
        http, config=InfrastructureConfig(**kwargs),
        **hermetic_infrastructure_kwargs(),
    )


class TestTranslateProviderError(unittest.TestCase):
    def test_censys_dismesso_30_settembre_2026(self):
        msg = translate_provider_error(
            "censys",
            403,
            "censys status 403 - risposta del servizio: "
            "Censys Legacy Search was decommissioned on September 30, 2026.",
        )
        self.assertIn("dismesso il 30 settembre 2026", msg)
        self.assertIn("Censys Legacy Search", msg)
        self.assertNotIn("decommissioned", msg)
        self.assertNotIn("status 403", msg)

    def test_netlas_quota_esaurita(self):
        msg = translate_provider_error(
            "netlas", 429, "netlas status 429 - risposta del servizio: quota exceeded"
        )
        self.assertIn("Quota Netlas esaurita", msg)
        self.assertIn("50 richieste", msg)
        self.assertNotIn("quota exceeded", msg)

    def test_netlas_quota_da_testo_senza_status(self):
        msg = translate_provider_error("netlas", None, "quota exceeded")
        self.assertIn("Quota Netlas esaurita", msg)

    def test_429_rate_limit(self):
        msg = translate_provider_error("shodan", 429, "shodan status 429")
        self.assertIn("Limite di richieste raggiunto", msg)
        self.assertIn("429", msg)

    def test_401_chiave_non_valida(self):
        msg = translate_provider_error("abuseipdb", 401, "abuseipdb status 401")
        self.assertIn("Chiave API non valida", msg)
        self.assertIn("--check-keys", msg)

    def test_403_accesso_negato(self):
        msg = translate_provider_error("censys", 403, "censys status 403")
        self.assertIn("Accesso negato", msg)
        self.assertNotIn("Forbidden", msg)

    def test_5xx_errore_temporaneo(self):
        msg = translate_provider_error("netlas", 503, "netlas status 503")
        self.assertIn("Errore temporaneo", msg)
        self.assertIn("Riprova tra qualche minuto", msg)

    def test_timeout_dns(self):
        msg = translate_provider_error("shodan", 0, "Name or service not known")
        self.assertIn("non è raggiungibile", msg)
        msg = translate_provider_error("shodan", 0, "timed out")
        self.assertIn("non è raggiungibile", msg)

    def test_errore_sconosciuto_resta_italiano(self):
        msg = translate_provider_error("netlas", 418, "I'm a teapot")
        self.assertIn("Errore imprevisto", msg)
        self.assertIn("Netlas", msg)
        self.assertNotIn("teapot", msg)


class TestHttpFailureTranslation(unittest.TestCase):
    """Il flusso reale: http_failure traduce e conserva il dettaglio grezzo."""

    def test_censys_403_italiano_con_dettaglio_tecnico(self):
        body = json.dumps(
            {"error": "Censys Legacy Search was decommissioned on September 30, 2026."}
        ).encode()
        res = http_failure("censys", FakeResponse("https://search.censys.io/api/v2/hosts/8.8.8.8", 403, {}, body))
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.status.status, "error")
        self.assertIn("dismesso il 30 settembre 2026", res.status.error or "")
        self.assertIn("decommissioned", res.status.metadata.get("dettaglio_tecnico", ""))
        self.assertEqual(res.status.metadata.get("http_status"), 403)

    def test_netlas_429_italiano_con_dettaglio_tecnico(self):
        body = json.dumps({"detail": "quota exceeded"}).encode()
        res = http_failure("netlas", FakeResponse("https://app.netlas.io/api/host/8.8.8.8/", 429, {}, body))
        self.assertIsNotNone(res)
        assert res is not None
        self.assertIn("Quota Netlas esaurita", res.status.error or "")
        self.assertIn("quota exceeded", res.status.metadata.get("dettaglio_tecnico", ""))

    def test_fonte_non_provider_non_tradotta(self):
        # crt.sh e simili tengono il messaggio esistente: la traduzione
        # riguarda solo i provider a pagamento/con chiave.
        body = b"Service Unavailable"
        res = http_failure("wayback", FakeResponse("https://web.archive.org/cdx", 503, {}, body))
        self.assertIsNotNone(res)
        assert res is not None
        self.assertIn("503", res.status.error or "")

    def test_censys_via_infrastructure_italiano(self):
        http = FakeHttp()
        http.add(
            "https://search.censys.io/api/v2/hosts/8.8.8.8",
            {"error": "Censys Legacy Search was decommissioned on September 30, 2026."},
            status=403,
        )
        res = _infra(http, censys_api_token=FAKE_KEY).censys("8.8.8.8")
        self.assertEqual(res.status.status, "error")
        self.assertIn("dismesso il 30 settembre 2026", res.status.error or "")
        # Il JSON (source_status) contiene il messaggio italiano...
        self.assertNotIn("decommissioned", res.status.error or "")
        # ...e il dettaglio grezzo resta nei metadati.
        self.assertIn("decommissioned", res.status.metadata.get("dettaglio_tecnico", ""))

    def test_netlas_429_via_infrastructure_italiano(self):
        http = FakeHttp()
        http.add(
            "https://app.netlas.io/api/host/8.8.8.8/",
            {"detail": "quota exceeded"},
            status=429,
        )
        res = _infra(http, netlas_api_key="TEST-KEY-NON-REALE").netlas("8.8.8.8")
        self.assertEqual(res.status.status, "error")
        self.assertIn("Quota Netlas esaurita", res.status.error or "")
        self.assertNotIn("quota exceeded", res.status.error or "")
        self.assertIn("quota exceeded", res.status.metadata.get("dettaglio_tecnico", ""))

    def test_netlas_401_italiano(self):
        http = FakeHttp()
        http.add("https://app.netlas.io/api/host/8.8.8.8/", {"detail": "unauthorized"}, status=401)
        res = _infra(http, netlas_api_key="TEST-KEY-NON-REALE").netlas("8.8.8.8")
        self.assertEqual(res.status.status, "error")
        self.assertIn("Chiave API non valida", res.status.error or "")
        self.assertIn("chiave non valida", res.status.error or "")

    def test_additional_scan_engines_aggrega_italiano(self):
        # Come nei JSON ESEMPIO: censys + netlas in errore finiscono in un
        # unico messaggio aggregato, che ora deve essere italiano.
        http = FakeHttp()
        http.add(
            "https://search.censys.io/api/v2/hosts/8.8.8.8",
            {"error": "Censys Legacy Search was decommissioned on September 30, 2026."},
            status=403,
        )
        http.add(
            "https://app.netlas.io/api/host/8.8.8.8/",
            {"detail": "quota exceeded"},
            status=429,
        )
        res = _infra(
            http, censys_api_token=FAKE_KEY, netlas_api_key="TEST-KEY-NON-REALE"
        ).additional_scan_engines("8.8.8.8")
        self.assertEqual(res.status.status, "error")
        error = res.status.error or ""
        self.assertIn("dismesso il 30 settembre 2026", error)
        self.assertIn("Quota Netlas esaurita", error)
        self.assertNotIn("decommissioned", error)
        self.assertNotIn("quota exceeded", error)


class TestTranslateProviderErrorEsteso(unittest.TestCase):
    """Copertura aggiunta: status HTTP, rete, proxy/SSRF, crediti, quota,
    servizio dismesso, modello ritirato."""

    # Frammenti inglesi grezzi che non devono mai comparire nel messaggio
    # visibile all'utente.
    RAW_FRAGMENTS = (
        "timed out",
        "TimeoutError",
        "Connection refused",
        "ConnectionRefusedError",
        "Connection reset",
        "Name or service not known",
        "Temporary failure in name resolution",
        "gaierror",
        "ProxyError",
        "SSLError",
        "certificate verify failed",
        "credits_insufficient",
        "insufficient_quota",
        "model_not_found",
        "decommissioned",
        "discontinued",
        "status 400",
        "status 401",
        "status 402",
        "status 403",
        "status 404",
        "status 407",
        "status 429",
        "status 500",
        "status 502",
        "status 503",
        "status 504",
        "security:",
    )

    def assert_italiano(self, msg, raw=""):
        for fragment in self.RAW_FRAGMENTS:
            self.assertNotIn(fragment, msg, f"frammento grezzo in: {msg!r} (da {raw!r})")
        # Il messaggio visibile deve essere italiano: niente testo grezzo
        # del provider e niente "status NNN" senza spiegazione.
        self.assertNotIn(raw, msg)

    def test_400_richiesta_rifiutata(self):
        msg = translate_provider_error("shodan", 400, "shodan status 400")
        self.assertIn("Richiesta rifiutata", msg)
        self.assertIn("400", msg)
        self.assert_italiano(msg, "shodan status 400")

    def test_402_generico_crediti_non_netlas(self):
        msg = translate_provider_error(
            "shodan", 402, "Payment Required: free credits exhausted"
        )
        self.assertIn("Crediti", msg)
        self.assertIn("402", msg)
        self.assert_italiano(msg, "Payment Required")

    def test_407_proxy(self):
        msg = translate_provider_error(
            "shodan", 407, "Proxy Authentication Required"
        )
        self.assertIn("proxy", msg.lower())
        self.assertIn("407", msg)
        self.assert_italiano(msg, "Proxy Authentication Required")

    def test_500_generico(self):
        msg = translate_provider_error("netlas", 500, "netlas status 500")
        self.assertIn("Errore temporaneo", msg)
        self.assertIn("Riprova tra qualche minuto", msg)

    def test_502_503_504_specifici(self):
        for code in (502, 503, 504):
            msg = translate_provider_error("shodan", code, f"shodan status {code}")
            self.assertIn("Errore temporaneo", msg)
            self.assertIn(str(code), msg)
            self.assertIn("Riprova tra qualche minuto", msg)
            self.assert_italiano(msg, f"shodan status {code}")
        self.assertIn("gateway", translate_provider_error("shodan", 502, "").lower())
        self.assertIn(
            "non disponibile",
            translate_provider_error("shodan", 503, "").lower(),
        )

    def test_timeout_timeouterror(self):
        msg = translate_provider_error("shodan", 0, "TimeoutError: timed out")
        self.assertIn("non è raggiungibile", msg)
        self.assertIn("timeout", msg.lower())
        self.assert_italiano(msg, "TimeoutError: timed out")

    def test_dns_temporary_failure(self):
        msg = translate_provider_error(
            "shodan", 0, "[Errno -3] Temporary failure in name resolution"
        )
        self.assertIn("non è raggiungibile", msg)
        self.assertIn("DNS", msg)
        self.assert_italiano(msg, "Temporary failure in name resolution")

    def test_connessione_rifiutata(self):
        msg = translate_provider_error(
            "shodan", 0, "ConnectionRefusedError: [Errno 111] Connection refused"
        )
        self.assertIn("Connessione rifiutata", msg)
        self.assert_italiano(msg, "Connection refused")

    def test_connessione_reset(self):
        msg = translate_provider_error(
            "shodan", 0, "ConnectionResetError: [Errno 104] Connection reset by peer"
        )
        self.assertIn("interrotta", msg)
        self.assert_italiano(msg, "Connection reset by peer")

    def test_proxy_errore(self):
        msg = translate_provider_error(
            "shodan", 0, "ProxyError: Cannot connect to proxy."
        )
        self.assertIn("proxy", msg.lower())
        self.assert_italiano(msg, "ProxyError")

    def test_ssl_certificato(self):
        msg = translate_provider_error(
            "shodan",
            0,
            "SSLError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed",
        )
        self.assertIn("TLS", msg)
        self.assertIn("certificato", msg.lower())
        self.assert_italiano(msg, "certificate verify failed")

    def test_ssrf_destinazione_non_consentita(self):
        msg = translate_provider_error(
            "shodan",
            0,
            "security: DNS di api.esempio.com contiene una destinazione non consentita",
        )
        self.assertIn("sicurezza", msg.lower())
        self.assert_italiano(msg, "security:")

    def test_limite_redirect(self):
        msg = translate_provider_error("shodan", 0, "security: limite redirect superato")
        self.assertIn("sicurezza", msg.lower())
        self.assert_italiano(msg, "security:")

    def test_crediti_generici_insufficient_quota(self):
        msg = translate_provider_error(
            "groq", 402, "insufficient_quota: you exceeded your current quota"
        )
        self.assertIn("Crediti", msg)
        self.assert_italiano(msg, "insufficient_quota")

    def test_quota_giornaliera_esaurita(self):
        msg = translate_provider_error(
            "groq", 429, "rate limit exceeded: daily quota exceeded"
        )
        self.assertIn("giornaliera", msg.lower())
        self.assertIn("domani", msg.lower())
        self.assert_italiano(msg, "daily quota exceeded")

    def test_quota_429_senza_daily(self):
        msg = translate_provider_error("groq", 429, "quota limit reached")
        self.assertIn("Quota", msg)
        self.assertIn("429", msg)

    def test_modello_ritirato_model_not_found(self):
        msg = translate_provider_error(
            "gemini", 404, "models/gemini-2.5-flash: model_not_found"
        )
        self.assertIn("modello", msg.lower())
        self.assertIn("non è più disponibile", msg)
        self.assert_italiano(msg, "model_not_found")

    def test_modello_non_piu_disponibile_nuovi_utenti(self):
        msg = translate_provider_error(
            "gemini",
            404,
            "gemini-2.5-flash is no longer available to new users",
        )
        self.assertIn("modello", msg.lower())
        self.assertIn("non è più disponibile", msg)
        self.assert_italiano(msg, "no longer available to new users")

    def test_servizio_dismesso_generico(self):
        msg = translate_provider_error(
            "opencorporates", 410, "This API has been discontinued."
        )
        self.assertIn("dismesso", msg)
        self.assert_italiano(msg, "discontinued")

    def test_rimedio_presente_dove_applicabile(self):
        casi = [
            ("abuseipdb", 401, ""),
            ("netlas", 429, ""),
            ("shodan", 429, ""),
            ("shodan", 503, ""),
            ("shodan", 0, "TimeoutError: timed out"),
            ("shodan", 0, "ConnectionRefusedError: [Errno 111] Connection refused"),
            ("gemini", 404, "model_not_found"),
        ]
        for provider, status, raw in casi:
            msg = translate_provider_error(provider, status, raw)
            self.assertTrue(
                any(
                    rimedio in msg.lower()
                    for rimedio in (
                        "riprova",
                        "ricarica",
                        "--setup",
                        "--check-keys",
                        "controlla",
                    )
                ),
                f"nessun rimedio in: {msg!r}",
            )


class TestHttpFailureNetworkTranslation(unittest.TestCase):
    """Errori di rete tradotti anche per le fonti non-provider (status 0)."""

    def test_fonte_non_provider_rete_tradotta_con_dettaglio(self):
        res = http_failure(
            "wayback",
            FakeResponse(
                "https://web.archive.org/cdx",
                0,
                {},
                b"",
                error="TimeoutError: timed out",
            ),
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.status.status, "error")
        self.assertIn("non è raggiungibile", res.status.error or "")
        self.assertNotIn("TimeoutError", res.status.error or "")
        self.assertNotIn("timed out", res.status.error or "")
        self.assertIn("TimeoutError", res.status.metadata.get("dettaglio_tecnico", ""))

    def test_provider_rete_dettaglio_da_error_detail(self):
        # Il client HTTP separa gia' messaggio italiano e dettaglio grezzo.
        resp = FakeResponse(
            "https://api.shodan.io/api-info",
            0,
            {},
            b"",
            error="Il servizio Shodan non è raggiungibile (rete o timeout)",
        )
        resp.error_detail = "TimeoutError: timed out"  # type: ignore[attr-defined]
        res = http_failure("shodan", resp)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertIn("non è raggiungibile", res.status.error or "")
        self.assertNotIn("TimeoutError", res.status.error or "")
        self.assertEqual(
            res.status.metadata.get("dettaglio_tecnico"), "TimeoutError: timed out"
        )

    def test_fonte_non_provider_http_resta_invariata(self):
        # Solo la rete (status 0) viene tradotta per le altre fonti.
        body = b"Service Unavailable"
        res = http_failure(
            "wayback", FakeResponse("https://web.archive.org/cdx", 503, {}, body)
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertIn("503", res.status.error or "")


class TestParseJsonItaliano(unittest.TestCase):
    """parse_json non infila il testo grezzo dell'errore JSON nel messaggio."""

    def test_json_non_valido_senza_dettaglio_inglese(self):
        from osintr.sources._common import parse_json

        resp = FakeResponse("https://api.esempio.com/x", 200, {}, b"non-json{")
        with self.assertRaises(ValueError) as ctx:
            parse_json(resp)
        self.assertEqual(str(ctx.exception), "JSON non valido ricevuto dal servizio")
        self.assertNotIn("Expecting value", str(ctx.exception))


class TestHttpClientErrorTranslation(unittest.TestCase):
    """HttpClientAdapter: errore visibile in italiano, grezzo in error_detail."""

    def _client(self):
        from osintr.sources.http_client import HttpClientAdapter

        return HttpClientAdapter(timeout=1, retries=0, retry_delay=0, delay=0)

    def test_timeout_tradotto_con_dettaglio(self):
        import socket
        from unittest import mock

        from osintr.sources.http_client import HttpResponse

        client = self._client()
        fake_addr = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=fake_addr,
        ), mock.patch(
            "osintr.sources.http_client.socket.create_connection",
            side_effect=TimeoutError("timed out"),
        ):
            resp = client.get("https://example.com/api")
        self.assertIsInstance(resp, HttpResponse)
        self.assertEqual(resp.status, 0)
        self.assertIn("non è raggiungibile", resp.error)
        self.assertNotIn("TimeoutError", resp.error)
        self.assertNotIn("timed out", resp.error)
        self.assertIn("TimeoutError", resp.error_detail)
        self.assertIn("timed out", resp.error_detail)

    def test_dns_tradotto_con_dettaglio(self):
        import socket
        from unittest import mock

        client = self._client()
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            side_effect=socket.gaierror(-2, "Name or service not known"),
        ):
            resp = client.get("https://inesistente.invalid/api")
        self.assertEqual(resp.status, 0)
        self.assertIn("DNS", resp.error)
        self.assertIn("non è raggiungibile", resp.error)
        self.assertNotIn("Name or service not known", resp.error)
        self.assertNotIn("gaierror", resp.error)
        self.assertIn("Name or service not known", resp.error_detail)

    def test_ssrf_ip_privato_tradotto_con_dettaglio(self):
        import socket
        from unittest import mock

        client = self._client()
        fake_addr = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ]
        with mock.patch(
            "osintr.sources.http_client.socket.getaddrinfo",
            return_value=fake_addr,
        ):
            resp = client.get("https://example.com/api")
        self.assertEqual(resp.status, 0)
        self.assertIn("sicurezza", resp.error.lower())
        self.assertNotIn("security:", resp.error)
        # _resolve_public riavvolge il blocco SSRF come "indirizzo DNS non
        # valido": il dettaglio grezzo resta conservato, non mostrato.
        self.assertIn("indirizzo DNS non valido", resp.error_detail)
        self.assertIn("127.0.0.1", resp.error_detail)


if __name__ == "__main__":
    unittest.main()
