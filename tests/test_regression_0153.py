import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from osintr.analysis.ai_insights import advanced_analysis, parse_ai_json
from osintr.analysis.verdict import compute_verdict
from osintr.sources._common import error_result, ok_result
from osintr.sources.ai_chain import AIChain
from osintr.sources.cache import CachedHttpClient, HttpCache
from osintr.sources.http_client import HttpClientAdapter, HttpResponse, _order_addresses, _resolve_public
from osintr.sources.registries import RegistrySources
from tests.test_regression_0152 import FakeProvider, advanced_payload, clean_fast_report


class FakeHttp:
    def __init__(self, responses):
        self.responses = list(responses)
        self.urls = []

    def get(self, url, headers=None, params=None):
        self.urls.append(url)
        return self.responses.pop(0)

    def request(self, url, method="GET", headers=None, data=None):
        return self.get(url, headers=headers)


def resp(status, payload=None, error=""):
    body = json.dumps(payload or {}).encode()
    return HttpResponse("https://example.invalid/", status, {}, body, error=error)


CNPJ_PAYLOAD = {
    "cnpj": "11222333000181",
    "razao_social": "QZX LOTTERIA LTDA",
    "nome_fantasia": "QZX",
    "descricao_situacao_cadastral": "ATIVA",
    "ddd_telefone_1": "8540000001",
    "qsa": [{"nome_socio": "Socio Uno", "qualificacao_socio": "Socio"}],
    "logradouro": "Rua Exemplo",
    "numero": "1",
    "municipio": "Fortaleza",
    "uf": "CE",
}


class TestRegression0153(unittest.TestCase):
    def test_ipv4_first_and_ipv6_fallback_retained(self):
        ordered = _order_addresses([
            (socket.AF_INET6, "2606:4700::1"),
            (socket.AF_INET6, "2606:4700::2"),
            (socket.AF_INET, "93.184.216.34"),
        ])
        self.assertEqual(ordered[0][1], "93.184.216.34")
        self.assertTrue(any(":" in ip for _, ip in ordered))
        answers = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ]
        with patch("osintr.sources.http_client.socket.getaddrinfo", return_value=answers):
            self.assertEqual(_resolve_public("brasilapi.com.br", 443)[0][1], "93.184.216.34")

    def test_http_ipv6_unreachable_then_ipv4_ok(self):
        client = HttpClientAdapter(timeout=1, retries=0, delay=0)
        calls = []

        class Conn:
            def __init__(self, host, port, ip, timeout, context=None):
                self.ip = ip
                calls.append(ip)

            def request(self, *args, **kwargs):
                if ":" in self.ip:
                    raise OSError(113, "Host is unreachable")

            def getresponse(self):
                class R:
                    status = 200
                    def read(self, n=-1):
                        return b'{"ok": true}'
                    def getheaders(self):
                        return [("Content-Type", "application/json")]
                return R()

            def close(self):
                pass

        answers = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ]
        with patch("osintr.sources.http_client.socket.getaddrinfo", return_value=answers), patch(
            "osintr.sources.http_client._PinnedHTTPSConnection", Conn
        ):
            out = client.get("https://brasilapi.com.br/api/cnpj/v1/11222333000181")
        self.assertEqual(out.status, 200)
        self.assertEqual(calls, ["93.184.216.34"])

    def test_brasilapi_retry_then_minhareceita_fallback(self):
        http = FakeHttp([
            resp(0, error="Errno 113 Host is unreachable"),
            resp(0, error="timeout"),
            resp(200, CNPJ_PAYLOAD),
        ])
        result = RegistrySources(http=http).cnpj("11.222.333/0001-81")
        self.assertTrue(result.ok)
        self.assertEqual(result.data["name"], "QZX LOTTERIA LTDA")
        self.assertIn("Minha Receita", result.data["_source"])
        self.assertIn("fallback", result.data["_note"])
        self.assertTrue(result.metadata["fallback_usato"])
        self.assertEqual(len(http.urls), 3)
        self.assertIn("minhareceita.org/11222333000181", http.urls[-1])

    def test_brasilapi_and_fallback_down_specific_error(self):
        http = FakeHttp([resp(0), resp(503), resp(0), resp(0)])
        result = RegistrySources(http=http).cnpj("11222333000181")
        self.assertFalse(result.ok)
        self.assertIn("BrasilAPI e fallback pubblico Minha Receita", result.status.error)
        self.assertIn("correlazioni da registro non calcolabili", result.status.error)
        self.assertEqual(len(result.metadata["tentativi_registro"]), 4)

    def test_registry_stale_cache_if_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp) / "cache.db")
            url = "https://brasilapi.com.br/api/cnpj/v1/11222333000181"
            cache.put("GET", url, resp(200, CNPJ_PAYLOAD))
            # Forza scadenza senza aspettare TTL.
            cache._conn.execute("UPDATE http_cache SET stored_at = stored_at - 999999")
            cache._conn.commit()
            inner = FakeHttp([resp(0, error="unreachable")])
            client = CachedHttpClient(inner=inner, cache=cache)
            out = client.get(url)
            self.assertEqual(out.status, 200)
            self.assertEqual(out.headers["x-osintr-cache-stale"], "1")
            cache.close()

    def test_ai_schema_invalid_gemini_falls_back_groq(self):
        report = clean_fast_report()
        report["verdict"] = compute_verdict(report)
        chain = AIChain(providers=[
            ("gemini", FakeProvider(text='{"sintesi_caso": 123, "confronto_fonti": "no"}')),
            ("groq", FakeProvider(text="```json\n" + advanced_payload() + "\n```")),
            ("openrouter", FakeProvider(text="non deve servire")),
        ])
        result = advanced_analysis(chain, report, reports={"esempio.com": report})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["provider"], "groq")
        self.assertEqual(result["provider_tentati"][0]["provider"], "gemini")
        self.assertEqual(result["provider_tentati"][0]["esito"], "schema_non_valido")
        self.assertEqual(result["provider_tentati"][1]["esito"], "ok")

    def test_ai_tolerant_json_and_schema_aliases(self):
        parsed = parse_ai_json('testo ```json {"summary":"ok",} ``` fine')
        self.assertEqual(parsed, {"summary": "ok"})
        report = clean_fast_report()
        report["verdict"] = compute_verdict(report)
        payload = json.dumps({
            "summary": "Sintesi tollerata.",
            "summary_citations": ["verdict:esempio.com"],
            "source_comparison": {
                "topic": "copertura",
                "observation": "Fast dichiarato.",
                "citazioni": "source:esempio.com:exposures",
            },
            "entity_resolution": [{
                "candidato": "Nome",
                "outcome": "possible",
                "confidence": "40%",
                "motivazione": "Omonimia possibile.",
                "citazioni": ["target:esempio.com"],
            }],
            "limits": [{"testo": "Copertura fast parziale.", "citazioni": ["source:esempio.com:exposures"]}],
        })
        chain = AIChain(providers=[("gemini", FakeProvider(text=payload))])
        result = advanced_analysis(
            chain, report, reports={"esempio.com": report},
            correlations=[{"type": "Nome simile", "value": "Nome",
                           "targets": ["esempio.com"], "strength": "weak"}],
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["sintesi_caso"], "Sintesi tollerata.")
        self.assertEqual(result["risoluzione_entita"][0]["confidenza"], 0.4)

    def test_fast_qzxlotteria_score_breakdown_coherent(self):
        report = clean_fast_report()
        report.update({
            "target": "qzxlotteria.com",
            "site_findings": [
                {"code": "ENT_NO_ENTITY", "severity": "high", "confidence": "medium-high"},
                {"code": "WEB_LEGAL_THIN", "severity": "high", "confidence": "high"},
                {"code": "INF_TYPO_REGISTERED", "severity": "low", "confidence": "low"},
                {"code": "WEB_NOINDEX", "severity": "medium", "confidence": "high"},
            ],
            "similar_domains": {"registered_found": [{"domain": "qzxlotteria.info", "resolved_ip": "93.184.216.34"}]},
        })
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertEqual(verdict["score"], 25) # v0.16 typosquat graduato
        self.assertEqual(verdict["score_breakdown"]["punti_rischio"], 35)
        self.assertEqual(verdict["score_breakdown"]["sconto_fiducia"], 10)
        self.assertIn("opacita' legale 25 punti con cap gruppo 25", verdict["reasons"][0])
        self.assertIn("WEB_NOINDEX +8", verdict["reasons"][0])
        self.assertTrue(verdict["coverage"]["coverage_insufficient"])
        self.assertFalse(verdict["coverage"]["comparable_to_full"])


if __name__ == "__main__":
    unittest.main()
