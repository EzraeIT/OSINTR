"""Test VirusTotal e AlienVault OTX con HTTP fittizio (nessuna rete).

Lista B, punti 1-2 (10 dicembre 2026): client gratuiti, disabilitati
senza chiave. Le chiavi usate qui sono stringhe fittizie
("TEST-KEY-NON-REALE") e non valgono contro i servizi reali.
Nessuna rete reale verso i provider, nessun dato personale.
"""

from __future__ import annotations

import base64
import unittest

from osintr.sources.otx import OTXConfig, OTXSource, otx_lookup
from osintr.sources.virustotal import (
    FREE_DAILY_LIMIT,
    FREE_PER_MINUTE_LIMIT,
    MIN_INTERVAL_SECONDS,
    VirusTotalConfig,
    VirusTotalSource,
    detect_target_kind,
    virustotal_lookup,
)
from osintr.testing.fakes import FakeHttp, FakeResponse

FAKE_KEY = "TEST-KEY-NON-REALE"

VT_DOMAIN = "https://www.virustotal.com/api/v3/domains/example.com"
VT_IP = "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8"
OTX_DOMAIN = "https://otx.alienvault.com/api/v1/indicators/domain/example.com/general"
OTX_DOMAIN_DNS = "https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns"


def _vt_payload(malicious=0, suspicious=0, harmless=70, undetected=10):
    return {
        "data": {
            "id": "example.com",
            "type": "domain",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "timeout": 0,
                },
                "last_analysis_date": 1760000000,
                "categories": {"vendor": "motori di ricerca"},
                "reputation": 0,
            },
        }
    }


def _otx_general(pulses=None):
    return {
        "pulse_info": {"count": len(pulses or []), "pulses": pulses or []},
        "reputation": 0,
        "whois": "https://example.com/whois",
        "alexa": "https://example.com/alexa",
    }


def _otx_passive_dns():
    return {
        "passive_dns": [
            {
                "hostname": "example.com",
                "address": "93.184.216.34",
                "first_seen": "2026-01-01T00:00:00",
                "last_seen": "2026-12-01T00:00:00",
                "record_type": "A",
            }
        ]
    }


class _TimeoutHttp:
    """Doppio HTTP che simula un timeout di rete (status 0)."""

    def __init__(self):
        self.calls: list[str] = []

    def get(self, url, headers=None, params=None):
        self.calls.append("GET " + url)
        resp = FakeResponse(url, 0, {}, b"", error="TimeoutError: timed out")
        resp.error_detail = "TimeoutError: timed out"  # type: ignore[attr-defined]
        return resp


def _vt_source(http):
    return VirusTotalSource(
        http, VirusTotalConfig(api_key=FAKE_KEY, min_interval_seconds=0.0)
    )


def _otx_source(http):
    return OTXSource(http, OTXConfig(api_key=FAKE_KEY))


class TestDetectTargetKind(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(detect_target_kind("example.com"), "domain")
        self.assertEqual(detect_target_kind("8.8.8.8"), "ip")
        self.assertEqual(detect_target_kind("https://example.com/a"), "url")
        self.assertEqual(
            detect_target_kind("d41d8cd98f00b204e9800998ecf8427e"), "hash"
        )
        self.assertEqual(detect_target_kind("???"), "")
        self.assertEqual(detect_target_kind(""), "")


class TestVirusTotal(unittest.TestCase):
    def test_dominio_pulito(self):
        http = FakeHttp()
        http.add(VT_DOMAIN, _vt_payload())
        res = _vt_source(http).lookup("example.com")
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertEqual(res.data["verdetto"], "pulito")
        self.assertEqual(res.data["motori_malevoli"], 0)
        self.assertEqual(res.data["motori_sospetti"], 0)
        self.assertEqual(res.data["totale_motori"], 80)
        self.assertEqual(res.data["categorie"], {"vendor": "motori di ricerca"})
        self.assertIsNotNone(res.data["ultima_analisi"])

    def test_dominio_malevolo(self):
        http = FakeHttp()
        http.add(VT_DOMAIN, _vt_payload(malicious=12, suspicious=3, harmless=50, undetected=5))
        res = _vt_source(http).lookup("example.com")
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertEqual(res.data["verdetto"], "malevolo")
        self.assertEqual(res.data["motori_malevoli"], 12)
        self.assertEqual(res.data["motori_sospetti"], 3)

    def test_dominio_sospetto(self):
        http = FakeHttp()
        http.add(VT_DOMAIN, _vt_payload(suspicious=2, harmless=70, undetected=8))
        res = _vt_source(http).lookup("example.com")
        assert res.data is not None
        self.assertEqual(res.data["verdetto"], "sospetto")

    def test_ip_pulito(self):
        http = FakeHttp()
        http.add(VT_IP, _vt_payload())
        res = _vt_source(http).lookup("8.8.8.8")
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertEqual(res.data["tipo"], "ip")
        self.assertEqual(res.data["verdetto"], "pulito")

    def test_hash(self):
        digest = "d41d8cd98f00b204e9800998ecf8427e"
        http = FakeHttp()
        http.add(
            f"https://www.virustotal.com/api/v3/files/{digest}", _vt_payload(malicious=5)
        )
        res = _vt_source(http).lookup(digest)
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertEqual(res.data["tipo"], "hash")
        self.assertEqual(res.data["verdetto"], "malevolo")

    def test_url(self):
        url_id = base64.urlsafe_b64encode(b"https://example.com/malevolo").decode().rstrip("=")
        http = FakeHttp()
        http.add(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            _vt_payload(malicious=1),
        )
        res = _vt_source(http).lookup("https://example.com/malevolo")
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertEqual(res.data["tipo"], "url")
        self.assertEqual(res.data["verdetto"], "malevolo")

    def test_401_chiave_non_valida_italiano(self):
        http = FakeHttp()
        http.add(VT_DOMAIN, {"error": {"message": "Wrong API key"}}, status=401)
        res = _vt_source(http).lookup("example.com")
        self.assertEqual(res.status.status, "error")
        error = res.status.error or ""
        self.assertIn("Chiave API non valida", error)
        self.assertNotIn("Wrong API key", error)
        self.assertEqual(res.status.metadata.get("http_status"), 401)
        self.assertIn("Wrong API key", res.status.metadata.get("dettaglio_tecnico", ""))

    def test_429_limite_superato_italiano(self):
        http = FakeHttp()
        http.add(VT_DOMAIN, {"error": {"message": "Quota exceeded"}}, status=429)
        res = _vt_source(http).lookup("example.com")
        self.assertEqual(res.status.status, "error")
        error = res.status.error or ""
        self.assertIn("Limite di richieste", error)
        self.assertIn("429", error)
        self.assertIn("500", error)
        self.assertIn("4 al minuto", error)

    def test_500_errore_temporaneo_italiano(self):
        http = FakeHttp()
        http.add(VT_DOMAIN, {"error": {"message": "Internal error"}}, status=500)
        res = _vt_source(http).lookup("example.com")
        self.assertEqual(res.status.status, "error")
        self.assertIn("Errore temporaneo", res.status.error or "")
        self.assertIn("Riprova tra qualche minuto", res.status.error or "")

    def test_404_target_mai_analizzato_non_e_errore(self):
        http = FakeHttp()
        http.add(VT_DOMAIN, {"error": {"message": "Not found"}}, status=404)
        res = _vt_source(http).lookup("example.com")
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertFalse(res.data["trovato"])
        self.assertEqual(res.data["verdetto"], "sconosciuto")

    def test_senza_chiave_disabilitato_nessuna_chiamata(self):
        http = FakeHttp()
        source = VirusTotalSource(http, VirusTotalConfig(api_key=None))
        res = source.lookup("example.com")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("VIRUSTOTAL_API_KEY", res.status.reason or "")
        self.assertEqual(http.calls, [])

    def test_timeout_italiano(self):
        http = _TimeoutHttp()
        res = _vt_source(http).lookup("example.com")
        self.assertEqual(res.status.status, "error")
        error = res.status.error or ""
        self.assertIn("non è raggiungibile", error)
        self.assertNotIn("TimeoutError", error)
        self.assertNotIn("timed out", error)

    def test_target_non_valido(self):
        http = FakeHttp()
        res = _vt_source(http).lookup("???")
        self.assertEqual(res.status.status, "error")
        self.assertEqual(http.calls, [])

    def test_limiti_gratuiti_documentati(self):
        self.assertEqual(FREE_DAILY_LIMIT, 500)
        self.assertEqual(FREE_PER_MINUTE_LIMIT, 4)
        self.assertEqual(MIN_INTERVAL_SECONDS, 15.0)

    def test_funzione_virustotal_lookup_dict_pulito(self):
        http = FakeHttp()
        http.add(VT_DOMAIN, _vt_payload())
        out = virustotal_lookup("example.com", FAKE_KEY, http, min_interval_seconds=0.0)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["verdetto"], "pulito")
        self.assertEqual(out["motori_malevoli"], 0)
        self.assertEqual(out["source"], "virustotal")

    def test_funzione_senza_chiave_disabilitato(self):
        http = FakeHttp()
        out = virustotal_lookup("example.com", None, http, min_interval_seconds=0.0)
        self.assertEqual(out["status"], "skipped")
        self.assertEqual(out["stato"], "disabilitato")
        self.assertEqual(http.calls, [])


class TestOTX(unittest.TestCase):
    def test_dominio_pulito_con_dns_passivo(self):
        http = FakeHttp()
        http.add(OTX_DOMAIN, _otx_general())
        http.add(OTX_DOMAIN_DNS, _otx_passive_dns())
        res = _otx_source(http).lookup("example.com")
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertEqual(res.data["numero_pulse"], 0)
        self.assertEqual(res.data["pulse"], [])
        self.assertFalse(res.data["in_pulse"])
        self.assertEqual(len(res.data["dns_passivo"]), 1)
        self.assertEqual(res.data["dns_passivo"][0]["indirizzo"], "93.184.216.34")
        self.assertEqual(res.data["dns_passivo"][0]["hostname"], "example.com")

    def test_dominio_con_pulse(self):
        pulses = [
            {
                "name": "Campagna phishing esempio",
                "description": "Pulse di esempio con indicatori malevoli",
                "author_name": "AlienVault",
                "created": "2026-01-01T00:00:00",
                "modified": "2026-02-01T00:00:00",
                "indicators": [{"indicator": "example.com"}, {"indicator": "8.8.8.8"}],
                "tags": ["phishing"],
            }
        ]
        http = FakeHttp()
        http.add(OTX_DOMAIN, _otx_general(pulses))
        http.add(OTX_DOMAIN_DNS, _otx_passive_dns())
        res = _otx_source(http).lookup("example.com")
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertEqual(res.data["numero_pulse"], 1)
        self.assertTrue(res.data["in_pulse"])
        self.assertEqual(res.data["pulse"][0]["nome"], "Campagna phishing esempio")
        self.assertEqual(
            res.data["pulse"][0]["descrizione"],
            "Pulse di esempio con indicatori malevoli",
        )
        self.assertEqual(res.data["pulse"][0]["numero_indicatori"], 2)

    def test_ip(self):
        http = FakeHttp()
        http.add(
            "https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general",
            _otx_general(),
        )
        http.add(
            "https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/passive_dns",
            _otx_passive_dns(),
        )
        res = _otx_source(http).lookup("8.8.8.8")
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertEqual(res.data["tipo"], "ip")

    def test_hash(self):
        digest = "d41d8cd98f00b204e9800998ecf8427e"
        http = FakeHttp()
        http.add(
            f"https://otx.alienvault.com/api/v1/indicators/file/{digest}/general",
            _otx_general(),
        )
        res = _otx_source(http).lookup(digest)
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertEqual(res.data["tipo"], "hash")

    def test_401_chiave_non_valida_italiano(self):
        http = FakeHttp()
        http.add(OTX_DOMAIN, {"detail": "Invalid API key"}, status=401)
        res = _otx_source(http).lookup("example.com")
        self.assertEqual(res.status.status, "error")
        error = res.status.error or ""
        self.assertIn("Chiave API non valida", error)
        self.assertNotIn("Invalid API key", error)
        self.assertEqual(res.status.metadata.get("http_status"), 401)

    def test_429_limite_superato_italiano(self):
        http = FakeHttp()
        http.add(OTX_DOMAIN, {"detail": "Rate limit exceeded"}, status=429)
        res = _otx_source(http).lookup("example.com")
        self.assertEqual(res.status.status, "error")
        error = res.status.error or ""
        self.assertIn("Limite di richieste", error)
        self.assertIn("429", error)
        self.assertIn("10.000", error)

    def test_500_errore_temporaneo_italiano(self):
        http = FakeHttp()
        http.add(OTX_DOMAIN, {"detail": "Server error"}, status=500)
        res = _otx_source(http).lookup("example.com")
        self.assertEqual(res.status.status, "error")
        self.assertIn("Errore temporaneo", res.status.error or "")

    def test_404_indicatore_assente_non_e_errore(self):
        http = FakeHttp()
        http.add(OTX_DOMAIN, {"detail": "Not found"}, status=404)
        res = _otx_source(http).lookup("example.com")
        self.assertTrue(res.ok)
        assert res.data is not None
        self.assertFalse(res.data["trovato"])
        self.assertEqual(res.data["numero_pulse"], 0)

    def test_senza_chiave_disabilitato_nessuna_chiamata(self):
        http = FakeHttp()
        source = OTXSource(http, OTXConfig(api_key=None))
        res = source.lookup("example.com")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("OTX_API_KEY", res.status.reason or "")
        self.assertEqual(http.calls, [])

    def test_timeout_italiano(self):
        http = _TimeoutHttp()
        res = _otx_source(http).lookup("example.com")
        self.assertEqual(res.status.status, "error")
        error = res.status.error or ""
        self.assertIn("non è raggiungibile", error)
        self.assertNotIn("TimeoutError", error)
        self.assertNotIn("timed out", error)

    def test_target_non_valido(self):
        http = FakeHttp()
        res = _otx_source(http).lookup("???")
        self.assertEqual(res.status.status, "error")
        self.assertEqual(http.calls, [])

    def test_funzione_otx_lookup_dict_con_pulse(self):
        pulses = [
            {
                "name": "Pulse esempio",
                "description": "Descrizione esempio",
                "author_name": "AlienVault",
                "created": "2026-01-01T00:00:00",
                "modified": "2026-01-02T00:00:00",
                "indicators": [{"indicator": "example.com"}],
                "tags": [],
            }
        ]
        http = FakeHttp()
        http.add(OTX_DOMAIN, _otx_general(pulses))
        http.add(OTX_DOMAIN_DNS, _otx_passive_dns())
        out = otx_lookup("example.com", FAKE_KEY, http)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["numero_pulse"], 1)
        self.assertEqual(out["pulse"][0]["nome"], "Pulse esempio")
        self.assertEqual(len(out["dns_passivo"]), 1)

    def test_funzione_senza_chiave_disabilitato(self):
        http = FakeHttp()
        out = otx_lookup("example.com", None, http)
        self.assertEqual(out["status"], "skipped")
        self.assertEqual(out["stato"], "disabilitato")
        self.assertEqual(http.calls, [])


if __name__ == "__main__":
    unittest.main()
