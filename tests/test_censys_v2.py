"""Censys Search v2: percorso verificato con HTTP fittizio (10 dicembre 2026).

Il codice chiama gia' ``https://search.censys.io/api/v2/hosts/{ip}`` con
Bearer token (``osintr/sources/infrastructure.py``): qui si verifica che
il percorso v2 venga usato davvero e che le risposte siano gestite in
italiano chiaro:
- 200: successo, porte/servizi letti;
- 403 con risposta "Legacy Search dismesso": il token/account e' legacy,
  il messaggio deve dire di rigenerare il token sulla nuova piattaforma
  Censys (accounts.censys.io) e reinserirlo con ``osintr --setup``;
- 401: chiave non valida o scaduta.
Nessuna rete, nessuna chiave vera (valori fittizi TEST-KEY-NON-REALE-*).
"""

import unittest

from osintr.providers.errors import translate_provider_error
from osintr.sources.infrastructure import (
    InfrastructureConfig,
    InfrastructureSources,
)
from osintr.testing.fakes import FakeHttp, hermetic_infrastructure_kwargs

FAKE_KEY = "TEST-KEY-NON-REALE-CENSYS"
IP = "8.8.8.8"
V2_URL = f"https://search.censys.io/api/v2/hosts/{IP}"
LEGACY_BODY = {
    "error": "Censys Legacy Search was decommissioned on September 30, 2026."
}


def _infra(http: FakeHttp, **kwargs) -> InfrastructureSources:
    return InfrastructureSources(
        http, config=InfrastructureConfig(**kwargs),
        **hermetic_infrastructure_kwargs(),
    )


class TestCensysV2Success(unittest.TestCase):
    def test_chiama_endpoint_v2_e_legge_porte_servizi(self):
        http = FakeHttp()
        http.add(
            V2_URL,
            {
                "result": {
                    "services": [
                        {"port": 443, "service_name": "https"},
                        {"port": 80, "service_name": "http"},
                    ],
                    "location": {"country": "US"},
                    "autonomous_system": {"name": "GOOGLE"},
                }
            },
            status=200,
        )
        res = _infra(http, censys_api_token=FAKE_KEY).censys(IP)
        # Il percorso v2 deve essere quello chiamato (niente endpoint legacy).
        self.assertEqual(http.calls, [f"GET {V2_URL}"])
        self.assertEqual(res.status.status, "ok")
        self.assertTrue(res.data["found"])
        self.assertEqual(res.data["open_ports"], [443, 80])
        self.assertEqual(
            res.data["services"],
            [
                {"port": 443, "protocol": "https"},
                {"port": 80, "protocol": "http"},
            ],
        )
        self.assertEqual(res.data["location"], "US")
        self.assertEqual(res.data["autonomous_system"], "GOOGLE")

    def test_senza_token_salita(self):
        http = FakeHttp()
        res = _infra(http).censys(IP)
        self.assertEqual(res.status.status, "skipped")
        self.assertEqual(http.calls, [])


class TestCensysV2Legacy403(unittest.TestCase):
    def test_403_legacy_search_dismesso_messaggio_italiano(self):
        http = FakeHttp()
        http.add(V2_URL, LEGACY_BODY, status=403)
        res = _infra(http, censys_api_token=FAKE_KEY).censys(IP)
        self.assertEqual(http.calls, [f"GET {V2_URL}"])
        self.assertEqual(res.status.status, "error")
        error = res.status.error or ""
        self.assertIn("dismesso il 30 settembre 2026", error)
        self.assertIn("Censys Legacy Search", error)
        # Il rimedio richiesto: rigenerare il token sulla nuova piattaforma.
        self.assertIn("Rigenera il token", error)
        self.assertIn("accounts.censys.io", error)
        self.assertIn("Personal Access Tokens", error)
        self.assertIn("osintr --setup", error)
        # ...con l'avvertenza onesta sul piano gratuito.
        self.assertIn("piano gratuito", error)
        self.assertIn("Shodan", error)
        self.assertIn("Netlas", error)
        # Niente inglese grezzo nel messaggio visibile...
        self.assertNotIn("decommissioned", error)
        self.assertNotIn("status 403", error)
        # ...il dettaglio grezzo resta nei metadati.
        self.assertIn(
            "decommissioned", res.status.metadata.get("dettaglio_tecnico", "")
        )
        self.assertEqual(res.status.metadata.get("http_status"), 403)

    def test_403_token_legacy_generico_messaggio_italiano(self):
        # Variante: la risposta indica un token legacy senza citare la
        # data di dismissione (testo fittizio, plausibile per il servizio).
        msg = translate_provider_error(
            "censys", 403, "censys status 403 - risposta del servizio: "
            "Legacy API token is no longer supported."
        )
        self.assertIn("Rigenera il token", msg)
        self.assertIn("accounts.censys.io", msg)
        self.assertIn("osintr --setup", msg)
        self.assertNotIn("no longer supported", msg)
        self.assertNotIn("status 403", msg)

    def test_traduzione_diretta_legacy_search(self):
        msg = translate_provider_error(
            "censys",
            403,
            "censys status 403 - risposta del servizio: "
            "Censys Legacy Search was decommissioned on September 30, 2026.",
        )
        self.assertIn("dismesso il 30 settembre 2026", msg)
        self.assertIn("Rigenera il token", msg)
        self.assertIn("accounts.censys.io", msg)
        self.assertNotIn("decommissioned", msg)


class TestCensysV2401(unittest.TestCase):
    def test_401_chiave_non_valida(self):
        http = FakeHttp()
        http.add(V2_URL, {"error": "unauthorized"}, status=401)
        res = _infra(http, censys_api_token=FAKE_KEY).censys(IP)
        self.assertEqual(res.status.status, "error")
        error = res.status.error or ""
        self.assertIn("Chiave API non valida", error)
        self.assertIn("--check-keys", error)
        self.assertIn("osintr --setup", error)
        self.assertNotIn("unauthorized", error)
        self.assertEqual(res.status.metadata.get("http_status"), 401)


if __name__ == "__main__":
    unittest.main()
