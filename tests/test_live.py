"""Test live con dati reali su servizi gratuiti senza chiave (10 dicembre 2026).

Si eseguono SOLO con ``OSINTR_LIVE_TESTS=1`` e con rete disponibile: ogni
test viene saltato altrimenti, cosi' la suite normale non si rompe mai.

Servizi coperti (nessuna chiave, nessun account):
- BrasilAPI CNPJ: CNPJ pubblici di grandi societa' quotate devono risultare ATIVA.
- RDAP (registro.br) su google.com.br.
- crt.sh (Certificate Transparency) su google.com.br.
- Nominatim (OpenStreetMap): geocoding di Roma, Italia.
- OFAC SDN: la lista scaricabile non deve contenere un wallet sintetico.

Esecuzione: ``OSINTR_LIVE_TESTS=1 python3 -m unittest tests.test_live -v``
"""

import json
import os
import socket
import unittest
import urllib.error
import urllib.request
from functools import lru_cache

LIVE = os.environ.get("OSINTR_LIVE_TESTS") == "1"

USER_AGENT = {"User-Agent": "osintr-live-test/1.0 (contatto: test locale)"}
TIMEOUT = 20

# CNPJ pubblici di societa' quotate: cifre + ragione sociale attesa.
PUBLIC_CNPJS = (
    ("00000000000191", "BANCO DO BRASIL SA"),
    ("33000167000101", "PETROLEO BRASILEIRO S A PETROBRAS"),
)

# Wallet sintetico: non deve comparire nella lista OFAC SDN.
KNOWN_WALLET = "0x1111111111111111111111111111111111111111"


@lru_cache(maxsize=1)
def _network_ok() -> bool:
    """Un solo controllo di rete per tutta la suite (BrasilAPI)."""

    try:
        req = urllib.request.Request(
            "https://brasilapi.com.br/api/cnpj/v1/00000000000191",
            headers=USER_AGENT,
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except Exception:
        return False


def _get_json(url: str):
    """GET con User-Agent; solleva (o skippa) in modo uniforme."""

    req = urllib.request.Request(url, headers=USER_AGENT)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        if resp.status != 200:
            raise urllib.error.HTTPError(url, resp.status, "non-200", None, None)
        return json.loads(resp.read().decode("utf-8", "replace"))


def _skip_if_offline(test: unittest.TestCase) -> None:
    if not _network_ok():
        test.skipTest("rete non disponibile dal VM (o BrasilAPI irraggiungibile)")


@unittest.skipUnless(LIVE, "test live: serve OSINTR_LIVE_TESTS=1")
class TestLiveBrasilApiCnpj(unittest.TestCase):
    def test_cnpj_pubblici_attivi_con_nomi_attesi(self):
        _skip_if_offline(self)
        for digits, expected_name in PUBLIC_CNPJS:
            with self.subTest(cnpj=digits):
                try:
                    data = _get_json(
                        f"https://brasilapi.com.br/api/cnpj/v1/{digits}"
                    )
                except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
                    self.skipTest(f"BrasilAPI non raggiungibile: {exc}")
                self.assertEqual(data.get("cnpj"), digits)
                self.assertEqual(
                    data.get("descricao_situacao_cadastral"), "ATIVA"
                )
                self.assertEqual(data.get("razao_social"), expected_name)


@unittest.skipUnless(LIVE, "test live: serve OSINTR_LIVE_TESTS=1")
class TestLiveWhoisRdap(unittest.TestCase):
    def test_rdap_dominio_pubblico(self):
        _skip_if_offline(self)
        try:
            data = _get_json("https://rdap.registro.br/domain/google.com.br")
        except urllib.error.HTTPError as exc:
            self.skipTest(f"RDAP registro.br risponde {exc.code}")
        except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
            self.skipTest(f"RDAP non raggiungibile: {exc}")
        self.assertEqual(str(data.get("ldhName", "")).lower(), "google.com.br")
        self.assertIn("events", data)


@unittest.skipUnless(LIVE, "test live: serve OSINTR_LIVE_TESTS=1")
class TestLiveCertificateTransparency(unittest.TestCase):
    def test_crtsh_dominio_pubblico(self):
        _skip_if_offline(self)
        try:
            data = _get_json("https://crt.sh/?q=%25.google.com.br&output=json")
        except urllib.error.HTTPError as exc:
            # crt.sh risponde spesso 502/503 sotto carico: servizio giu',
            # non un fallimento del codice.
            self.skipTest(f"crt.sh risponde {exc.code}")
        except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
            self.skipTest(f"crt.sh non raggiungibile: {exc}")
        self.assertIsInstance(data, list)
        names = {
            name.strip().lower()
            for entry in data
            for name in str(entry.get("name_value", "")).splitlines()
        }
        self.assertTrue(
            any("google.com.br" in name for name in names),
            f"nessun certificato per google.com.br tra {len(names)} nomi",
        )


@unittest.skipUnless(LIVE, "test live: serve OSINTR_LIVE_TESTS=1")
class TestLiveNominatim(unittest.TestCase):
    def test_geocoding_roma(self):
        _skip_if_offline(self)
        try:
            data = _get_json(
                "https://nominatim.openstreetmap.org/search"
                "?q=Roma%2C+Italia&format=json&limit=1"
            )
        except urllib.error.HTTPError as exc:
            self.skipTest(f"Nominatim risponde {exc.code}")
        except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
            self.skipTest(f"Nominatim non raggiungibile: {exc}")
        self.assertIsInstance(data, list)
        self.assertTrue(data, "Nominatim non trova Roma")
        first = data[0]
        self.assertIn("Roma", first.get("display_name", ""))
        # Roma e' circa a lat 41.90, lon 12.50: tolleranza ampia.
        self.assertAlmostEqual(float(first["lat"]), 41.90, delta=0.5)
        self.assertAlmostEqual(float(first["lon"]), 12.50, delta=0.5)


@unittest.skipUnless(LIVE, "test live: serve OSINTR_LIVE_TESTS=1")
class TestLiveOfac(unittest.TestCase):
    def test_wallet_noto_assente_dalla_lista_sdn(self):
        _skip_if_offline(self)
        url = "https://www.treasury.gov/ofac/downloads/sdn.csv"
        try:
            req = urllib.request.Request(url, headers=USER_AGENT)
            with urllib.request.urlopen(req, timeout=60) as resp:
                if resp.status != 200:
                    self.skipTest(f"OFAC SDN risponde {resp.status}")
                text = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            self.skipTest(f"OFAC SDN risponde {exc.code}")
        except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
            self.skipTest(f"OFAC SDN non scaricabile: {exc}")
        self.assertTrue(len(text) > 100_000, "lista SDN sospettosamente corta")
        self.assertNotIn(KNOWN_WALLET.lower(), text.lower())


if __name__ == "__main__":
    unittest.main()
