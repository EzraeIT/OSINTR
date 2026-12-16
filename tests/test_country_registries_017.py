"""v0.17 parte A: registri nazionali FR/NO/FI/CZ/PL (+CH dormiente).

Mock con la forma reale delle risposte verificate dal vivo il
2026-12-14 (valori sintetici), piu' test live innocui su entita' note
solo con ``OSINTR_LIVE_TESTS=1``. Nessuna chiave reale.
"""

from __future__ import annotations

import json
import os
import unittest
from datetime import datetime, timezone

from osintr.sources.country_registries import (
    COUNTRY_REGISTRIES,
    CountryRegistriesConfig,
    CountryRegistriesSource,
    IdentifierError,
    country_registry_spec,
    list_country_registries,
    looks_like_identifier,
    normalize_identifier,
    search_country_registry,
    supported_countries,
)
from osintr.testing.fakes import FakeResponse

LIVE = os.environ.get("OSINTR_LIVE_TESTS") == "1"
FIXED_NOW = lambda: datetime(2026, 12, 14, tzinfo=timezone.utc)  # noqa: E731


class SequenceHttp:
    """HTTP fittizio: risposte in sequenza, registra metodo/url/body."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def _next(self, method, url, headers, body=None):
        self.calls.append(
            {"method": method, "url": url, "headers": headers or {}, "body": body}
        )
        if self.responses:
            status, payload = self.responses.pop(0)
        else:
            status, payload = 404, b""
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
        elif isinstance(payload, str):
            payload = payload.encode()
        return FakeResponse(
            url,
            status,
            {},
            payload,
            [],
            error="" if status else "rete non raggiungibile (fake)",
        )

    def get(self, url, headers=None, params=None):
        return self._next("GET", url, headers)

    def post(self, url, data=None, headers=None):
        return self._next("POST", url, headers, data)


def source(http, **kwargs):
    kwargs.setdefault("now", FIXED_NOW)
    return CountryRegistriesSource(http, CountryRegistriesConfig(**kwargs))


FR_PAYLOAD = {
    "results": [
        {
            "siren": "380129866",
            "nom_complet": "ORANGE",
            "nom_raison_sociale": "ORANGE",
            "sigle": None,
            "activite_principale": "61.10Z",
            "categorie_entreprise": "GE",
            "date_creation": "1988-01-01",
            "date_fermeture": None,
            "date_mise_a_jour": "2026-12-13T08:59:03",
            "dirigeants": [{"nom": "PERSONA DA NON RIPORTARE"}],
            "etat_administratif": "A",
            "nature_juridique": "5599",
            "tranche_effectif_salarie": "53",
            "statut_diffusion": "O",
            "nombre_etablissements": 100,
            "nombre_etablissements_ouverts": 90,
            "tva": ["FR46380129866"],
            "siege": {
                "siret": "38012986600000",
                "adresse": "1 RUE EXEMPLE 75000 PARIS",
                "code_postal": "75000",
                "libelle_commune": "PARIS",
            },
        }
    ],
    "total_results": 1,
    "page": 1,
    "per_page": 5,
    "total_pages": 1,
}

NO_PAYLOAD = {
    "navn": "EKSEMPEL ASA",
    "organisasjonsnummer": "923609016",
    "organisasjonsform": {"kode": "ASA", "beskrivelse": "Allmennaksjeselskap"},
    "forretningsadresse": {
        "adresse": ["Eksempelveien 1"],
        "postnummer": "4035",
        "poststed": "STAVANGER",
        "kommune": "STAVANGER",
        "land": "Norge",
        "landkode": "NO",
    },
    "naeringskode1": {"kode": "06.100", "beskrivelse": "Utvinning av raolje"},
    "konkurs": False,
    "underAvvikling": False,
    "underTvangsavviklingEllerTvangsopplosning": False,
    "registreringsdatoEnhetsregisteret": "1995-03-12",
    "stiftelsesdato": "1972-09-18",
    "hjemmeside": "www.example.no",
    "antallAnsatte": 10,
    "registrertIForetaksregisteret": True,
    "registrertIMvaregisteret": True,
    "historiskeNavn": [{"navn": "GAMMELT NAVN ASA"}],
}

FI_PAYLOAD = {
    "totalResults": 1,
    "companies": [
        {
            "businessId": {"value": "0112038-9", "registrationDate": "1978-03-15"},
            "euId": {"value": "FIFPRO.0112038-9"},
            "names": [
                {"name": "Esimerkki Oyj", "type": "1", "registrationDate": "1997-09-01"},
                {
                    "name": "Vanha Nimi Oy",
                    "type": "1",
                    "registrationDate": "1966-06-10",
                    "endDate": "1997-08-31",
                },
                {"name": "Esimerkki Networks", "type": "3"},
            ],
            "mainBusinessLine": {
                "type": "70100",
                "typeCodeSet": "TOIMI4",
                "descriptions": [
                    {"languageCode": "3", "description": "Activities of head offices"}
                ],
            },
            "website": {"url": "www.example.fi"},
            "companyForms": [
                {
                    "type": "17",
                    "descriptions": [
                        {"languageCode": "3", "description": "Public limited company"}
                    ],
                }
            ],
            "companySituations": [],
            "registeredEntries": [],
            "addresses": [
                {
                    "type": 1,
                    "street": "Esimerkkitie",
                    "buildingNumber": "7",
                    "postCode": "02610",
                    "postOffices": [{"city": "ESPOO", "languageCode": "1"}],
                }
            ],
            "tradeRegisterStatus": "1",
            "status": "2",
            "registrationDate": "1896-12-19",
            "lastModified": "2026-11-10T17:07:58",
        }
    ],
}

CZ_PAYLOAD = {
    "ico": "00177041",
    "obchodniJmeno": "Priklad Auto a.s.",
    "sidlo": {
        "kodStatu": "CZ",
        "nazevObce": "Mlada Boleslav",
        "psc": "29301",
        "textovaAdresa": "Trida Prikladu 869, 29301 Mlada Boleslav",
    },
    "pravniForma": "121",
    "datumVzniku": "1990-11-20",
    "datumAktualizace": "2026-10-20",
    "dic": "CZ00177041",
    "czNace": ["29100", "70200"],
    "seznamRegistraci": {
        "stavZdrojeVr": "AKTIVNI",
        "stavZdrojeDph": "AKTIVNI",
        "stavZdrojeSd": "ZANIKLY",
    },
    "primarniZdroj": "ros",
}

PL_PAYLOAD = {
    "odpis": {
        "rodzaj": "Aktualny",
        "naglowekA": {
            "rejestr": "RejP",
            "numerKRS": "0000028860",
            "dataCzasOdpisu": "14.12.2026 00:02:16",
            "stanZDnia": "30.11.2026",
            "dataRejestracjiWKRS": "19.07.2001",
            "numerOstatniegoWpisu": 222,
            "dataOstatniegoWpisu": "09.10.2026",
            "stanPozycji": 1,
        },
        "dane": {
            "dzial1": {
                "danePodmiotu": {
                    "formaPrawna": "SPOLKA AKCYJNA",
                    "identyfikatory": {"regon": "61018820100000", "nip": "7740001454"},
                    "nazwa": "PRZYKLAD SPOLKA AKCYJNA",
                    "czyPosiadaStatusOPP": False,
                },
                "siedzibaIAdres": {
                    "siedziba": {"kraj": "POLSKA", "miejscowosc": "PLOCK"},
                    "adres": {
                        "ulica": "CHEMIKOW",
                        "nrDomu": "7",
                        "miejscowosc": "PLOCK",
                        "kodPocztowy": "09-411",
                        "kraj": "POLSKA",
                    },
                    "adresStronyInternetowej": "WWW.EXAMPLE.PL",
                },
            },
            "dzial2": {"reprezentacja": {"sklad": [{"nazwisko": "K*****"}]}},
            "dzial3": {
                "przedmiotDzialalnosci": {
                    "przedmiotPrzewazajacejDzialalnosci": [
                        {
                            "opis": "PRODUKCJA",
                            "kodDzial": "19",
                            "kodKlasa": "20",
                            "kodPodklasa": "Z",
                        }
                    ]
                }
            },
            "dzial4": {},
            "dzial5": {},
            "dzial6": {},
        },
    }
}


class TestCatalogAndIdentifiers(unittest.TestCase):
    def test_catalogo_dichiarato(self):
        self.assertEqual(supported_countries(), ("FR", "NO", "FI", "CZ", "PL", "EE", "CH"))
        catalog = list_country_registries()
        self.assertEqual(len(catalog), 7)
        for item in catalog:
            self.assertTrue(item["url_api"].startswith("https://"))
            self.assertTrue(item["url_regolatore"].startswith("https://"))
            self.assertTrue(item["limitazioni"])
            self.assertIn(item["verificato_live_il"], ("2026-12-14", "2026-12-15"))
        self.assertFalse(COUNTRY_REGISTRIES["FR"].requires_credentials)
        self.assertTrue(COUNTRY_REGISTRIES["CH"].requires_credentials)
        self.assertFalse(COUNTRY_REGISTRIES["PL"].name_search)
        self.assertIsNone(country_registry_spec("IT"))

    def test_identificativi_validi_normalizzati(self):
        cases = [
            ("FR", "380 129 866", "380129866"),
            ("FR", "38012986600000", "380129866"),  # SIRET -> SIREN
            ("NO", "923609016", "923609016"),
            ("FI", "FI01120389", "0112038-9"),
            ("FI", "0112038-9", "0112038-9"),
            ("CZ", "177041", "00177041"),
            ("CZ", "CZ00177041", "00177041"),
            ("PL", "28860", "0000028860"),
            ("CH", "CHE-105.909.036", "CHE105909036"),
        ]
        for country, raw, expected in cases:
            with self.subTest(country=country, raw=raw):
                self.assertEqual(normalize_identifier(country, raw), expected)

    def test_identificativi_invalidi_errori_italiani(self):
        cases = [
            ("FR", "380129867", "cifra di controllo"),
            ("FR", "123", "SIREN non valido"),
            ("NO", "923609017", "cifra di controllo"),
            ("FI", "0112038-8", "cifra di controllo"),
            ("CZ", "00177042", "cifra di controllo"),
            ("PL", "12345678901", "numer KRS non valido"),
            ("CH", "105909036", "UID svizzero non valido"),
            ("IT", "12345678901", "paese non supportato"),
        ]
        for country, raw, fragment in cases:
            with self.subTest(country=country, raw=raw):
                with self.assertRaises(IdentifierError) as ctx:
                    normalize_identifier(country, raw)
                self.assertIn(fragment, str(ctx.exception))

    def test_looks_like_identifier_prudente(self):
        self.assertTrue(looks_like_identifier("FR", "380129866"))
        self.assertFalse(looks_like_identifier("FR", "Orange"))
        self.assertFalse(looks_like_identifier("PL", "28860"))  # corto: non auto
        self.assertTrue(looks_like_identifier("PL", "0000028860"))
        self.assertFalse(looks_like_identifier("CZ", "177041"))


class TestFrance(unittest.TestCase):
    def test_lookup_siren_nudo_e_filtro_esatto(self):
        http = SequenceHttp([(200, FR_PAYLOAD)])
        result = source(http).lookup("FR", "380129866")
        self.assertEqual(result.status.status, "ok")
        # Verificato live: q=siren:<n> da' 0; deve partire il numero nudo.
        self.assertIn("q=380129866", http.calls[0]["url"])
        self.assertNotIn("siren%3A", http.calls[0]["url"])
        entity = result.data["risultati"][0]
        self.assertEqual(entity["nome"], "ORANGE")
        self.assertEqual(entity["identificativo"]["valore"], "380129866")
        self.assertEqual(entity["stato_normalizzato"], "attivo")
        self.assertEqual(entity["altri_identificativi"]["piva_fr"], "FR46380129866")
        # Dirigenti mai riportati.
        self.assertNotIn("PERSONA DA NON RIPORTARE", json.dumps(result.data))
        self.assertEqual(
            result.data["provenienza"]["recuperato_il"],
            "2026-12-14T00:00:00+00:00",
        )
        self.assertIn("AMF", result.data["provenienza"]["regolatore_verifica_manuale"])

    def test_lookup_siren_assente_zero_risultati_non_errore(self):
        payload = {"results": [], "total_results": 0}
        result = source(SequenceHttp([(200, payload)])).lookup("FR", "380129866")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["trovati"], 0)
        self.assertTrue(any("nessun risultato" in w for w in result.data["avvertenze"]))

    def test_search_nome_avviso_omonimia_e_totale(self):
        payload = dict(FR_PAYLOAD, total_results=10000)
        result = source(SequenceHttp([(200, payload)])).search_name("FR", "Orange")
        self.assertEqual(result.data["totale_registro"], 10000)
        self.assertTrue(result.data["troncato"])
        self.assertTrue(any("omonimia" in w for w in result.data["avvertenze"]))


class TestNorwayFinlandCzech(unittest.TestCase):
    def test_no_lookup_e_search(self):
        http = SequenceHttp([(200, NO_PAYLOAD)])
        result = source(http).lookup("NO", "923609016")
        entity = result.data["risultati"][0]
        self.assertEqual(entity["nome"], "EKSEMPEL ASA")
        self.assertEqual(entity["stato_normalizzato"], "attivo")
        self.assertEqual(entity["nomi_alternativi"], ["GAMMELT NAVN ASA"])
        self.assertEqual(entity["attivita"][0]["codice"], "06.100")

        search_payload = {
            "_embedded": {"enheter": [NO_PAYLOAD]},
            "page": {"totalElements": 408, "size": 5, "number": 0},
        }
        result = source(SequenceHttp([(200, search_payload)])).search_name(
            "NO", "Eksempel"
        )
        self.assertEqual(result.data["totale_registro"], 408)
        self.assertTrue(result.data["troncato"])

    def test_no_fallimento_flag(self):
        payload = dict(NO_PAYLOAD, konkurs=True)
        result = source(SequenceHttp([(200, payload)])).lookup("NO", "923609016")
        self.assertEqual(
            result.data["risultati"][0]["stato_normalizzato"], "fallimento"
        )

    def test_no_404_non_trovato(self):
        result = source(SequenceHttp([(404, b"")])).lookup("NO", "923609016")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["trovati"], 0)

    def test_fi_lookup_stato_codice_non_interpretato(self):
        http = SequenceHttp([(200, FI_PAYLOAD)])
        result = source(http).lookup("FI", "0112038-9")
        self.assertIn("businessId=0112038-9", http.calls[0]["url"])
        entity = result.data["risultati"][0]
        self.assertEqual(entity["nome"], "Esimerkki Oyj")
        self.assertIn("Vanha Nimi Oy", entity["nomi_alternativi"])
        self.assertEqual(entity["stato_normalizzato"], "sconosciuto")
        self.assertIn("tradeRegisterStatus=1", entity["stato_registro"])
        self.assertIn("Public limited company", entity["forma_giuridica"])
        self.assertEqual(entity["indirizzo"]["citta"], "ESPOO")

    def test_cz_lookup_e_search_post(self):
        result = source(SequenceHttp([(200, CZ_PAYLOAD)])).lookup("CZ", "00177041")
        entity = result.data["risultati"][0]
        self.assertEqual(entity["stato_normalizzato"], "attivo")
        self.assertEqual(entity["altri_identificativi"]["dic_piva"], "CZ00177041")
        self.assertIn("stavZdrojeVr", entity["extra"]["registri_attivi"])

        http = SequenceHttp(
            [(200, {"pocetCelkem": 11, "ekonomickeSubjekty": [CZ_PAYLOAD]})]
        )
        result = source(http).search_name("CZ", "Priklad Auto", limit=1)
        self.assertEqual(http.calls[0]["method"], "POST")
        body = json.loads(http.calls[0]["body"].decode())
        self.assertEqual(body["obchodniJmeno"], "Priklad Auto")
        self.assertEqual(body["pocet"], 1)
        self.assertEqual(result.data["totale_registro"], 11)

    def test_cz_404_non_trovato(self):
        payload = {"kod": "NENALEZENO", "popis": "Nebyl nalezen"}
        result = source(SequenceHttp([(404, payload)])).lookup("CZ", "00177041")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["trovati"], 0)


class TestPolandSwitzerland(unittest.TestCase):
    def test_pl_lookup_registro_p(self):
        http = SequenceHttp([(200, PL_PAYLOAD)])
        result = source(http).lookup("PL", "0000028860")
        self.assertIn("rejestr=P", http.calls[0]["url"])
        entity = result.data["risultati"][0]
        self.assertEqual(entity["nome"], "PRZYKLAD SPOLKA AKCYJNA")
        self.assertEqual(entity["altri_identificativi"]["nip"], "7740001454")
        self.assertEqual(entity["attivita"][0]["codice"], "19.20.Z")
        # Persone mascherate mai riportate.
        self.assertNotIn("K*****", json.dumps(result.data))

    def test_pl_fallback_registro_s(self):
        http = SequenceHttp([(404, {"title": "Not Found"}), (200, PL_PAYLOAD)])
        result = source(http).lookup("PL", "0000028860")
        self.assertEqual(len(http.calls), 2)
        self.assertIn("rejestr=S", http.calls[1]["url"])
        self.assertEqual(result.data["trovati"], 1)

    def test_pl_non_trovato_e_204(self):
        http = SequenceHttp([(404, {}), (404, {})])
        result = source(http).lookup("PL", "0000028860")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["trovati"], 0)
        self.assertTrue(any("CEIDG" in w for w in result.data["avvertenze"]))

        result = source(SequenceHttp([(204, b"")])).lookup(
            "PL", "0000028860", register="P"
        )
        self.assertEqual(result.data["trovati"], 0)
        self.assertTrue(any("204" in w for w in result.data["avvertenze"]))

    def test_pl_ricerca_nome_skipped_senza_rete(self):
        http = SequenceHttp([])
        result = source(http).search_name("PL", "Przyklad")
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("non offre ricerca per nome", result.status.reason)
        self.assertEqual(http.calls, [])

    def test_ch_senza_credenziali_skipped_senza_rete(self):
        http = SequenceHttp([])
        result = source(http).lookup("CH", "CHE-105.909.036")
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("401", result.status.reason)
        self.assertEqual(http.calls, [])

    def test_ch_con_credenziali_mock_non_verificato_live(self):
        payload = [
            {
                "name": "Beispiel AG",
                "uid": {"uidFormatted": "CHE-105.909.036"},
                "ehraid": 123,
                "legalForm": {"id": 3, "name": "Aktiengesellschaft"},
                "status": "ACTIVE",
                "canton": "ZH",
                "legalSeat": "Zuerich",
                "address": {
                    "street": "Beispielstrasse",
                    "houseNumber": "1",
                    "swissZipCode": "8001",
                    "city": "Zuerich",
                },
            }
        ]
        http = SequenceHttp([(200, payload)])
        result = source(
            http, zefix_credentials=("utente-test", "password-test")
        ).lookup("CH", "CHE-105.909.036")
        self.assertEqual(result.status.status, "ok")
        self.assertTrue(
            http.calls[0]["headers"]["Authorization"].startswith("Basic ")
        )
        entity = result.data["risultati"][0]
        self.assertEqual(entity["nome"], "Beispiel AG")
        self.assertEqual(entity["stato_normalizzato"], "attivo")
        self.assertTrue(
            any("non verificato dal vivo" in w for w in result.data["avvertenze"])
        )


class TestErrorsAndDispatch(unittest.TestCase):
    def test_errori_http_italiani_distinti(self):
        cases = [
            (429, "limite di frequenza"),
            (503, "temporaneamente non disponibile"),
            (0, "non raggiungibile"),
            (401, "accesso rifiutato"),
        ]
        for status, fragment in cases:
            with self.subTest(status=status):
                result = source(SequenceHttp([(status, {"message": "raw"})])).lookup(
                    "NO", "923609016"
                )
                self.assertEqual(result.status.status, "error")
                self.assertIn(fragment, result.status.error)
                self.assertNotIn("raw", result.status.error)

    def test_json_inatteso_errore_italiano(self):
        result = source(SequenceHttp([(200, "non json")])).lookup("NO", "923609016")
        self.assertEqual(result.status.status, "error")
        self.assertIn("non JSON", result.status.error)

    def test_identificativo_malformato_nessuna_rete(self):
        http = SequenceHttp([])
        result = source(http).lookup("FR", "123")
        self.assertEqual(result.status.status, "error")
        self.assertIn("SIREN", result.status.error)
        self.assertEqual(http.calls, [])

    def test_paese_non_supportato_skipped(self):
        result = source(SequenceHttp([])).search("IT", "Esempio")
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("senza registro gratuito integrato", result.status.reason)

    def test_search_auto_rileva_identificativo(self):
        http = SequenceHttp([(200, FR_PAYLOAD)])
        result = search_country_registry(http, "FR", "380129866")
        self.assertEqual(result.data["query"]["tipo"], "identificativo")

        http = SequenceHttp([(200, FR_PAYLOAD)])
        result = search_country_registry(http, "FR", "Orange")
        self.assertEqual(result.data["query"]["tipo"], "nome")

    def test_limit_clampato(self):
        http = SequenceHttp([(200, FR_PAYLOAD)])
        source(http).search_name("FR", "Orange", limit=1000)
        self.assertIn("per_page=25", http.calls[0]["url"])


class _UrllibHttp:
    """Trasporto live SOLO per i test (precedente: tests/test_live.py).

    L'adapter di produzione ha guardie DNS/CGNAT e allowlist proxy che
    sul VM di lavoro bloccano questi host; qui si verifica il parsing
    contro gli endpoint ufficiali fissati nel modulo, con una sola
    richiesta innocua per registro. Mai usato dal codice di produzione.
    """

    def _call(self, method, url, headers, body=None):
        import urllib.error
        import urllib.request

        request = urllib.request.Request(
            url, data=body, headers=headers or {}, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=25) as response:
                return FakeResponse(
                    url, response.status, {}, response.read(), [], error=""
                )
        except urllib.error.HTTPError as exc:
            return FakeResponse(url, exc.code, {}, exc.read(), [], error="")
        except Exception as exc:  # rete assente: il test viene saltato
            return FakeResponse(url, 0, {}, b"", [], error=str(exc))

    def get(self, url, headers=None, params=None):
        return self._call("GET", url, headers)

    def post(self, url, data=None, headers=None):
        return self._call("POST", url, headers, data)


@unittest.skipUnless(LIVE, "test live: serve OSINTR_LIVE_TESTS=1")
class TestLiveCountryRegistries(unittest.TestCase):
    """Una richiesta innocua per registro, entita' note, nessuna chiave."""

    def _live_source(self):
        return CountryRegistriesSource(_UrllibHttp())

    def _check(self, country, identifier, expected_fragment):
        result = self._live_source().lookup(country, identifier)
        if result.status.status == "error":
            self.skipTest(f"{country} non raggiungibile: {result.status.error}")
        self.assertEqual(result.status.status, "ok", result.status)
        self.assertEqual(result.data["trovati"], 1, result.data)
        name = result.data["risultati"][0]["nome"].upper()
        self.assertIn(expected_fragment, name)

    def test_live_fr_orange(self):
        self._check("FR", "380129866", "ORANGE")

    def test_live_no_equinor(self):
        self._check("NO", "923609016", "EQUINOR")

    def test_live_fi_nokia(self):
        self._check("FI", "0112038-9", "NOKIA")

    def test_live_cz_skoda(self):
        self._check("CZ", "00177041", "AUTO")

    def test_live_pl_orlen(self):
        self._check("PL", "0000028860", "ORLEN")

    def test_live_ch_dormiente_senza_credenziali(self):
        result = self._live_source().lookup("CH", "CHE-105.909.036")
        self.assertEqual(result.status.status, "skipped")


if __name__ == "__main__":
    unittest.main()
