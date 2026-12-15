"""Correlazione telefonica: normalizzazione e confronto con i registri.

Caso esatto dell'indagine ESEMPIO: il telefono +558530000001 è il numero
registrato (``ddd_telefone_1`` = "8530000001") di 123 EXEMPLO PARTICIPACOES
LTDA (44.555.666/0001-81) e LOTTERIA ESEMPIO EXEMPLO SPE LTDA (33.444.555/0001-81).
Prima della correzione la correlazione lo perdeva perché confrontava la
stringa grezza del target con campi di registro mai letti.

Solo dati sintetici che replicano la forma dei report reali; nessun dato
personale reale oltre a quello già pubblico nell'indagine ESEMPIO.
"""

from __future__ import annotations

import unittest

from osintr.analysis.correlation import (
    canonical_phone,
    extract_fingerprints,
    find_correlations,
    normalize_phone,
    registry_phones,
)

PHONE = "+558530000001"
OTHER_PHONE = "+5585990000002"
CNPJ_369 = "44.555.666/0001-81"
CNPJ_CEARA_SPE = "33.444.555/0001-81"
CNPJ_SPE = "22.333.444/0001-81"


def _cnpj_report(cnpj, company, phone=None, socios=()):
    registry = {
        "found": True,
        "name": company,
        "razao_social": company,
        "situacao_cadastral": "ATIVA",
        "socios": [
            {"nome": name, "qualificacao": role} for name, role in socios
        ],
    }
    raw = {}
    if phone is not None:
        raw["brasilapi_cnpj"] = {"ddd_telefone_1": phone}
    return {
        "target": cnpj,
        "type": "cnpj",
        "target_raw": cnpj,
        "company_registry": registry,
        "raw_sources": raw,
        "source_status": {"brasilapi_cnpj": {"status": "ok"}},
        "errors": [],
        "findings": [],
    }


def _phone_report(phone):
    return {
        "target": phone,
        "type": "phone",
        "target_raw": phone,
        "source_status": {"phone_analysis": {"status": "ok"}},
        "errors": [],
        "findings": [],
    }


class TestPhoneNormalization(unittest.TestCase):
    def test_normalize_phone_strips_formatting(self):
        self.assertEqual(normalize_phone("+55 85 3000-0001"), "558530000001")
        self.assertEqual(normalize_phone("(85) 3000-0001"), "8530000001")
        self.assertEqual(normalize_phone(""), "")

    def test_canonical_phone_matches_target_and_registry(self):
        # Il target (+55...) e il registro (senza prefisso) diventano uno.
        self.assertEqual(canonical_phone(PHONE), "558530000001")
        self.assertEqual(canonical_phone("8530000001"), "558530000001")
        self.assertEqual(
            canonical_phone(PHONE), canonical_phone("8530000001")
        )

    def test_canonical_phone_mobile_11_digits(self):
        self.assertEqual(canonical_phone("11987654321"), "5511987654321")
        self.assertEqual(canonical_phone("+5511987654321"), "5511987654321")

    def test_canonical_phone_rejects_placeholders(self):
        # Numeri segnaposto dei registri (tutti zeri / stessa cifra).
        self.assertEqual(canonical_phone("000000000000"), "")
        self.assertEqual(canonical_phone("11111111111"), "")
        self.assertEqual(canonical_phone("123"), "")
        self.assertEqual(canonical_phone(""), "")


class TestRegistryPhones(unittest.TestCase):
    def test_reads_ddd_telefone_1(self):
        report = _cnpj_report(CNPJ_369, "123 EXEMPLO PARTICIPACOES LTDA", "8530000001")
        self.assertEqual(registry_phones(report), {"558530000001"})

    def test_ignores_placeholder_phone(self):
        report = _cnpj_report(CNPJ_SPE, "LOTTERIA ESEMPIO SPE LTDA", "000000000000")
        self.assertEqual(registry_phones(report), set())

    def test_no_phone_field(self):
        self.assertEqual(
            registry_phones(_cnpj_report(CNPJ_SPE, "LOTTERIA ESEMPIO SPE LTDA")), set()
        )


class TestSyntheticPhoneCorrelation(unittest.TestCase):
    def _reports(self):
        return {
            PHONE: _phone_report(PHONE),
            OTHER_PHONE: _phone_report(OTHER_PHONE),
            CNPJ_369: _cnpj_report(
                CNPJ_369,
                "123 EXEMPLO PARTICIPACOES LTDA",
                "8530000001",
                [("ANA ESEMPIO LIMA", "Sócio-Administrador")],
            ),
            CNPJ_CEARA_SPE: _cnpj_report(
                CNPJ_CEARA_SPE,
                "LOTTERIA ESEMPIO EXEMPLO SPE LTDA",
                "8530000001",
                [("ANA ESEMPIO LIMA", "Sócio-Administrador")],
            ),
            CNPJ_SPE: _cnpj_report(
                CNPJ_SPE,
                "LOTTERIA ESEMPIO SPE LTDA",
                "000000000000",
                [("ANA ESEMPIO LIMA", "Sócio-Administrador")],
            ),
        }

    def test_phone_target_is_strong_fingerprint(self):
        strong, _ = extract_fingerprints(PHONE, _phone_report(PHONE))
        self.assertIn(("Telefono", "558530000001"), strong)

    def test_phone_links_target_to_both_companies(self):
        correlations = find_correlations(self._reports())
        phone = [
            c
            for c in correlations
            if c["type"] == "Telefono" and c["value"] == "558530000001"
        ]
        self.assertEqual(len(phone), 1)
        self.assertEqual(phone[0]["strength"], "strong")
        self.assertEqual(
            sorted(phone[0]["targets"]),
            sorted([CNPJ_369, CNPJ_CEARA_SPE, PHONE]),
        )

    def test_unlinked_phone_does_not_correlate(self):
        correlations = find_correlations(self._reports())
        for corr in correlations:
            self.assertNotIn(OTHER_PHONE, corr["targets"])
        # E il segnaposto "000000000000" non genera nessuna correlazione.
        for corr in correlations:
            self.assertNotIn("000000000000", corr["value"])


if __name__ == "__main__":
    unittest.main()
