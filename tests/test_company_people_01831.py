"""Societa'/amministratori/soci e cambi nel tempo (solo sintetici)."""

import unittest

from osintr.analysis.case_compare import compare_case_scans, render_case_compare
from osintr.analysis.company_people import (
    classify_company_role,
    company_people_from_registry,
    company_people_from_report,
    company_snapshot_from_report,
)
from osintr.analysis.correlation import extract_fingerprints
from osintr.analysis.timeline_extract import extract_timeline, timeline_to_markdown
from osintr.analysis.watch import diff_states, snapshot_state
from osintr.presentation.markdown import generate_markdown_report
from osintr.scanners.company import CompanyScanner
from osintr.scanners._common import ScannerServices
from osintr.sources._common import ok_result
from osintr.domain.targets import Target, TargetType


REGISTRY = {
    "found": True,
    "cnpj": "11222333000181",
    "razao_social": "Alfa Sintetica Participacoes LTDA",
    "situacao_cadastral": "ATIVA",
    "data_situacao_cadastral": "2024-02-01",
    "socios": [
        {
            "nome": "Persona Sintetica Uno",
            "qualificacao": "Sócio-Administrador",
            "data_entrada": "2020-01-15",
            "identificador_socio": 2,
            "nome_representante_legal": "Persona Sintetica Due",
            "qualificacao_representante_legal": "Representante Legal",
        },
        {
            "nome": "Persona Sintetica Tre",
            "qualificacao": "Sócio",
            "data_entrada": "2021-06-01",
            "identificador_socio": 2,
        },
        {
            "nome": "Beta Sintetica Holding LTDA",
            "qualificacao": "Sócio",
            "data_entrada": "2019-03-01",
            "cnpj": "22333444000181",
            "identificador_socio": 1,
        },
        {
            "nome": "Persona Sintetica Quattro",
            "qualificacao": "Gerente",
            "data_entrada": "2018-01-01",
            "data_saida": "2023-12-31",
        },
    ],
}


def report(people_registry=None, scanned="2026-12-15T10:00:00+00:00"):
    return {
        "target": "11222333000181",
        "target_normalized": "11222333000181",
        "type": "cnpj",
        "scanned_at": scanned,
        "company_registry": people_registry or REGISTRY,
        "verdict": {"verdict": "DA VERIFICARE", "score": 10},
        "findings": [],
    }


class CompanyPeopleTests(unittest.TestCase):
    def test_role_classification_multilingual(self):
        self.assertEqual(
            classify_company_role("Sócio-Administrador"),
            "socio_amministratore",
        )
        self.assertEqual(classify_company_role("Gerente"), "amministratore")
        self.assertEqual(
            classify_company_role("Representante Legal"),
            "rappresentante_legale",
        )
        self.assertEqual(classify_company_role("Shareholder"), "socio")

    def test_registry_normalization_representative_and_former(self):
        people = company_people_from_registry(REGISTRY)
        by_name = {p["name"]: p for p in people}
        self.assertEqual(
            by_name["Persona Sintetica Uno"]["role_category"],
            "socio_amministratore",
        )
        self.assertEqual(
            by_name["Persona Sintetica Due"]["role_category"],
            "rappresentante_legale",
        )
        self.assertEqual(
            by_name["Beta Sintetica Holding LTDA"]["subject_type"],
            "persona_giuridica",
        )
        former = by_name["Persona Sintetica Quattro"]
        self.assertTrue(former["former"])
        self.assertEqual(former["status"], "cessato_dichiarato")
        self.assertFalse(any(p["identity_assertion"] for p in people))

    def test_invalid_dates_and_malformed_qsa_do_not_crash(self):
        people = company_people_from_registry({
            "socios": [
                {"nome": "Persona Sintetica", "qualificacao": "Sócio",
                 "data_entrada": "2024-99-99", "data_saida": "ieri"},
                None, 42, {"nome": ""},
            ],
            "qsa": None,
        })
        self.assertEqual(len(people), 1)
        self.assertIsNone(people[0]["joined_on"])
        self.assertFalse(people[0]["former"])

    def test_company_scanner_labels_real_roles(self):
        class Registries:
            def cnpj(self, value):
                return ok_result("brasilapi_cnpj", dict(REGISTRY))

        services = ScannerServices(registries=Registries())
        result = CompanyScanner(services).scan(
            Target("11222333000181", "11222333000181", TargetType.CNPJ)
        )
        data = result["data"] if "data" in result else result
        linked = {
            item["name"]: item["relation"]
            for item in data.get("linked_people", [])
        }
        self.assertEqual(linked["Persona Sintetica Tre"], "socio")
        self.assertEqual(
            linked["Persona Sintetica Uno"], "socio-amministratore"
        )
        self.assertIn("company_people_summary", data)

    def test_correlation_kinds_distinguish_former_and_legal_entity(self):
        _, weak = extract_fingerprints("11222333000181", report())
        kinds = {(kind, value) for kind, value in weak}
        self.assertIn(
            ("Amministratore societario", "PERSONA SINTETICA UNO"), kinds
        )
        self.assertIn(
            ("Rappresentante legale societario", "PERSONA SINTETICA DUE"),
            kinds,
        )
        self.assertIn(
            ("Ex amministratore societario", "PERSONA SINTETICA QUATTRO"),
            kinds,
        )
        self.assertNotIn(
            ("Socio societario", "BETA SINTETICA HOLDING LTDA"), kinds
        )

    def test_timeline_company_people_same_date_not_merged(self):
        registry = {
            **REGISTRY,
            "socios": [
                {"nome": "Persona Sintetica Uno", "qualificacao": "Sócio",
                 "data_entrada": "2020-01-15"},
                {"nome": "Persona Sintetica Due", "qualificacao": "Sócio",
                 "data_entrada": "2020-01-15"},
            ],
        }
        events = extract_timeline(report(registry))
        joined = [
            e for e in events
            if e["label"].startswith("Ingresso soggetto")
        ]
        self.assertEqual(len(joined), 2)
        self.assertIn("Persona Sintetica Uno", timeline_to_markdown(events))

    def test_watch_and_case_compare_company_changes(self):
        old = report(scanned="2026-01-01T10:00:00+00:00")
        changed_registry = {
            **REGISTRY,
            "situacao_cadastral": "SUSPENSA",
            "socios": REGISTRY["socios"][:2],
        }
        new = report(
            changed_registry, scanned="2026-12-15T10:00:00+00:00"
        )
        diff = diff_states(snapshot_state(old), snapshot_state(new))
        details = " ".join(c["detail"] for c in diff["changes"])
        self.assertIn("cessazione non provata", details)
        self.assertIn("scheda societaria cambiata", details)

        comparison = compare_case_scans([old, new])
        pair = comparison["target"][0]["prima_ultima"]
        self.assertTrue(pair["soggetti_societari"]["scomparsi"])
        self.assertIn("cessazione non provata", render_case_compare(comparison))

    def test_snapshot_and_markdown(self):
        snapshot = company_snapshot_from_report(report())
        self.assertEqual(snapshot["summary"]["amministratori"], 2)
        self.assertEqual(snapshot["summary"]["cessati_dichiarati"], 1)
        markdown = generate_markdown_report(report())
        self.assertIn("Persona Sintetica Tre (Sócio; dal 2021-06-01)", markdown)
        self.assertIn("stesso nominativo non prova", markdown)

    def test_report_dedupe_registry_and_linked(self):
        data = report()
        data["linked_people"] = [{
            "name": "Persona Sintetica Tre", "relation": "socio",
            "joined_on": "2021-06-01",
        }]
        people = company_people_from_report(data)
        matches = [
            p for p in people if p["name"] == "Persona Sintetica Tre"
        ]
        self.assertEqual(len(matches), 1)
        self.assertIn("linked_people", matches[0]["sources"])


if __name__ == "__main__":
    unittest.main()
