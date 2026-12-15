"""Test grafo HTML + export STIX/MISP/CSV/JSONL (v0.12.0), offline.

Fixture pivot/caso/report con dati fittizi e un segreto fittizio che
non deve mai uscire in chiaro; escape HTML anti-XSS dai dati target;
nessuna risorsa esterna nel file HTML.
"""

from __future__ import annotations

import csv
import io
import json
import os
import tempfile
import unittest

from osintr.analysis.graph_model import (
    detect_and_build,
    model_from_case,
    model_from_demo,
    model_from_pivot,
    model_from_report,
    redact_text,
)
from osintr.analysis.interop_export import (
    export_csv,
    export_jsonl,
    export_misp,
    export_stix,
    render_export,
)
from osintr.cli import main
from osintr.cli_new import main_new
from osintr.presentation.html_report import render_html_report

SECRET = "SUPERSEGRETO123456"


def _report(target="esempio.com", **overrides):
    base = {
        "target": target,
        "target_normalized": target,
        "type": "domain",
        "scanned_at": "2026-12-12T10:00:00+00:00",
        "verdict": {
            "verdict": "SOSPETTO",
            "score": 33,
            "reasons": [f"<script>alert(1)</script> api_key={SECRET}"],
            "signals": [
                {"code": "WEB_NOINDEX", "points": 8, "detail": "noindex"}
            ],
        },
        "site_findings": [
            {
                "code": "WEB_SECRET_EXPOSED",
                "severity": "high",
                "detail": f"segreto redatto, chiave api_key={SECRET}",
            }
        ],
        "timeline": [
            {
                "date": "2026-06-23",
                "label": "Dominio registrato",
                "source": "whois",
                "confidence": "approssimata",
            }
        ],
        "evidence_bundle": {
            "bundle_dir": "evidenze/esempio",
            "manifest": "evidenze/esempio/manifest.json",
            "manifest_sha256": "a" * 64,
            "screenshot": "non disponibile",
        },
        "ai_insights": {"explain": {"text": "sintesi <i>AI</i> consultiva"}},
        "contacts": {"emails": ["contatti@esempio.com"]},
    }
    base.update(overrides)
    return base


def _pivot():
    return {
        "mode": "pivot",
        "seeds": ["esempio.com"],
        "nodes": [
            {
                "target": "esempio.com",
                "type": "domain",
                "status": "ok",
                "depth": 0,
                "verdict": {"verdict": "SOSPETTO", "score": 33, "reasons": ["x"]},
            },
            {
                "target": "500000000",
                "type": "nif_pt",
                "status": "ok",
                "depth": 1,
                "from_target": "esempio.com",
                "source": "sito",
                "confidence": "alta",
                "verdict": {"verdict": "DA VERIFICARE", "score": 5, "reasons": []},
            },
            {
                "target": "Nome Cognome",
                "type": "person",
                "status": "ok",
                "depth": 2,
                "from_target": "500000000",
                "source": "registro",
                "confidence": "media",
                "verdict": {"verdict": "DA VERIFICARE", "score": 0, "reasons": []},
            },
        ],
        "edges": [
            {
                "from": "esempio.com",
                "to": "500000000",
                "to_type": "nif_pt",
                "confidence": "alta",
                "strength": "forte",
                "source": "sito",
                "reason": "NIF dichiarato sul sito",
            },
            {
                "from": "500000000",
                "to": "Nome Cognome",
                "to_type": "person",
                "confidence": "media",
                "strength": "debole",
                "source": "registro",
                "reason": "gerente da registro, omonimia possibile",
            },
        ],
        "entities_discovered": [
            {
                "value": "contatti@esempio.com",
                "type": "email",
                "confidence": "alta",
                "source": "contatti",
                "reason": "email di contatto",
            }
        ],
        "correlations": [
            {
                "type": "Telefono",
                "value": "+390000000000",
                "strength": "strong",
                "targets": ["esempio.com", "500000000"],
            }
        ],
        "network_verdict": {
            "verdict": "SOSPETTO",
            "score": 38,
            "reasons": ["target sospetti nella rete"],
        },
    }


class TestGraphModel(unittest.TestCase):
    def test_redaction(self):
        self.assertNotIn(SECRET, redact_text(f"api_key={SECRET}"))
        self.assertNotIn(SECRET, redact_text(f"Bearer {SECRET}abcdef"))
        self.assertNotIn(
            "ghp_" + "1234567890abcdefghij",
            redact_text("token ghp_" + "1234567890abcdefghij"),
        )

    def test_model_from_report(self):
        model = model_from_report(_report(), case_ref="CASO-1", analyst="Analista")
        self.assertEqual(model["verdict"]["verdict"], "SOSPETTO")
        self.assertEqual(model["case_ref"], "CASO-1")
        labels = [n["label"] for n in model["nodes"]]
        self.assertIn("esempio.com", labels)
        self.assertTrue(model["findings"])
        self.assertTrue(model["timeline"])
        self.assertEqual(model["evidence"][0]["manifest_sha256"], "a" * 64)
        self.assertNotIn(SECRET, json.dumps(model))

    def test_model_from_pivot(self):
        model = model_from_pivot(_pivot(), {"esempio.com": _report()})
        self.assertEqual(model["kind"], "pivot")
        self.assertEqual(model["verdict"]["score"], 38)
        kinds = {n["kind"] for n in model["nodes"]}
        self.assertIn("identifier", kinds)  # telefono condiviso
        self.assertTrue(any(e["kind"] == "correlation" for e in model["edges"]))
        self.assertTrue(any(e["kind"] == "pivot" for e in model["edges"]))
        self.assertNotIn(SECRET, json.dumps(model))

    def test_model_from_case_and_detect(self):
        case = {
            "ref": "CASO-9",
            "title": "Titolo",
            "notes": "",
            "targets": [
                {"target": "esempio.com", "target_type": "domain",
                 "added_at": "2026-12-12T10:00:00+00:00"}
            ],
            "events": [
                {
                    "kind": "scansione",
                    "target": "esempio.com",
                    "summary": "esempio.com verdetto SOSPETTO",
                    "path": "",
                    "created_at": "2026-12-12T10:05:00+00:00",
                    "data": {"evidence_manifest_sha256": "b" * 64,
                             "evidence_manifest": "evidenze/manifest.json"},
                }
            ],
        }
        model = model_from_case(case, {"esempio.com": _report()})
        self.assertEqual(model["kind"], "caso")
        self.assertTrue(any(n["kind"] == "case" for n in model["nodes"]))
        self.assertTrue(model["timeline"])
        self.assertEqual(detect_and_build(_pivot())["kind"], "pivot")
        self.assertEqual(detect_and_build(case)["kind"], "caso")
        self.assertEqual(detect_and_build(_report())["kind"], "singola")

    def test_demo_model_fictional(self):
        model = model_from_demo()
        self.assertEqual(model["verdict"]["verdict"], "SOSPETTO")
        self.assertEqual(model["verdict"]["score"], 33)
        self.assertIn("cripto-esempio.com", [n["label"] for n in model["nodes"]])


class TestHtmlReport(unittest.TestCase):
    def test_html_offline_escape_filters(self):
        model = model_from_pivot(_pivot(), {"esempio.com": _report()})
        page = render_html_report(model)
        self.assertIn("<svg", page)
        self.assertIn('id="filter-type"', page)
        self.assertIn('id="filter-strength"', page)
        self.assertIn('id="search"', page)
        self.assertIn("Dettaglio nodo", page)
        self.assertIn("Sintesi AI (separata, consultiva)", page)
        self.assertIn("a" * 64, page)  # hash prove
        # Offline: nessuna risorsa esterna caricata.
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        self.assertNotIn("<script src", page)
        self.assertNotIn("<link", page)
        # Anti-XSS: payload del target solo escapato.
        self.assertNotIn("<script>alert(1)</script>", page)
        single = render_html_report(model_from_report(_report()))
        self.assertNotIn("<script>alert(1)</script>", single)
        self.assertIn("&lt;script&gt;alert(1)", single)
        self.assertNotIn(SECRET, page)
        # Dimensione ragionevole.
        self.assertLess(len(page.encode("utf-8")), 400_000)


class TestInteropExport(unittest.TestCase):
    def setUp(self):
        self.model = model_from_pivot(_pivot(), {"esempio.com": _report()})

    def test_stix_bundle_structure(self):
        bundle = export_stix(self.model)
        self.assertEqual(bundle["type"], "bundle")
        types = [o["type"] for o in bundle["objects"]]
        for expected in ("identity", "observed-data", "indicator",
                         "relationship", "report"):
            self.assertIn(expected, types)
        ids = [o["id"] for o in bundle["objects"]]
        self.assertEqual(len(ids), len(set(ids)))
        for obj in bundle["objects"]:
            self.assertEqual(obj["spec_version"], "2.1")
            self.assertIn("--", obj["id"])
        report = [o for o in bundle["objects"] if o["type"] == "report"][0]
        self.assertTrue(report["object_refs"])
        self.assertEqual(report["x_osintr_tlp"], "TLP:AMBER")
        rels = [o for o in bundle["objects"] if o["type"] == "relationship"]
        self.assertTrue(all(r["relationship_type"] == "related-to" for r in rels))
        # UUID deterministici: stessa esportazione, stessi id.
        again = export_stix(self.model)
        self.assertEqual(
            [o["id"] for o in bundle["objects"]],
            [o["id"] for o in again["objects"]],
        )
        self.assertNotIn(SECRET, json.dumps(bundle))

    def test_misp_event(self):
        event = export_misp(self.model)["Event"]
        self.assertFalse(event["published"])
        attr_types = {a["type"] for a in event["Attribute"]}
        self.assertIn("domain", attr_types)
        self.assertIn("sha256", attr_types)
        tags = {t["name"] for t in event["Tag"]}
        self.assertIn("tlp:amber", tags)
        self.assertIn("osintr:verdetto-sospetto", tags)
        self.assertTrue(all(a["to_ids"] is False for a in event["Attribute"]))
        self.assertNotIn(SECRET, json.dumps(event))

    def test_csv_sections(self):
        rows = list(csv.DictReader(io.StringIO(export_csv(self.model))))
        self.assertIn("esempio.com", [r["label"] for r in rows])
        findings = list(
            csv.DictReader(io.StringIO(export_csv(self.model, section="findings")))
        )
        self.assertTrue(any(r["code"] == "WEB_SECRET_EXPOSED" for r in findings))
        edges = list(
            csv.DictReader(
                io.StringIO(export_csv(self.model, section="correlations"))
            )
        )
        self.assertTrue(any(r["kind"] == "correlation" for r in edges))
        self.assertNotIn(SECRET, export_csv(self.model, section="findings"))

    def test_jsonl_records(self):
        lines = [json.loads(line) for line in export_jsonl(self.model).splitlines()]
        kinds = {line["record"] for line in lines}
        self.assertEqual(kinds, {"timeline", "finding", "entity"})
        self.assertNotIn(SECRET, export_jsonl(self.model))

    def test_render_export_unknown_format_italian(self):
        with self.assertRaises(ValueError) as ctx:
            render_export(self.model, "xml")
        self.assertIn("formato export non supportato", str(ctx.exception))


class TestExportCli(unittest.TestCase):
    def test_export_subcommands_and_case_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = os.path.join(tmp, "report.json")
            with open(report_path, "w", encoding="utf-8") as handle:
                json.dump(_report(), handle)
            html_path = os.path.join(tmp, "rete.html")
            self.assertEqual(
                main_new(["export", "html", report_path, "--output", html_path]), 0
            )
            with open(html_path, encoding="utf-8") as handle:
                self.assertIn("<svg", handle.read())
            stix_path = os.path.join(tmp, "caso.stix.json")
            self.assertEqual(
                main_new(["export", "stix", report_path, "--output", stix_path]), 0
            )
            with open(stix_path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["type"], "bundle")
            # Nessun input: errore italiano pulito, codice 2.
            self.assertEqual(main_new(["export", "csv"]), 2)
            # Caso locale -> HTML.
            os.environ["OSINTR_CASES_DB"] = os.path.join(tmp, "cases.db")
            try:
                self.assertEqual(main_new(["case", "create", "CASO-HTML"]), 0)
                case_html = os.path.join(tmp, "caso.html")
                self.assertEqual(
                    main_new(
                        ["case", "export", "CASO-HTML", "--format", "html",
                         "--output", case_html]
                    ),
                    0,
                )
                with open(case_html, encoding="utf-8") as handle:
                    self.assertIn("Caso CASO-HTML", handle.read())
            finally:
                os.environ.pop("OSINTR_CASES_DB", None)

    def test_demo_html_and_report_html_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo_html = os.path.join(tmp, "demo.html")
            self.assertEqual(
                main(["--demo", "--html", demo_html, "--output", tmp]), 0
            )
            with open(demo_html, encoding="utf-8") as handle:
                page = handle.read()
            self.assertIn("cripto-esempio.com", page)
            self.assertNotIn("https://", page)
            report_path = os.path.join(tmp, "pivot.json")
            with open(report_path, "w", encoding="utf-8") as handle:
                json.dump(_pivot(), handle)
            out_html = os.path.join(tmp, "pivot.html")
            self.assertEqual(
                main(
                    ["--report", report_path, "--html-network", out_html,
                     "--export-format", "jsonl", "--output", tmp]
                ),
                0,
            )
            self.assertTrue(os.path.isfile(out_html))
            self.assertTrue(
                any(name.endswith(".jsonl") for name in os.listdir(tmp))
            )


if __name__ == "__main__":
    unittest.main()
