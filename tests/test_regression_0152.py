import copy
import json
import re
import time
import unittest
from pathlib import Path

from osintr.analysis.ai_insights import advanced_analysis, render_ai_section
from osintr.analysis.verdict import compute_verdict
from osintr.domain.targets import Target, TargetType
from osintr.scanners._common import ScannerConfig, ScannerServices
from osintr.scanners.domain import DomainScanner
from osintr.sources._common import error_result, ok_result
from osintr.sources.ai_chain import AIChain
from osintr.sources.infrastructure import InfrastructureConfig, InfrastructureSources
from osintr.testing.fakes import hermetic_infrastructure_kwargs
from osintr.use_cases.pivot import PivotConfig, PivotEngine
from tests.test_regression_0143 import Http

ROOT = Path(__file__).resolve().parents[1]


def clean_fast_report():
    return {
        "target": "esempio.com",
        "type": "domain",
        "performance": {
            "mode": "fast",
            "skipped_sources": ["exposures", "js_analysis", "theharvester"],
            "comparable_to_full": False,
        },
        "http_fingerprint": {"status_code": 200, "content_red_flags": {}},
        "virustotal": {"verdetto": "pulito", "motori_malevoli": 0, "motori_sospetti": 0, "totale_motori": 92},
        "otx": {"in_pulse": False, "numero_pulse": 0},
        "abusech": {"malicious": False},
        "whois": {"raw": "Domain Name: ESEMPIO.COM"},
        "findings": [],
        "source_status": {
            "virustotal": {"status": "ok"},
            "urlscan_search": {"status": "ok"},
            "abuseipdb": {"status": "ok"},
            "otx": {"status": "ok"},
            "greynoise": {"status": "ok"},
            "whois": {"status": "ok"},
            "abusech": {"status": "ok"},
            "http_fingerprint": {"status": "ok"},
            "exposures": {"status": "skipped", "reason": "saltata in modalita' --fast"},
            "js_analysis": {"status": "skipped", "reason": "saltata in modalita' --fast"},
            "theharvester": {"status": "skipped", "reason": "saltata in modalita' --fast"},
        },
        "errors": [],
    }


class FakeProvider:
    def __init__(self, text=None, fail=False):
        self.text = text
        self.fail = fail

    def complete(self, prompt, source_id="ai_advanced"):
        if self.fail:
            return error_result(source_id, "provider non raggiungibile")
        return ok_result(
            source_id,
            {"analysis": self.text, "provider": "groq", "model_used": "mock"},
        )


def advanced_payload():
    return json.dumps({
        "sintesi_caso": "Caso da verificare con fonti citate.",
        "sintesi_citazioni": ["verdict:esempio.com"],
        "score": 99,
        "verdetto": "ALTO RISCHIO",
        "confronto_fonti": [{
            "tema": "reputazione",
            "osservazione": "VirusTotal pulito ma esposizioni non controllate in fast.",
            "citazioni": ["source:esempio.com:virustotal", "source:esempio.com:exposures", "finding:inventato:X"],
        }],
        "contraddizioni": [{
            "tema": "copertura",
            "descrizione": "Controlli reputazione ok, finding decisivi saltati.",
            "come_verificare": "Scansione full.",
            "citazioni": ["verdict:esempio.com"],
        }],
        "risoluzione_entita": [{
            "candidato": "Nome Uguale",
            "esito": "possibile",
            "confidenza": 0.4,
            "motivazione": "Solo nome: omonimia possibile.",
            "cosa_manca_per_confermare": "Identificatore convergente.",
            "citazioni": ["target:esempio.com"],
        }],
        "prossimi_pivot": [{
            "entita_o_azione": "scansione full esempio.com",
            "motivo": "Recuperare esposizioni e JS.",
            "priorita": "alta",
            "citazioni": ["source:esempio.com:js_analysis"],
        }, {
            "entita_o_azione": "entita inventata",
            "motivo": "senza citazione valida",
            "priorita": "alta",
            "citazioni": ["entity:mai-vista.example"],
        }],
        "controllo_qualita": [{
            "problema": "Copertura fast insufficiente",
            "gravita": "alta",
            "azione": "Ripetere full prima del giudizio completo.",
            "citazioni": ["source:esempio.com:exposures"],
        }],
        "limiti": [{"testo": "Copertura fast parziale.", "citazioni": ["source:esempio.com:exposures"]}],
    })


class TestRegression0152(unittest.TestCase):
    def test_frase_promessa_assente_output_docs(self):
        pattern = re.compile(r"non\s+(è|e'|una)\s+una\s+promessa|non\s+una\s+promessa|senza\s+promesse|non\s+promettiamo", re.I)
        offenders = []
        for base in (ROOT / "osintr",):
            for path in base.rglob("*.py"):
                if pattern.search(path.read_text(encoding="utf-8", errors="ignore")):
                    offenders.append(str(path))
        for name in ("COMANDI.md", "CHANGELOG.md", "README.md", "GUIDA.md", "VERDICT_RULES.md"):
            path = ROOT / name
            if path.exists() and pattern.search(path.read_text(encoding="utf-8", errors="ignore")):
                offenders.append(name)
        self.assertEqual(offenders, [])

    def test_progresso_pivot_tempo_residuo_pulito(self):
        messages = []

        def scanner(value, _type, partial=None):
            if partial:
                partial({"source_status": {"dns": {"status": "ok"}}, "performance": {"pending_sources": ["whois"]}})
            time.sleep(0.22)
            return {"target": value, "type": "domain", "verdict": {"verdict": "DA VERIFICARE", "score": 0}}

        engine = PivotEngine(
            scanner=scanner,
            config=PivotConfig(depth=0, max_targets=1, seed_timeout=1, target_timeout=1, progress_interval=0.05, workers=1),
            progress=messages.append,
        )
        engine.run(["esempio.com"])
        self.assertTrue(any("tempo residuo stimato" in m for m in messages))
        self.assertFalse(any("promessa" in m.lower() for m in messages))

    def test_fast_dichiara_saltate_non_confrontabile_copertura(self):
        verdict = compute_verdict(clean_fast_report())
        self.assertNotEqual(verdict["verdict"], "PULITO")
        self.assertTrue(verdict["insufficient_data"])
        coverage = verdict["coverage"]
        self.assertEqual(coverage["scan_mode"], "fast")
        self.assertFalse(coverage["comparable_to_full"])
        self.assertTrue(coverage["coverage_insufficient"])
        self.assertEqual(
            coverage["decisive_finding_sources_skipped"],
            ["exposures", "js_analysis"],
        )
        self.assertIn("theharvester", coverage["fast_skipped_sources"])
        reasons = "\n".join(verdict["reasons"])
        self.assertIn("non confrontabile con una scansione full", reasons)
        self.assertIn("copertura insufficiente", reasons)
        self.assertIn("exposures", reasons)

    def test_scanner_fast_performance_elenco_saltate(self):
        http = Http()
        services = ScannerServices(
            infrastructure=InfrastructureSources(http=http, config=InfrastructureConfig(), **hermetic_infrastructure_kwargs()),
            http=http,
        )
        out = DomainScanner(
            services, ScannerConfig(fast=True, source_timeout=5, workers=4)
        ).scan(Target(raw="esempio.com", normalized="esempio.com", target_type=TargetType.DOMAIN))
        self.assertFalse(out["performance"]["comparable_to_full"])
        self.assertIn("exposures", out["performance"]["skipped_sources"])
        self.assertIn("js_analysis", out["performance"]["skipped_sources"])
        self.assertEqual(out["verdict"]["coverage"]["scan_mode"], "fast")
        self.assertTrue(out["verdict"]["coverage"]["coverage_insufficient"])

    def test_ai_advanced_fallback_citazioni_guardrail(self):
        report = clean_fast_report()
        report["verdict"] = compute_verdict(report)
        before = copy.deepcopy(report["verdict"])
        chain = AIChain(providers=[
            ("gemini", FakeProvider(fail=True)),
            ("groq", FakeProvider(text=advanced_payload())),
            ("openrouter", FakeProvider(text="non deve servire")),
        ])
        result = advanced_analysis(
            chain,
            report,
            reports={"esempio.com": report},
            correlations=[],
            entities=[],
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["provider"], "groq")
        self.assertNotIn("score", result)
        self.assertNotIn("verdetto", result)
        self.assertEqual(report["verdict"], before)
        self.assertEqual(result["citazioni_inventate_rimosse"], 2)
        self.assertEqual(len(result["prossimi_pivot"]), 1)
        self.assertIn("source:esempio.com:virustotal", result["confronto_fonti"][0]["citazioni"])
        rendered = render_ai_section({"advanced": result})
        self.assertIn("IA AVANZATA", rendered)
        self.assertIn("Controllo qualita'", rendered)

    def test_ai_advanced_provider_falliscono_scansione_continua(self):
        report = clean_fast_report()
        chain = AIChain(providers=[
            ("gemini", FakeProvider(fail=True)),
            ("groq", FakeProvider(fail=True)),
            ("openrouter", FakeProvider(fail=True)),
        ])
        result = advanced_analysis(chain, report, reports={"esempio.com": report})
        self.assertEqual(result["status"], "error")
        self.assertIn("Tutti i provider AI hanno fallito", result["error"])
        self.assertIn("scansione continua", result["error"])


if __name__ == "__main__":
    unittest.main()
