"""Regressione 0.18.9: cascata senza rumore menzioni/JS/ICIJ acronimo.

Caso sintetico modellato su fixture anonimizzata: dorking review, JS esterni e
match ICIJ sul solo acronimo non devono generare nodi ne' contaminare
il verdetto di rete; username verificato depth1 prima dei deboli depth2.
"""
import unittest

from osintr.use_cases.pivot import (
    PivotConfig, PivotEngine, extract_entities_detailed, network_verdict,
)


def _seed_report():
    return {
        "target": "qzxloteria.com", "type": "domain",
        "verdict": {"verdict": "DA VERIFICARE", "score": 9},
        "subdomains": {"subdomains": ["ce.qzxloteria.com"]},
        "similar_domains": {"registered_found": [{"domain": "qzxloteria.info"}]},
        "whois": {"raw": "Registrant Organization: QZX CLUB\n"},
        "telegram": {"direct_handle_check": {
            "checked_handle": "qzxloteria", "page_found": True,
            "channel_title": "QZX LOTERIA",
            "channel_description": "contato @qzxloteria",
        }},
        "dorking": {'"qzxloteria.com" -site:qzxloteria.com': {"results": [
            {"title": "check if site is scam or legit - qzxloteria.com Reviews",
             "url": "https://www.scamadviser.example/check-website/qzxloteria.com"},
        ], "count": 1}},
        "js_analysis": {
            "external_urls": ["https://fb.example/x", "https://www.w3.example/"],
            "scripts": [{"url": "https://cdn.example.net/lib.js"}],
            "emails": [], "wallets": {}, "handles": [],
        },
    }


def _company_report(name):
    return {
        "target": name, "type": "company_name",
        "verdict": {"verdict": "DA VERIFICARE", "score": 0},
        "dorking": {f'"{name}" CNPJ': {"results": [], "count": 0}},
        "icij": {"query": name, "strong_match": False, "matches": [
            {"name": "QZX Limited", "type": "Entity", "score": 50.0, "match": False},
            {"name": "QZX Foundation", "type": "Officer", "score": 42.0, "match": False},
            {"name": "CLUB MORGAN, BARBADOS", "type": "Address", "score": 13.0, "match": False},
            {"name": "MED CLUB SWIEQI", "type": "Address", "score": 40.0, "match": False},
        ]},
    }


class PivotNoise0189Tests(unittest.TestCase):
    def test_cascade_only_pertinent_branch(self):
        reports = {
            "qzxloteria.com": _seed_report(),
            "QZX CLUB": _company_report("QZX CLUB"),
            "QZX LOTERIA": _company_report("QZX LOTERIA"),
        }
        def scanner(value, typ):
            return reports.get(value, {
                "target": value, "type": typ,
                "verdict": {"verdict": "DA VERIFICARE", "score": 0},
            })
        result = PivotEngine(
            scanner=scanner,
            config=PivotConfig(depth=2, max_targets=25, workers=4),
        ).run(["qzxloteria.com"])
        targets = [n["target"] for n in result["nodes"]]
        self.assertEqual(
            set(targets),
            {"qzxloteria.com", "ce.qzxloteria.com", "qzxloteria",
             "QZX CLUB", "QZX LOTERIA", "qzxloteria.info"},
        )
        # username verificato depth1 scansionato (prima mai, budget rumore)
        self.assertIn("qzxloteria", targets)
        self.assertEqual(result["network_verdict"]["score"], 9)
        self.assertEqual(result["network_verdict"]["excluded_weak_branches"], [])
        discarded = {(d["value"], d["source"]) for d in result["discarded_entities"]}
        self.assertTrue(any(src == "dorking" for _, src in discarded))
        self.assertTrue(any(src == "icij" for _, src in discarded))

    def test_js_external_never_full_scan_unless_brand(self):
        entities, discarded = extract_entities_detailed(
            _seed_report(), "qzxloteria.com", "domain")
        values = {e.value for e in entities}
        self.assertNotIn("fb.example", values)
        self.assertNotIn("www.w3.example", values)
        self.assertNotIn("cdn.example.net", values)
        self.assertTrue(any(d["source"] == "js_analysis" for d in discarded))

    def test_network_verdict_excludes_weak_branch(self):
        nodes = [
            {"target": "qzxloteria.com", "depth": 0, "source": "seed",
             "from_target": "", "status": "ok",
             "verdict": {"verdict": "DA VERIFICARE", "score": 9}},
            {"target": "fb.example", "depth": 2, "source": "js_analysis",
             "from_target": "scamadviser.example", "status": "ok",
             "verdict": {"verdict": "ALTO RISCHIO", "score": 74}},
        ]
        verdict = network_verdict(nodes, [])
        self.assertEqual(verdict["score"], 9)
        self.assertEqual(verdict["excluded_weak_branches"], ["fb.example"])

    def test_icij_acronym_weak_no_points(self):
        from osintr.analysis.verdict import compute_verdict
        report = {
            "target": "QZX LOTERIA", "type": "company_name",
            "company_name": "QZX LOTERIA",
            "icij": {"query": "QZX LOTERIA", "strong_match": True, "matches": [
                {"name": "QZX Limited", "type": "Entity",
                 "score": 95.0, "match": True},
            ]},
            "source_status": {"icij": {"status": "ok"}},
        }
        verdict = compute_verdict(report)
        codes = {s.get("code") for s in verdict.get("signals", [])}
        self.assertNotIn("icij_strong_match", codes)


if __name__ == "__main__":
    unittest.main()
