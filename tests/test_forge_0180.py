"""v0.18.0: modulo forge offline (citazioni/fonti/versioni/caso).

Implementazione originale stdlib ispirata ai concetti OSINT Forge
(Apache-2.0). Nessuna rete: tutti i dati sono fixture locali.
"""

import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from osintr.analysis.forge import (
    CASE_MANIFEST_NAME,
    assess_source_independence,
    compare_csv_versions,
    compare_html_versions,
    compare_json_versions,
    compare_report_json,
    compare_text_versions,
    compare_versions,
    document_file_metadata,
    document_text_metadata,
    export_case_archive,
    find_contradictions,
    format_subtitle_timestamp,
    import_case_archive,
    normalize_text,
    parse_browser_history_export,
    parse_subtitles,
    redact_url,
    score_hypotheses,
    search_subtitles,
    sha256_text,
    strip_html,
    validate_claim_citations,
    validate_hypotheses,
    verify_case_archive,
)


def _jsonable(value):
    json.dumps(value)
    return True


class TestClaimCitations(unittest.TestCase):
    def test_valid_exact_quote_lines_and_hash(self):
        text = "prima riga\nIl dominio e' stato registrato nel 2020.\nterza"
        result = validate_claim_citations(
            [{
                "id": "c1",
                "text": "Registrato nel 2020",
                "citations": [{
                    "source_id": "whois",
                    "quote": "registrato nel 2020",
                    "line_start": 2,
                    "line_end": 2,
                    "sha256": sha256_text(text),
                }],
            }],
            {"whois": {"text": text}},
        )
        self.assertTrue(result["ok"])
        citation = result["claims"][0]["citations"][0]
        self.assertEqual(citation["quote_match"], "exact")
        self.assertEqual(citation["matched_lines"], [2])
        self.assertTrue(citation["hash_ok"])
        self.assertTrue(_jsonable(result))

    def test_normalized_quote_and_multiline(self):
        result = validate_claim_citations(
            [{
                "id": "c1", "text": "x",
                "citations": [{"source_id": "s", "quote": "hello brave new world"}],
            }],
            {"s": {"text": "Hello   brave\nnew   WORLD"}},
        )
        citation = result["claims"][0]["citations"][0]
        self.assertTrue(citation["ok"])
        self.assertEqual(citation["quote_match"], "normalized")
        self.assertEqual(citation["matched_lines"], [1, 2])

    def test_missing_quote_source_and_no_citations(self):
        result = validate_claim_citations(
            [
                {"id": "a", "text": "x", "citations": [
                    {"source_id": "s", "quote": "assente"}]},
                {"id": "b", "text": "y", "citations": [
                    {"source_id": "ghost", "quote": "q"}]},
                {"id": "c", "text": "z", "citations": []},
            ],
            {"s": {"text": "contenuto reale"}},
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["summary"]["valid_claims"], 0)
        self.assertEqual(result["summary"]["invalid_citations"], 2)
        self.assertIn("nessuna citazione", result["claims"][2]["errors"][0])

    def test_hash_mismatch_and_bad_line_range(self):
        result = validate_claim_citations(
            [{
                "id": "c1", "text": "x",
                "citations": [{
                    "source_id": "s", "quote": "testo",
                    "line_start": 5, "line_end": 9, "sha256": "0" * 64,
                }],
            }],
            {"s": {"text": "testo\nseconda"}},
        )
        citation = result["claims"][0]["citations"][0]
        self.assertFalse(citation["ok"])
        self.assertFalse(citation["hash_ok"])
        self.assertFalse(citation["line_range_ok"])
        self.assertEqual(len(citation["errors"]), 2)

    def test_quote_outside_cited_lines_fails(self):
        result = validate_claim_citations(
            [{
                "id": "c1", "text": "x",
                "citations": [{
                    "source_id": "s", "quote": "segreto",
                    "line_start": 1, "line_end": 1,
                }],
            }],
            {"s": {"text": "pubblico\nsegreto"}},
        )
        self.assertFalse(result["claims"][0]["citations"][0]["quote_found"])

    def test_records_by_id_and_index(self):
        sources = {"db": {"records": [
            {"id": "r1", "name": "Alpha", "city": "Roma"},
            {"id": "r2", "name": "Beta", "city": "Milano"},
        ]}}
        result = validate_claim_citations(
            [
                {"id": "a", "text": "x", "citations": [
                    {"source_id": "db", "record_id": "r2", "quote": "Milano"}]},
                {"id": "b", "text": "y", "citations": [
                    {"source_id": "db", "record_index": 9, "quote": "Alpha"}]},
            ],
            sources,
        )
        self.assertTrue(result["claims"][0]["ok"])
        self.assertFalse(result["claims"][1]["ok"])
        self.assertFalse(
            result["claims"][1]["citations"][0]["record_found"])

    def test_file_source_with_base_dir_and_traversal_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "case"
            base.mkdir()
            (base / "nota.txt").write_text("prova documentale\n", encoding="utf-8")
            (Path(tmp) / "fuori.txt").write_text("fuori\n", encoding="utf-8")
            ok = validate_claim_citations(
                [{"id": "a", "text": "x", "citations": [
                    {"source_id": "f", "quote": "prova documentale"}]}],
                {"f": {"path": "nota.txt"}},
                base_dir=base,
            )
            self.assertTrue(ok["ok"])
            self.assertEqual(
                ok["claims"][0]["citations"][0]["computed_sha256"],
                hashlib.sha256(b"prova documentale\n").hexdigest(),
            )
            bad = validate_claim_citations(
                [{"id": "a", "text": "x", "citations": [
                    {"source_id": "f", "quote": "fuori"}]}],
                {"f": {"path": "../fuori.txt"}},
                base_dir=base,
            )
            self.assertFalse(bad["ok"])
            self.assertIn(
                "path traversal",
                bad["claims"][0]["citations"][0]["errors"][0],
            )

    def test_require_quote_and_hash(self):
        result = validate_claim_citations(
            [{"id": "a", "text": "x", "citations": [{"source_id": "s"}]}],
            {"s": {"text": "testo"}},
            require_quote=True,
            require_hash=True,
        )
        errors = result["claims"][0]["citations"][0]["errors"]
        self.assertEqual(len(errors), 2)

    def test_duplicate_claim_ids(self):
        claim = {"id": "dup", "text": "x", "citations": [
            {"source_id": "s", "quote": "testo"}]}
        result = validate_claim_citations(
            [claim, dict(claim)], {"s": {"text": "testo"}})
        self.assertFalse(result["claims"][1]["ok"])


class TestSourceIndependence(unittest.TestCase):
    def test_same_host_and_near_duplicate(self):
        body = " ".join(f"parola{i}" for i in range(40))
        result = assess_source_independence([
            {"id": "a", "url": "https://www.testata.example/articolo",
             "text": body},
            {"id": "b", "url": "https://testata.example/altro", "text": body},
            {"id": "c", "url": "https://altra.example/notizia",
             "text": "contenuto completamente diverso con altre parole"},
        ])
        self.assertEqual(result["independent_groups"], 2)
        self.assertEqual(result["groups"][0], ["a", "b"])
        reasons = result["pairs"][0]["reasons"]
        self.assertIn("same_host", reasons)
        self.assertIn("near_duplicate_text", reasons)
        self.assertTrue(_jsonable(result))

    def test_same_publisher_and_explicit_attribution(self):
        result = assess_source_independence([
            {"id": "a", "publisher": "Agenzia X", "text": "prima versione"},
            {"id": "b", "publisher": "agenzia x", "text": "testo diverso"},
            {"id": "c", "publisher": "Blog Y", "text": "ripresa",
             "attribution": "Agenzia X"},
            {"id": "d", "publisher": "Giornale Z",
             "text": "inchiesta originale indipendente"},
        ])
        self.assertEqual(result["independent_groups"], 2)
        self.assertIn(["a", "b", "c"], result["groups"])

    def test_attribution_in_text(self):
        result = assess_source_independence([
            {"id": "a", "publisher": "Agenzia X",
             "text": "il fatto e' avvenuto ieri mattina in citta'"},
            {"id": "b", "publisher": "Blog Y",
             "text": "Secondo Agenzia X, il fatto sarebbe avvenuto ieri"},
        ])
        self.assertEqual(result["independent_groups"], 1)
        self.assertIn("attribution_in_text", result["pairs"][0]["reasons"])

    def test_independent_sources_stay_separate(self):
        result = assess_source_independence({
            "a": {"publisher": "Uno", "text": "alpha beta gamma delta epsilon"},
            "b": {"publisher": "Due", "text": "zeta eta theta iota kappa"},
        })
        self.assertEqual(result["independent_groups"], 2)
        self.assertEqual(result["summary"]["dependent_pairs"], 0)

    def test_identical_title_alone_is_weak_signal(self):
        result = assess_source_independence([
            {"id": "a", "publisher": "Uno", "title": "Titolo identico qui",
             "text": "corpo uno alpha beta gamma"},
            {"id": "b", "publisher": "Due", "title": "Titolo identico qui",
             "text": "corpo due delta epsilon zeta"},
        ])
        self.assertEqual(result["independent_groups"], 2)
        self.assertFalse(result["pairs"][0]["dependent"])


class TestVersionCompare(unittest.TestCase):
    def test_text_diff(self):
        result = compare_text_versions("a\nb\nc", "a\nB\nc\nd")
        self.assertTrue(result["changed"])
        self.assertEqual(result["summary"]["added_lines"], 2)
        self.assertEqual(result["summary"]["removed_lines"], 1)
        self.assertTrue(any(line.startswith("+d")
                            for line in result["unified_diff"]))
        same = compare_text_versions("uguale", "uguale")
        self.assertFalse(same["changed"])
        self.assertEqual(same["summary"]["similarity"], 1.0)

    def test_text_ignore_case_and_whitespace(self):
        result = compare_text_versions(
            "Hello  World", "hello world",
            ignore_case=True, ignore_whitespace=True)
        self.assertFalse(result["changed"])

    def test_strip_html_removes_script_and_style(self):
        html = ("<html><head><title>Titolo</title><style>.x{}</style>"
                "<script>alert(1)</script></head>"
                "<body><h1>Ciao &amp; benvenuti</h1><p>Primo</p>"
                "<p>Secondo</p></body></html>")
        text = strip_html(html)
        self.assertIn("Ciao & benvenuti", text)
        self.assertNotIn("alert", text)
        self.assertNotIn("Titolo", text)

    def test_html_diff_title_links_meta(self):
        old = ('<html><head><title>Vecchio</title>'
               '<meta name="description" content="prima"></head>'
               '<body><p>Testo</p><a href="/a">A</a></body></html>')
        new = ('<html><head><title>Nuovo</title>'
               '<meta name="description" content="dopo"></head>'
               '<body><p>Testo aggiornato</p><a href="/b">B</a></body></html>')
        result = compare_html_versions(old, new)
        self.assertTrue(result["changed"])
        self.assertEqual(result["title"], {"old": "Vecchio", "new": "Nuovo"})
        self.assertEqual(result["links_added"], ["/b"])
        self.assertEqual(result["links_removed"], ["/a"])
        self.assertIn("description", result["meta_changes"])

    def test_csv_with_key(self):
        old = "id,nome,citta\n1,Alpha,Roma\n2,Beta,Milano\n3,Gamma,Napoli\n"
        new = "id,nome,citta\n1,Alpha,Roma\n2,Beta,Torino\n4,Delta,Bari\n"
        result = compare_csv_versions(old, new, key="id")
        self.assertTrue(result["changed"])
        self.assertEqual([r["id"] for r in result["added_rows"]], ["4"])
        self.assertEqual([r["id"] for r in result["removed_rows"]], ["3"])
        self.assertEqual(result["changed_rows"][0]["key"], "2")
        self.assertEqual(
            result["changed_rows"][0]["changes"]["citta"],
            {"old": "Milano", "new": "Torino"},
        )

    def test_csv_without_key_and_columns(self):
        result = compare_csv_versions(
            "a,b\n1,2\n3,4\n", "a,b,c\n1,2,x\n5,6,y\n")
        self.assertEqual(result["summary"]["columns_added"], ["c"])
        self.assertEqual(result["summary"]["added_rows"], 2)
        self.assertEqual(result["summary"]["removed_rows"], 2)

    def test_csv_tsv_and_list_of_dicts(self):
        result = compare_csv_versions(
            "id\tvalore\n1\tx\n", [{"id": "1", "valore": "y"}], key="id")
        self.assertEqual(result["changed_rows"][0]["changes"]["valore"]["new"], "y")

    def test_json_diff_paths_and_ignore(self):
        old = {"verdict": {"score": 10, "label": "A"},
               "findings": [{"detail": "uno"}], "generated_at": "t1"}
        new = {"verdict": {"score": 20, "label": "A"},
               "findings": [{"detail": "uno"}, {"detail": "due"}],
               "generated_at": "t2", "extra": True}
        result = compare_report_json(old, new)
        paths = {change["path"]: change["type"] for change in result["changes"]}
        self.assertEqual(paths["$.verdict.score"], "changed")
        self.assertEqual(paths["$.findings[1]"], "added")
        self.assertEqual(paths["$.extra"], "added")
        self.assertNotIn("$.generated_at", paths)
        strict = compare_json_versions(old, new)
        self.assertIn("$.generated_at",
                      {c["path"] for c in strict["changes"]})

    def test_json_strings_and_removed(self):
        result = compare_json_versions('{"a": 1, "b": 2}', '{"a": 1}')
        self.assertEqual(result["changes"][0]["type"], "removed")
        self.assertEqual(result["changes"][0]["path"], "$.b")

    def test_dispatcher_auto_detection(self):
        self.assertEqual(compare_versions('{"a":1}', '{"a":2}')["kind"], "json")
        self.assertEqual(
            compare_versions("<html><body>x</body></html>",
                             "<html><body>y</body></html>")["kind"], "html")
        self.assertEqual(
            compare_versions("a,b\n1,2\n", "a,b\n1,3\n")["kind"], "csv")
        self.assertEqual(compare_versions("uno", "due")["kind"], "text")
        with self.assertRaises(ValueError):
            compare_versions("a", "b", kind="pdf")


class TestHypothesesContradictions(unittest.TestCase):
    def test_validate_hypotheses(self):
        result = validate_hypotheses(
            [
                {"id": "h1", "statement": "X e' vero", "status": "open",
                 "confidence": 0.6, "supporting_evidence": ["e1"]},
                {"id": "h2", "statement": "", "status": "boh",
                 "confidence": 2, "supporting_evidence": ["ghost"]},
            ],
            evidence=[{"id": "e1"}],
        )
        self.assertTrue(result["hypotheses"][0]["ok"])
        self.assertFalse(result["hypotheses"][1]["ok"])
        self.assertGreaterEqual(len(result["hypotheses"][1]["errors"]), 3)

    def test_score_hypotheses_ranking_and_weights(self):
        result = score_hypotheses(
            [
                {"id": "h1", "statement": "prima",
                 "supporting_evidence": ["e1", "e2"],
                 "contradicting_evidence": ["e3"]},
                {"id": "h2", "statement": "seconda"},
            ],
            evidence=[
                {"id": "e1", "weight": 2},
                {"id": "e2", "reliability": 1},
                {"id": "e3", "weight": 0.5, "contradicts": ["h2"]},
            ],
        )
        first = result["hypotheses"][0]
        self.assertEqual(first["id"], "h1")
        self.assertEqual(first["rank"], 1)
        self.assertEqual(first["support_score"], 3.0)
        self.assertEqual(first["net_score"], 2.5)
        self.assertEqual(first["status_suggestion"], "supported")
        second = result["hypotheses"][1]
        self.assertEqual(second["contradicting_evidence"], ["e3"])
        self.assertTrue(_jsonable(result))

    def test_score_contested_and_refuted(self):
        result = score_hypotheses(
            [
                {"id": "h1", "statement": "x",
                 "supporting_evidence": ["e1"],
                 "contradicting_evidence": ["e2"]},
                {"id": "h2", "statement": "y",
                 "contradicting_evidence": ["e1", "e2", "e3"]},
            ],
            evidence=[{"id": "e1"}, {"id": "e2"}, {"id": "e3"}],
        )
        by_id = {h["id"]: h for h in result["hypotheses"]}
        self.assertEqual(by_id["h1"]["status_suggestion"], "contested")
        self.assertEqual(by_id["h2"]["status_suggestion"], "refuted")

    def test_find_contradictions_value_and_negation(self):
        result = find_contradictions([
            {"id": "a1", "subject": "Societa X", "predicate": "sede",
             "value": "Roma", "source_id": "s1"},
            {"id": "a2", "subject": "societa x", "predicate": "sede",
             "value": "Milano", "source_id": "s2"},
            {"id": "a3", "subject": "Societa X", "predicate": "attiva",
             "value": "si", "source_id": "s1"},
            {"id": "a4", "subject": "Societa X", "predicate": "attiva",
             "value": "si", "negated": True, "source_id": "s2"},
            {"id": "a5", "subject": "Societa X", "predicate": "sede",
             "value": "Roma", "source_id": "s3"},
        ])
        types = sorted(c["type"] for c in result["contradictions"])
        self.assertEqual(types, ["negation", "value_conflict", "value_conflict"])
        self.assertGreaterEqual(result["summary"]["consistent_pairs"], 1)

    def test_contradictions_numeric_tolerance_and_time(self):
        assertions = [
            {"id": "a1", "subject": "X", "predicate": "fatturato",
             "value": 100, "valid_from": "2020-01-01", "valid_to": "2020-12-31"},
            {"id": "a2", "subject": "X", "predicate": "fatturato",
             "value": 101, "valid_from": "2020-06-01", "valid_to": "2020-06-30"},
            {"id": "a3", "subject": "X", "predicate": "fatturato",
             "value": 500, "valid_from": "2023-01-01", "valid_to": "2023-12-31"},
        ]
        tolerant = find_contradictions(assertions, numeric_tolerance=5)
        self.assertEqual(tolerant["summary"]["contradictions"], 0)
        self.assertEqual(
            tolerant["summary"]["skipped_time_separated_pairs"], 2)
        strict = find_contradictions(assertions, ignore_time=True)
        self.assertEqual(strict["summary"]["contradictions"], 3)


SRT_SAMPLE = """1
00:00:01,000 --> 00:00:03,500
Ciao mondo, benvenuti.

2
00:00:04,000 --> 00:00:06,000
Oggi parliamo di OSINT.

blocco rotto senza tempi
"""

VTT_SAMPLE = """WEBVTT

NOTE commento da ignorare

intro
00:01.000 --> 00:03.000 align:start
<v Maria>Ciao a <b>tutti</b></v>

00:00:04.500 --> 00:00:06.000
<v Luca>Parliamo di fonti indipendenti</v>
"""


class TestSubtitles(unittest.TestCase):
    def test_parse_srt(self):
        result = parse_subtitles(SRT_SAMPLE)
        self.assertEqual(result["format"], "srt")
        self.assertEqual(result["summary"]["cues"], 2)
        self.assertEqual(result["summary"]["errors"], 1)
        first = result["cues"][0]
        self.assertEqual(first["start_seconds"], 1.0)
        self.assertEqual(first["duration_seconds"], 2.5)
        self.assertEqual(first["start"], "00:00:01,000")

    def test_parse_vtt_speakers_and_tags(self):
        result = parse_subtitles(VTT_SAMPLE)
        self.assertEqual(result["format"], "vtt")
        self.assertEqual(result["summary"]["cues"], 2)
        self.assertEqual(result["summary"]["speakers"], ["Luca", "Maria"])
        self.assertEqual(result["cues"][0]["text"], "Ciao a tutti")
        self.assertEqual(result["cues"][0]["id"], "intro")
        self.assertEqual(result["cues"][1]["start"], "00:00:04.500")

    def test_search_subtitles_with_context(self):
        parsed = parse_subtitles(VTT_SAMPLE)
        result = search_subtitles(parsed, "FONTI", context_cues=1)
        self.assertEqual(result["summary"]["matches"], 1)
        match = result["matches"][0]
        self.assertEqual(match["speaker"], "Luca")
        self.assertEqual(match["context_before"][0]["text"], "Ciao a tutti")
        regex = search_subtitles(SRT_SAMPLE, r"parliamo di \w+", regex=True)
        self.assertEqual(regex["summary"]["matches"], 1)
        with self.assertRaises(ValueError):
            search_subtitles(parsed, "")

    def test_format_timestamp(self):
        self.assertEqual(format_subtitle_timestamp(3661.5), "01:01:01,500")
        self.assertEqual(
            format_subtitle_timestamp(61.25, vtt=True), "00:01:01.250")


class TestDocumentMetadata(unittest.TestCase):
    def test_text_metadata(self):
        text = ("---\ntitle: Rapporto caso\n---\n# Rapporto caso\n\n"
                "Testo con https://www.example.com/pagina e "
                "contatto@example.org. Seconda frase!\n\n## Dettagli\nAltro.")
        result = document_text_metadata(text, filename="rapporto.md")
        self.assertEqual(result["title"], "Rapporto caso")
        self.assertEqual(result["sha256"], sha256_text(text))
        self.assertEqual(result["domains"], ["example.com"])
        self.assertEqual(result["emails"], ["contatto@example.org"])
        self.assertEqual(len(result["headings"]), 2)
        self.assertGreater(result["words"], 5)
        self.assertTrue(_jsonable(result))

    def test_file_metadata_text_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            text_path = Path(tmp) / "nota.txt"
            text_path.write_text("contenuto di prova\n", encoding="utf-8")
            result = document_file_metadata(text_path)
            self.assertEqual(
                result["sha256"],
                hashlib.sha256(b"contenuto di prova\n").hexdigest(),
            )
            self.assertIsNotNone(result["text"])
            binary_path = Path(tmp) / "blob.bin"
            binary_path.write_bytes(b"\x00\x01\x02dati")
            binary = document_file_metadata(binary_path)
            self.assertIsNone(binary["text"])
            self.assertIn("binario", binary["text_note"])


class TestBrowserHistory(unittest.TestCase):
    CSV_EXPORT = (
        "url,title,visited_at,visit_count\n"
        "https://www.example.com/pagina?token=segreto123&q=ricerca,"
        "Titolo privato,2026-01-02 10:00:00,3\n"
        "https://news.example.org/articolo,Notizia,2026-01-03T09:00:00Z,1\n"
        "chrome://extensions,Estensioni,2026-01-03 10:00:00,1\n"
    )

    def test_opt_in_required(self):
        with self.assertRaises(ValueError):
            parse_browser_history_export(self.CSV_EXPORT)
        with self.assertRaises(ValueError):
            parse_browser_history_export(self.CSV_EXPORT, opt_in=False)

    def test_minimization_default(self):
        result = parse_browser_history_export(self.CSV_EXPORT, opt_in=True)
        self.assertEqual(result["summary"]["kept_records"], 2)
        self.assertEqual(
            result["summary"]["skipped"], {"non_http_or_invalid_url": 1})
        record = result["records"][0]
        self.assertEqual(record["domain"], "example.com")
        self.assertEqual(record["visit_count"], 3)
        self.assertNotIn("url", record)
        self.assertNotIn("title", record)
        serialized = json.dumps(result)
        self.assertNotIn("segreto123", serialized)
        self.assertNotIn("Titolo privato", serialized)
        self.assertTrue(_jsonable(result))

    def test_include_url_query_redacts_sensitive(self):
        result = parse_browser_history_export(
            self.CSV_EXPORT, opt_in=True,
            include_urls=True, include_query=True, include_titles=True)
        url = result["records"][0]["url"]
        self.assertIn("q=ricerca", url)
        self.assertIn("token=REDACTED", url)
        self.assertNotIn("segreto123", url)
        self.assertEqual(result["records"][0]["title"], "Titolo privato")

    def test_redact_url_path_and_userinfo(self):
        cleaned = redact_url(
            "https://user:pass@example.com/reset/abc123"
            "?password=x&ok=1#fragmento",
            include_query=True,
        )
        self.assertEqual(
            cleaned,
            "https://example.com/reset/REDACTED?password=REDACTED&ok=1",
        )
        self.assertIsNone(redact_url("file:///etc/passwd"))
        self.assertEqual(
            redact_url("https://example.com/a?token=x"),
            "https://example.com/a",
        )

    def test_json_and_tsv_exports_and_epoch_times(self):
        json_export = json.dumps({"history": [
            {"url": "https://a.example/x", "last_visit_time": 1767225600000},
            {"url": "https://b.example/y", "visit_time": 1767225600},
        ]})
        result = parse_browser_history_export(json_export, opt_in=True)
        self.assertEqual(result["format"], "json")
        self.assertEqual(result["summary"]["kept_records"], 2)
        self.assertTrue(
            all(r["visited_at"].startswith("2026-01-01")
                for r in result["records"]))
        tsv = "url\tvisited_at\nhttps://c.example/z\t2026-02-01 08:00:00\n"
        tsv_result = parse_browser_history_export(tsv, opt_in=True)
        self.assertEqual(tsv_result["format"], "tsv")
        self.assertEqual(tsv_result["records"][0]["domain"], "c.example")

    def test_chrome_epoch_and_domain_filters_and_aggregate(self):
        # 13348540800000000 microsecondi Chrome = 2024-01-01 UTC circa.
        export = json.dumps([
            {"url": "https://keep.example/a",
             "last_visit_time": 13348540800000000},
            {"url": "https://keep.example/b",
             "last_visit_time": 13348540800000000},
            {"url": "https://drop.example/c",
             "last_visit_time": 13348540800000000},
        ])
        result = parse_browser_history_export(
            export, opt_in=True, excluded_domains=["drop.example"],
            aggregate_by_domain=True)
        self.assertEqual(result["records"], [])
        self.assertEqual(result["domains"][0]["domain"], "keep.example")
        self.assertEqual(result["domains"][0]["records"], 2)
        self.assertTrue(
            result["domains"][0]["first_seen"].startswith("2024-01-01"))

    def test_csv_without_url_column_raises(self):
        with self.assertRaises(ValueError):
            parse_browser_history_export("a,b\n1,2\n", opt_in=True)


class TestCaseArchive(unittest.TestCase):
    def test_export_verify_import_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "caso"
            (case_dir / "prove").mkdir(parents=True)
            (case_dir / "report.json").write_text(
                '{"verdict": "SOSPETTO"}', encoding="utf-8")
            (case_dir / "prove" / "nota.txt").write_text(
                "prova\n", encoding="utf-8")
            archive = Path(tmp) / "caso.zip"
            exported = export_case_archive(
                case_dir, archive, metadata={"case_id": "caso-1"},
                created_at="2026-12-14T00:00:00+00:00")
            self.assertEqual(exported["file_count"], 2)
            verification = verify_case_archive(archive)
            self.assertTrue(verification["ok"], verification["errors"])
            self.assertEqual(verification["files_checked"], 2)
            self.assertEqual(
                verification["manifest"]["metadata"], {"case_id": "caso-1"})
            destination = Path(tmp) / "importato"
            imported = import_case_archive(archive, destination)
            self.assertTrue(imported["ok"])
            self.assertEqual(
                (destination / "prove" / "nota.txt").read_text(
                    encoding="utf-8"),
                "prova\n",
            )
            self.assertTrue((destination / CASE_MANIFEST_NAME).is_file())
            with self.assertRaises(FileExistsError):
                import_case_archive(archive, destination)
            again = import_case_archive(archive, destination, overwrite=True)
            self.assertTrue(again["ok"])

    def test_export_from_mapping_and_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "m.zip"
            exported = export_case_archive(
                {"a/b.txt": "testo", "c.json": b"{}"}, archive)
            self.assertEqual(exported["file_count"], 2)
            self.assertTrue(verify_case_archive(archive)["ok"])
            with self.assertRaises(ValueError):
                export_case_archive({"../evil.txt": "x"}, Path(tmp) / "e.zip")
            with self.assertRaises(ValueError):
                export_case_archive(
                    {CASE_MANIFEST_NAME: "{}"}, Path(tmp) / "f.zip")

    def test_tampered_archive_detected_and_import_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "caso.zip"
            export_case_archive({"nota.txt": "originale"}, archive)
            tampered = Path(tmp) / "manomesso.zip"
            with zipfile.ZipFile(archive) as source, zipfile.ZipFile(
                tampered, "w"
            ) as target:
                for name in source.namelist():
                    data = source.read(name)
                    if name == "nota.txt":
                        data = b"modificato!"
                    target.writestr(name, data)
            verification = verify_case_archive(tampered)
            self.assertFalse(verification["ok"])
            self.assertTrue(any("SHA-256" in e
                                for e in verification["errors"]))
            with self.assertRaises(ValueError):
                import_case_archive(tampered, Path(tmp) / "out")

    def test_path_traversal_and_extra_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "evil.zip"
            export_case_archive({"ok.txt": "ok"}, archive)
            evil = Path(tmp) / "evil2.zip"
            with zipfile.ZipFile(archive) as source, zipfile.ZipFile(
                evil, "w"
            ) as target:
                for name in source.namelist():
                    target.writestr(name, source.read(name))
                target.writestr("../fuori.txt", "evil")
                target.writestr("extra.txt", "extra")
            verification = verify_case_archive(evil)
            self.assertFalse(verification["ok"])
            joined = " ".join(verification["errors"])
            self.assertIn("non sicuro", joined)
            self.assertIn("non dichiarato", joined)
            destination = Path(tmp) / "dest"
            with self.assertRaises(ValueError):
                import_case_archive(evil, destination)
            self.assertFalse((Path(tmp) / "fuori.txt").exists())

    def test_missing_manifest_and_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "plain.zip"
            with zipfile.ZipFile(plain, "w") as archive:
                archive.writestr("a.txt", "a")
            verification = verify_case_archive(plain)
            self.assertFalse(verification["ok"])
            self.assertTrue(any("manifest" in e
                                for e in verification["errors"]))
            good = Path(tmp) / "good.zip"
            export_case_archive({"a.txt": "x" * 100}, good)
            limited = verify_case_archive(good, max_total_bytes=10)
            self.assertFalse(limited["ok"])
            with self.assertRaises(FileNotFoundError):
                verify_case_archive(Path(tmp) / "inesistente.zip")


class TestHelpers(unittest.TestCase):
    def test_normalize_text(self):
        self.assertEqual(normalize_text("  Ciao   MONDO "), "ciao mondo")
        self.assertEqual(
            normalize_text("Città", strip_accents=True), "citta")
        self.assertEqual(normalize_text("Città"), "città")


if __name__ == "__main__":
    unittest.main()
