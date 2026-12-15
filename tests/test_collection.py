"""Test offline (unittest, stdlib, nessun network) per osintr.collection.web."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from osintr.collection.web import (
    DocumentQuery,
    DocumentRecord,
    EvidenceCollector,
    SnapshotStore,
    WebsiteSnapshot,
    analyze_document_metadata,
    check_access,
    compare_snapshots,
    diff_content,
    diff_snapshots,
    extract_website_metadata,
    parse_robots_txt,
    search_documents,
)

HTML = """<!DOCTYPE html><html lang="it"><head>
<title>Esempio Sito</title>
<meta name="description" content="Un sito di esempio">
<meta name="keywords" content="esempio, test">
<meta name="generator" content="WordPress 6.5">
<meta property="og:title" content="Esempio Sito">
<link rel="canonical" href="https://example.com/">
<link rel="stylesheet" href="/style.css">
</head><body>
<a href="/contatti">Contatti</a>
<a href="https://esterno.example.org/pagina">Esterno</a>
<img src="/logo.png">
<script src="/app.js"></script>
<script>var x = 1;</script>
</body></html>"""

ROBOTS = """# commento
User-agent: *
Disallow: /admin/
Disallow: /privato
Allow: /admin/pubblico
Crawl-delay: 2
Sitemap: https://example.com/sitemap.xml

User-agent: Bot Cattivo
Disallow: /
"""


def _snapshot(url: str, content: str, when: str) -> WebsiteSnapshot:
    return WebsiteSnapshot(
        url=url,
        captured_at=datetime.fromisoformat(when),
        content=content,
        source="test",
    )


class MetadataTest(unittest.TestCase):
    def test_extract_title_meta_links_scripts(self):
        meta = extract_website_metadata(HTML, "https://example.com/pagina")
        self.assertEqual(meta.title, "Esempio Sito")
        self.assertEqual(meta.description, "Un sito di esempio")
        self.assertEqual(meta.language, "it")
        self.assertEqual(meta.canonical_url, "https://example.com/")
        self.assertEqual(meta.generator, "WordPress 6.5")
        self.assertEqual(meta.open_graph.get("og:title"), "Esempio Sito")
        self.assertIn("https://example.com/contatti", meta.links)
        self.assertIn("https://esterno.example.org/pagina", meta.links)
        self.assertIn("https://example.com/app.js", meta.scripts)
        self.assertEqual(meta.inline_script_count, 1)
        self.assertIn("https://example.com/style.css", meta.stylesheets)
        self.assertIn("https://example.com/logo.png", meta.images)

    def test_extract_minimal_html(self):
        meta = extract_website_metadata("<html><body>ciao</body></html>", "https://example.com/")
        self.assertIsNone(meta.title)
        self.assertEqual(meta.links, ())

    def test_extract_invalid_html(self):
        with self.assertRaises(ValueError):
            extract_website_metadata("", "https://example.com/")

    def test_extract_invalid_url(self):
        with self.assertRaises(ValueError):
            extract_website_metadata("<html></html>", "ftp://example.com/")
        with self.assertRaises(ValueError):
            extract_website_metadata("<html></html>", "non-un-url")


class RobotsTest(unittest.TestCase):
    def test_parse_groups_sitemaps_delay(self):
        policy = parse_robots_txt(ROBOTS)
        self.assertIn("*", policy.groups)
        self.assertIn("bot cattivo", policy.groups)
        self.assertEqual(policy.sitemaps, ("https://example.com/sitemap.xml",))
        self.assertEqual(policy.crawl_delay_for("*"), 2.0)

    def test_is_allowed_longest_match_wins(self):
        policy = parse_robots_txt(ROBOTS)
        self.assertFalse(policy.is_allowed("https://example.com/admin/"))
        self.assertTrue(policy.is_allowed("https://example.com/admin/pubblico"))
        self.assertFalse(policy.is_allowed("https://example.com/privato"))
        self.assertTrue(policy.is_allowed("https://example.com/pubblico"))
        self.assertFalse(policy.is_allowed("https://example.com/", "Bot Cattivo"))

    def test_check_access_forbidden(self):
        check = check_access(parse_robots_txt(ROBOTS), "https://example.com/admin/", "*")
        self.assertFalse(check.allowed)
        self.assertEqual(check.matched_rule, "disallow: /admin/")
        self.assertEqual(check.crawl_delay, 2.0)

    def test_check_access_empty_policy(self):
        check = check_access(parse_robots_txt(""), "https://example.com/", "*")
        self.assertTrue(check.allowed)
        self.assertIn("assente", check.notes[0])

    def test_parse_invalid_input(self):
        with self.assertRaises(ValueError):
            parse_robots_txt(123)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            check_access(parse_robots_txt(ROBOTS), "nota-url")


class SnapshotTest(unittest.TestCase):
    def test_hash_computed_and_verified(self):
        snap = _snapshot("https://example.com/", "<h1>ciao</h1>", "2026-12-01T10:00:00+00:00")
        self.assertEqual(len(snap.content_hash), 64)
        with self.assertRaises(ValueError):
            WebsiteSnapshot(
                url="https://example.com/",
                captured_at=datetime.now(timezone.utc),
                content="<h1>ciao</h1>",
                content_hash="0" * 64,
            )

    def test_store_dedupe_and_latest(self):
        store = SnapshotStore()
        first = _snapshot("https://example.com/", "v1", "2026-12-01T10:00:00+00:00")
        second = _snapshot("https://example.com/", "v2", "2026-12-02T10:00:00+00:00")
        self.assertTrue(store.add(first))
        self.assertTrue(store.add(second))
        self.assertFalse(store.add(first))  # duplicato
        self.assertEqual(store.count("https://example.com/"), 2)
        self.assertEqual(store.latest("https://example.com/"), second)
        self.assertIsNone(store.latest("https://example.com/assente"))

    def test_compare_changed_and_unchanged(self):
        old = _snapshot("https://example.com/", "riga1\nriga2", "2026-12-01T10:00:00+00:00")
        new = _snapshot("https://example.com/", "riga1\nriga3", "2026-12-02T10:00:00+00:00")
        change = compare_snapshots(old, new)
        self.assertTrue(change.changed)
        self.assertTrue(change.hash_changed)
        self.assertIn("content", change.changed_fields)
        self.assertEqual(compare_snapshots(old, old).changed, False)

    def test_compare_different_urls(self):
        old = _snapshot("https://a.example.com/", "x", "2026-12-01T10:00:00+00:00")
        new = _snapshot("https://b.example.com/", "x", "2026-12-01T10:00:00+00:00")
        with self.assertRaises(ValueError):
            compare_snapshots(old, new)

    def test_snapshot_invalid_url(self):
        with self.assertRaises(ValueError):
            _snapshot("non-url", "x", "2026-12-01T10:00:00+00:00")


class DiffTest(unittest.TestCase):
    def test_diff_added_removed(self):
        diff = diff_content("a\nb\nc", "a\nx\nc\nd")
        self.assertTrue(diff.has_changes)
        self.assertIn("x", diff.added_lines)
        self.assertIn("d", diff.added_lines)
        self.assertIn("b", diff.removed_lines)
        self.assertGreater(diff.similarity, 0)
        self.assertLess(diff.similarity, 1)
        self.assertTrue(diff.unified_diff)

    def test_diff_identical(self):
        diff = diff_content("stesso\ntesto", "stesso\ntesto")
        self.assertFalse(diff.has_changes)
        self.assertEqual(diff.similarity, 1.0)
        self.assertEqual(diff.added_lines, ())

    def test_diff_snapshots(self):
        old = _snapshot("https://example.com/", "a\nb", "2026-12-01T10:00:00+00:00")
        new = _snapshot("https://example.com/", "a\nc", "2026-12-02T10:00:00+00:00")
        diff = diff_snapshots(old, new)
        self.assertIn("c", diff.added_lines)
        self.assertIn("b", diff.removed_lines)

    def test_diff_invalid_input(self):
        with self.assertRaises(ValueError):
            diff_content(123, "x")  # type: ignore[arg-type]


class DocumentSearchTest(unittest.TestCase):
    def setUp(self):
        self.docs = [
            DocumentRecord(
                url="https://example.com/bilancio.pdf",
                title="Bilancio annuale 2025",
                filetype="pdf",
                snippet="bilancio e risultati finanziari",
                source="sito ufficiale",
            ),
            DocumentRecord(
                url="https://example.com/guida.docx",
                title="Guida utente",
                filetype="docx",
                snippet="istruzioni per l'uso",
                source="sito ufficiale",
            ),
        ]

    def test_search_ranking(self):
        results = search_documents(DocumentQuery(keywords=("bilancio",)), self.docs)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].document.filetype, "pdf")
        self.assertIn("bilancio", results[0].matched_keywords)

    def test_search_filetype_filter(self):
        results = search_documents(
            DocumentQuery(keywords=("guida",), filetype="pdf"), self.docs
        )
        self.assertEqual(results, [])

    def test_search_site_filter(self):
        results = search_documents(
            DocumentQuery(keywords=("bilancio",), site="altro.example"), self.docs
        )
        self.assertEqual(results, [])

    def test_search_no_match(self):
        results = search_documents(DocumentQuery(keywords=("inesistente",)), self.docs)
        self.assertEqual(results, [])

    def test_query_invalid(self):
        with self.assertRaises(ValueError):
            DocumentQuery(keywords=())
        with self.assertRaises(ValueError):
            DocumentQuery(keywords=("x",), filetype="exe")

    def test_record_invalid_filetype(self):
        with self.assertRaises(ValueError):
            DocumentRecord(url="https://example.com/x.exe", title="X", filetype="exe")


class DocumentMetadataTest(unittest.TestCase):
    def test_full_metadata(self):
        analysis = analyze_document_metadata(
            {
                "filename": "bilancio.pdf",
                "filetype": "pdf",
                "size_bytes": 12345,
                "title": "Bilancio 2025",
                "author": "Ufficio Conti",
                "creator": "Writer",
                "created_at": "2025-01-10",
                "modified_at": "2025-02-01",
                "page_count": 12,
                "keywords": "bilancio, 2025",
                "source_url": "https://example.com/bilancio.pdf",
            }
        )
        self.assertEqual(analysis.completeness, 1.0)
        self.assertEqual(analysis.warnings, ())
        self.assertEqual(analysis.page_count, 12)

    def test_missing_fields_and_warnings(self):
        analysis = analyze_document_metadata(
            {"filename": "doc.pdf", "filetype": "pdf"}
        )
        self.assertLess(analysis.completeness, 0.5)
        self.assertIn("autore assente nei metadati", analysis.warnings)
        self.assertIn("titolo assente nei metadati", analysis.warnings)

    def test_inconsistent_dates_warning(self):
        analysis = analyze_document_metadata(
            {
                "filename": "doc.pdf",
                "filetype": "pdf",
                "created_at": "2025-02-01",
                "modified_at": "2025-01-01",
            }
        )
        self.assertIn(
            "data di modifica precedente alla data di creazione", analysis.warnings
        )

    def test_invalid_metadata(self):
        with self.assertRaises(ValueError):
            analyze_document_metadata({"filetype": "pdf"})
        with self.assertRaises(ValueError):
            analyze_document_metadata({"filename": "x.pdf", "filetype": "pdf", "size_bytes": -1})
        with self.assertRaises(ValueError):
            analyze_document_metadata("non-una-mappa")  # type: ignore[arg-type]


class EvidenceCollectorTest(unittest.TestCase):
    def test_add_and_dedupe(self):
        collector = EvidenceCollector()
        first = collector.add(
            "https://example.com/",
            "<h1>ciao</h1>",
            source="fetch manuale",
            captured_at="2026-12-01T10:00:00+00:00",
        )
        second = collector.add(
            "https://example.com/",
            "<h1>ciao</h1>",
            source="fetch manuale",
            captured_at="2026-12-02T10:00:00+00:00",
        )
        self.assertEqual(first, second)
        self.assertEqual(collector.count(), 1)
        self.assertEqual(len(first.item_id), 12)
        self.assertEqual(len(first.content_hash), 64)

    def test_find_by_url_and_hash(self):
        collector = EvidenceCollector()
        item = collector.add("https://example.com/a", "contenuto", source="test")
        self.assertEqual(collector.find_by_url("https://example.com/a"), (item,))
        self.assertEqual(collector.find_by_hash(item.content_hash), (item,))
        self.assertEqual(collector.find_by_url("https://example.com/b"), ())

    def test_to_list_serializable(self):
        collector = EvidenceCollector()
        collector.add("https://example.com/", "x", source="test")
        data = collector.to_list()
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["url"], "https://example.com/")

    def test_add_invalid(self):
        collector = EvidenceCollector()
        with self.assertRaises(ValueError):
            collector.add("non-url", "x", source="test")
        with self.assertRaises(ValueError):
            collector.add("https://example.com/", "x", source="")
        with self.assertRaises(ValueError):
            collector.find_by_hash("non-un-hash")


if __name__ == "__main__":
    unittest.main()
