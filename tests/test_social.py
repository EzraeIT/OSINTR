"""Test per osintr.social.public (solo stdlib, nessun network)."""

from __future__ import annotations

import unittest

from osintr.social.public import (
    BrandProfile,
    PublicPageSnapshot,
    PublicPost,
    analyze_public_content,
    analyze_public_organization,
    analyze_social_links,
    build_public_content_timeline,
    check_account_consistency,
    collect_social_evidence,
    compare_page_snapshots,
    detect_brand_impersonation,
    parse_social_metadata,
    scam_account_indicators,
)


def _post(**kw):
    base = {"platform": "x", "handle": "acme", "text": "Nuovo prodotto #acme https://acme.example"}
    base.update(kw)
    return PublicPost(**base)


class TestAnalyzePublicContent(unittest.TestCase):
    def test_counts_and_hashtags(self):
        result = analyze_public_content([_post(), _post(text="Altro #acme #news", likes=5)])
        self.assertEqual(result["total_posts"], 2)
        self.assertEqual(result["total_likes"], 5)
        self.assertIn(("acme", 2), result["top_hashtags"])

    def test_accepts_mappings(self):
        result = analyze_public_content([{"platform": "x", "handle": "acme", "text": "ciao"}])
        self.assertEqual(result["total_posts"], 1)

    def test_empty_raises(self):
        with self.assertRaises(ValueError):
            analyze_public_content([])

    def test_invalid_post_raises(self):
        with self.assertRaises(ValueError):
            analyze_public_content([{"platform": "x", "handle": "acme", "text": ""}])


class TestParseSocialMetadata(unittest.TestCase):
    def test_normalizes(self):
        out = parse_social_metadata({"platform": "x", "handle": "@acme",
                                     "text": "ciao #news @bob", "url": "https://x.com/acme"})
        self.assertEqual(out["handle"], "acme")
        self.assertEqual(out["hashtags"], ["news"])

    def test_bad_url_raises(self):
        with self.assertRaises(ValueError):
            parse_social_metadata({"platform": "x", "handle": "acme", "url": "notaurl"})

    def test_missing_platform_raises(self):
        with self.assertRaises(ValueError):
            parse_social_metadata({"handle": "acme"})


class TestCompareSnapshots(unittest.TestCase):
    def test_detects_changes(self):
        old = PublicPageSnapshot(url="https://acme.example", captured_at="2026-01-01",
                                 title="A", followers=100, links=("https://a.example",))
        new = PublicPageSnapshot(url="https://acme.example", captured_at="2026-01-02",
                                 title="B", followers=150, links=("https://b.example",))
        out = compare_page_snapshots(old, new)
        self.assertEqual(out["follower_delta"], 50)
        self.assertEqual(out["links_added"], ["https://b.example"])
        self.assertTrue(out["has_changes"])

    def test_different_url_raises(self):
        old = PublicPageSnapshot(url="https://a.example", captured_at="2026-01-01")
        new = PublicPageSnapshot(url="https://b.example", captured_at="2026-01-02")
        with self.assertRaises(ValueError):
            compare_page_snapshots(old, new)

    def test_no_change(self):
        snap = PublicPageSnapshot(url="https://a.example", captured_at="2026-01-01", title="A")
        self.assertFalse(compare_page_snapshots(snap, snap)["has_changes"])


class TestImpersonation(unittest.TestCase):
    def test_similar_handle_high_risk(self):
        brand = BrandProfile(name="Acme", official_handles=("acme",), official_domains=("acme.example",))
        out = detect_brand_impersonation(
            {"display_name": "Acme", "handle": "acme_official", "url": "https://acme-support.example"},
            brand)
        self.assertGreaterEqual(out["score"], 0.5)
        self.assertIn("dominio collegato non ufficiale", out["signals"])

    def test_dissimilar_low_risk(self):
        brand = BrandProfile(name="Acme", official_handles=("acme",))
        out = detect_brand_impersonation({"display_name": "Zebra", "handle": "zebra"}, brand)
        self.assertEqual(out["risk"], "basso")

    def test_missing_name_raises(self):
        with self.assertRaises(ValueError):
            detect_brand_impersonation({"handle": "x"}, BrandProfile(name="Acme"))


class TestScamIndicators(unittest.TestCase):
    def test_guaranteed_gain_signal(self):
        out = scam_account_indicators({"bio": "Guadagna facile! Investi bitcoin ora, raddoppia i tuoi soldi"})
        self.assertGreaterEqual(out["signal_count"], 2)
        self.assertGreater(out["score"], 0)

    def test_clean_profile_low(self):
        out = scam_account_indicators({"bio": "Pagina ufficiale del comune, orari e servizi."})
        self.assertEqual(out["risk"], "basso")

    def test_non_mapping_raises(self):
        with self.assertRaises(ValueError):
            scam_account_indicators("no")


class TestTimelineLinksOrgConsistencyEvidence(unittest.TestCase):
    def test_timeline_orders_dated_first(self):
        posts = [_post(published_at="2026-01-02"), _post(published_at="2026-01-01"), _post()]
        out = build_public_content_timeline(posts)
        self.assertEqual(out[0]["published_at"], "2026-01-01")
        self.assertEqual(out[-1]["published_at"], "")

    def test_timeline_empty_raises(self):
        with self.assertRaises(ValueError):
            build_public_content_timeline([])

    def test_social_links(self):
        out = analyze_social_links([
            {"url": "https://acme.example/a", "platform": "x"},
            {"url": "https://acme.example/b", "platform": "linkedin"},
        ])
        self.assertEqual(out["unique_domains"], 1)
        self.assertIn("acme.example", out["domains_shared_across_platforms"])

    def test_social_links_bad_url(self):
        with self.assertRaises(ValueError):
            analyze_social_links([{"url": "xxx"}])

    def test_organization(self):
        out = analyze_public_organization({"name": "Acme", "channels": {"website": "https://acme.example"}})
        self.assertEqual(out["name"], "Acme")
        self.assertLess(out["presence_score"], 1.0)

    def test_organization_missing_name(self):
        with self.assertRaises(ValueError):
            analyze_public_organization({})

    def test_consistency_site_mismatch(self):
        out = check_account_consistency(
            [{"website": "https://acme.example"}],
            [_post(text="Visita https://altro.example")])
        self.assertFalse(out["consistent"])

    def test_consistency_empty_statements(self):
        with self.assertRaises(ValueError):
            check_account_consistency([], [])

    def test_collect_evidence(self):
        ev = collect_social_evidence([{"url": "https://x.com/acme", "captured_at": "2026-01-01",
                                       "context": "post pubblico"}])
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].url, "https://x.com/acme")

    def test_collect_evidence_bad_url(self):
        with self.assertRaises(ValueError):
            collect_social_evidence([{"url": "ftp://x", "captured_at": "2026-01-01"}])


if __name__ == "__main__":
    unittest.main()
