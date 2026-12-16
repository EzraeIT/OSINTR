"""Regressioni v0.18.30: username/social anti-omonimia, solo sintetici."""

from __future__ import annotations

import unittest

from osintr.analysis.content import extract_profile_urls, extract_social_media_links
from osintr.analysis.feed_ideas import review_identity_pivots
from osintr.analysis.social_match import (
    assess_social_profiles,
    compare_handles,
    handle_specificity,
)
from osintr.scanners.username import _parse_maigret, _parse_sherlock, _parse_socialscan
from osintr.social.public import BrandProfile, detect_brand_impersonation
from osintr.sources.web_content import WebContentSources
from osintr.testing.fakes import FakeHttp


class SocialMatchTests(unittest.TestCase):
    def test_exact_handle_alone_is_possible_homonym(self):
        result = assess_social_profiles("sintetico_dev", [
            {"platform": "GitHub", "handle": "Sintetico_Dev", "source": "sherlock", "status": "found"},
            {"platform": "GitLab", "handle": "sintetico_dev", "source": "maigret", "status": "found"},
        ])
        self.assertEqual(result["summary"]["possible_homonyms"], 2)
        self.assertFalse(result["identity_assertion"])
        self.assertTrue(all(p["confidence"] <= 0.62 for p in result["profiles"]))

    def test_official_link_corroborates_only_that_platform(self):
        result = assess_social_profiles(
            "sintetico_dev",
            [
                {"platform": "instagram", "handle": "sintetico_dev", "status": "found"},
                {"platform": "github", "handle": "sintetico_dev", "status": "found"},
            ],
            context={"official_platforms": ["instagram"]},
        )
        by_platform = {p["platform"]: p for p in result["profiles"]}
        self.assertEqual(by_platform["instagram"]["match_status"], "collegamento_corroborato")
        self.assertEqual(by_platform["github"]["match_status"], "possibile_omonimia")

    def test_conflicting_public_identifiers_downgrade_exact_handle(self):
        result = assess_social_profiles(
            "sintetico_dev",
            [{
                "platform": "github", "handle": "sintetico_dev", "status": "found",
                "website": "https://altro-sintetico.example",
                "email": "contatto@altro-sintetico.example",
            }],
            context={
                "website": "https://sintetico.example",
                "email": "contatto@sintetico.example",
            },
        )
        profile = result["profiles"][0]
        self.assertEqual(profile["match_status"], "conflitto_da_verificare")
        self.assertEqual(len(profile["conflicts"]), 2)

    def test_generic_and_variant_handles_are_capped(self):
        self.assertTrue(handle_specificity("support2024")["generic"])
        self.assertLess(handle_specificity("news")["score"], 0.48)
        self.assertEqual(
            compare_handles("sintetico.dev", "sintetico_dev")["relation"],
            "variante_separatori",
        )
        self.assertEqual(
            compare_handles("sintetico", "sintetic0")["relation"],
            "somiglianza_visiva",
        )
        result = assess_social_profiles("support", [
            {"platform": f"site{i}", "handle": "support2024", "status": "found"}
            for i in range(8)
        ])
        self.assertTrue(any("generico" in w for w in result["warnings"]))
        self.assertTrue(all(p["confidence"] <= 0.45 for p in result["profiles"]))

    def test_inconclusive_is_not_absence(self):
        result = assess_social_profiles("sintetico_dev", [
            {"platform": "x", "handle": "sintetico_dev", "status": "rate_limit"},
            {"platform": "github", "handle": "sintetico_dev", "status": "not_found"},
        ])
        self.assertEqual(result["summary"]["inconclusive"], 1)
        statuses = {p["platform"]: p["match_status"] for p in result["profiles"]}
        self.assertEqual(statuses["x"], "inconcludente")
        self.assertEqual(statuses["github"], "non_trovato")


class SocialExtractionTests(unittest.TestCase):
    def test_href_icons_exact_hosts_and_reserved_paths(self):
        html = """
        <a href="https://www.instagram.com/Sintetico.Official/"><svg></svg></a>
        <a href="https://instagram.com/sintetico.official">duplicato case</a>
        <a href="https://max.com/falso">non x</a>
        <a href="https://notinstagram.com/falso">non instagram</a>
        <a href="https://facebook.com/groups/123456">gruppo</a>
        <a href="https://github.com/login">login</a>
        <a href="https://t.me/SinteticoOfficial">telegram</a>
        <a href="https://www.reddit.com/user/SinteticoDev/">reddit</a>
        <script>https://github.com/builder-noise</script>
        <p>https://github.com/Sintetico-Dev.</p>
        """
        found = extract_social_media_links(html)
        self.assertEqual(found["instagram"], ["Sintetico.Official"])
        self.assertEqual(found["telegram"], ["SinteticoOfficial"])
        self.assertEqual(found["reddit"], ["SinteticoDev"])
        self.assertEqual(found["github"], ["Sintetico-Dev"])
        self.assertNotIn("twitter_x", found)
        self.assertNotIn("facebook", found)

    def test_profile_urls_include_maigret_dedupe_and_strip_query(self):
        urls = extract_profile_urls({
            "sherlock": {"found_on": ["GitHub: https://github.com/Sintetico?token=segreto"]},
            "maigret": {"found_on": [
                "GitHub: https://github.com/Sintetico/",
                "GitLab: https://gitlab.com/sintetico#bio",
            ]},
            "socialscan": {"taken_on": ["Reddit: https://reddit.com/user/sintetico"]},
            "platforms": {
                "X": {"status": "unavailable", "likely_exists": False,
                      "url": "https://x.com/sintetico"},
            },
        })
        self.assertEqual(urls, [
            "https://github.com/Sintetico",
            "https://gitlab.com/sintetico",
            "https://reddit.com/user/sintetico",
        ])


class UsernameParserTests(unittest.TestCase):
    def test_sherlock_service_lines_and_duplicates_ignored(self):
        parsed = _parse_sherlock({"raw_output": (
            "[+] Checking username sintetico\n"
            "[+] GitHub: https://github.com/sintetico\n"
            "[+] GitHub: https://github.com/sintetico/\n"
        )})
        self.assertEqual(parsed["found_count"], 1)

    def test_socialscan_not_available_is_taken_not_available(self):
        parsed = _parse_socialscan({"raw_output": (
            "GitHub not available\nReddit available\nX unavailable\n"
            "GitHub not available\n"
        )})
        self.assertEqual(parsed["taken_on"], ["GitHub not available"])
        self.assertEqual(parsed["available_on"], ["Reddit available"])
        self.assertEqual(parsed["unclear_or_errors"], ["X unavailable"])

    def test_maigret_alias_url_is_not_an_alias(self):
        parsed = _parse_maigret({"raw_output": (
            "[+] Alias: https://example.invalid/non-alias\n"
            "Alias found: sintetico_alt\n"
            "username sintetico_ops is linked to another account\n"
        )})
        self.assertEqual(parsed["aliases"], ["sintetico_alt", "sintetico_ops"])


class BasicUsernameAndContactsTests(unittest.TestCase):
    def test_login_wall_200_is_inconclusive(self):
        http = FakeHttp()
        http.add("https://github.com/sintetico_dev", "<title>sintetico_dev</title>")
        http.add("https://www.reddit.com/user/sintetico_dev/about.json", "{}", status=404)
        http.add("https://x.com/sintetico_dev", "Log in to continue")
        http.add("https://www.instagram.com/sintetico_dev/", "<title>Instagram</title>")
        http.add("https://www.tiktok.com/@sintetico_dev", "slow down", status=429)
        result = WebContentSources(http).basic_username_check("sintetico_dev")
        platforms = result.data["platforms"]
        self.assertEqual(platforms["GitHub"]["status"], "found")
        self.assertEqual(platforms["Reddit"]["status"], "not_found")
        self.assertEqual(platforms["X (Twitter)"]["status"], "unavailable")
        self.assertFalse(platforms["X (Twitter)"]["likely_exists"])
        self.assertEqual(platforms["Instagram"]["status"], "unavailable")
        self.assertEqual(platforms["TikTok"]["status"], "rate_limit")

    def test_generic_title_and_role_email_are_not_contacts(self):
        http = FakeHttp()
        http.add(
            "https://instagram.com/sintetico_dev",
            "<title>Instagram</title> info@sintetico.example",
        )
        http.add(
            "https://github.com/sintetico_dev",
            "<title>Sintetico Dev - GitHub</title> "
            "contatto@sintetico.example info@sintetico.example",
        )
        sources = WebContentSources(http)
        self.assertIsNone(
            sources.profile_contacts("https://instagram.com/sintetico_dev").data
        )
        contact = sources.profile_contacts("https://github.com/sintetico_dev").data
        self.assertEqual(contact["platform"], "github")
        self.assertEqual(contact["handle"], "sintetico_dev")
        self.assertEqual(contact["possible_display_name"], "Sintetico Dev")
        self.assertEqual(contact["emails_found"], ["contatto@sintetico.example"])


class FeedCandidateSpecificityTests(unittest.TestCase):
    def test_generic_handle_many_platforms_does_not_saturate(self):
        review = review_identity_pivots(
            [
                {
                    "source": "sherlock", "platform": f"site{i}",
                    "status": "found", "handle": "support2024",
                }
                for i in range(10)
            ],
            seed="sintetico",
        )
        candidate = review["pivot_candidates"][0]
        self.assertEqual(candidate["match_status"], "possibile_omonimia")
        self.assertFalse(candidate["identity_assertion"])
        self.assertLessEqual(candidate["confidence"], 0.61)

    def test_explicit_unavailable_beats_likely_exists_false(self):
        review = review_identity_pivots(
            {"platforms": {
                "X": {
                    "status": "unavailable", "likely_exists": False,
                    "url": "https://x.com/sintetico",
                },
            }},
            seed="sintetico",
        )
        self.assertEqual(review["summary"]["unavailable"], 1)
        self.assertEqual(review["summary"]["not_found"], 0)


class BrandImpersonationTests(unittest.TestCase):
    def test_exact_official_handle_is_not_high_risk(self):
        brand = BrandProfile(
            name="Sintetico",
            official_handles=("sintetico_official",),
            official_domains=("sintetico.example",),
        )
        official = detect_brand_impersonation({
            "display_name": "Sintetico",
            "handle": "@Sintetico_Official",
            "url": "https://instagram.com/sintetico_official",
            "claims_official": True,
        }, brand)
        self.assertEqual(official["risk"], "basso")
        self.assertTrue(official["exact_official_handle"])
        variant = detect_brand_impersonation({
            "display_name": "Sintetico",
            "handle": "sintetico.official",
            "url": "https://sintetico-support.example",
            "claims_official": True,
        }, brand)
        self.assertEqual(variant["risk"], "alto")
        self.assertEqual(variant["handle_relation"], "variante_separatori")


if __name__ == "__main__":
    unittest.main()
