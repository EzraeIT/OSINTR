"""Test per osintr.threatintel (stdlib unittest, nessun network)."""

from __future__ import annotations

import unittest

from osintr.threatintel import (
    IOCNormalizer,
    IOCCorrelator,
    ThreatFeedManager,
    IncidentEvidenceManager,
    URLReputationConnector,
    analyze_brand_abuse,
    analyze_fraud_indicators,
    analyze_ioc,
    analyze_iocs,
    analyze_phishing,
    analyze_scam_website,
    detect_ioc_type,
    generate_fraud_report,
    normalize_ioc,
    validate_wallet_indicator,
)


class TestDetectNormalize(unittest.TestCase):
    def test_detect_types(self):
        self.assertEqual(detect_ioc_type("8.8.8.8"), "ip")
        self.assertEqual(detect_ioc_type("example.com"), "domain")
        self.assertEqual(detect_ioc_type("d41d8cd98f00b204e9800998ecf8427e"), "hash")
        self.assertEqual(detect_ioc_type("https://example.com/a"), "url")
        self.assertEqual(detect_ioc_type("???"), "")

    def test_normalize_domain_lowercase_no_www(self):
        ioc = normalize_ioc("WWW.Example.COM")
        self.assertEqual(ioc.kind, "domain")
        self.assertEqual(ioc.normalized, "example.com")

    def test_normalize_hash_algorithm(self):
        ioc = normalize_ioc("D41D8CD98F00B204E9800998ECF8427E")
        self.assertEqual(ioc.hash_algorithm, "md5")
        self.assertEqual(ioc.normalized, "d41d8cd98f00b204e9800998ecf8427e")

    def test_normalize_invalid_raises(self):
        for bad in ("", "   ", "not an ioc!!!", 123, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                normalize_ioc(bad)  # type: ignore[arg-type]

    def test_normalize_kind_mismatch_raises(self):
        with self.assertRaises(ValueError):
            normalize_ioc("8.8.8.8", kind="domain")
        with self.assertRaises(ValueError):
            normalize_ioc("example.com", kind="bogus")

    def test_normalizer_dedupes(self):
        out = IOCNormalizer().normalize_many(["Example.com", "EXAMPLE.COM", "8.8.8.8"])
        self.assertEqual(len(out), 2)


class TestAnalyzeIoc(unittest.TestCase):
    def test_suspicious_tld_scores(self):
        result = analyze_ioc("evil.example.zip")
        self.assertGreaterEqual(result["score"], 25)
        self.assertIn("tld_sospetto:zip", result["signals"])

    def test_private_ip_signal(self):
        result = analyze_ioc("192.168.1.1")
        self.assertTrue(result["ioc"]["is_private_ip"])
        self.assertIn("ip_privato_non_routabile", result["signals"])

    def test_analyze_many(self):
        self.assertEqual(len(analyze_iocs(["8.8.8.8", "example.com"])), 2)

    def test_analyze_invalid_raises(self):
        with self.assertRaises(ValueError):
            analyze_ioc("???")

    def test_correlator_shared_groups(self):
        corr = IOCCorrelator().correlate(
            ["https://a.example.com/x", "https://b.example.com/y", "8.8.8.8"])
        # gli URL non condividono host, quindi nessun gruppo condiviso
        self.assertEqual(corr["total"], 3)
        self.assertEqual(corr["by_kind"]["url"], 2)
        corr2 = IOCCorrelator().correlate(
            ["https://example.com/a", "https://example.com/b"])
        self.assertIn("example.com", corr2["shared_groups"])


class TestFeeds(unittest.TestCase):
    def test_register_list_lookup(self):
        mgr = ThreatFeedManager()
        mgr.register("abuse", "url", "https://example.org/feed", trusted=True)
        self.assertEqual(len(mgr.list_feeds()), 1)
        hits = mgr.lookup("https://evil.example.com/x")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["match"], "da_verificare_sul_feed")

    def test_duplicate_and_unknown_raise(self):
        mgr = ThreatFeedManager()
        mgr.register("f1", "ip", "https://example.org")
        with self.assertRaises(ValueError):
            mgr.register("f1", "ip", "https://example.org")
        with self.assertRaises(ValueError):
            mgr.get("inesistente")
        with self.assertRaises(ValueError):
            mgr.register("f2", "bogus", "https://example.org")

    def test_disable_excludes_from_lookup(self):
        mgr = ThreatFeedManager()
        mgr.register("f1", "mixed", "https://example.org")
        mgr.disable("f1")
        self.assertEqual(mgr.lookup("8.8.8.8"), [])
        mgr.enable("f1")
        self.assertEqual(len(mgr.lookup("8.8.8.8")), 1)

    def test_invalid_register_args(self):
        mgr = ThreatFeedManager()
        with self.assertRaises(ValueError):
            mgr.register("", "ip", "https://example.org")


class TestPhishingScamBrand(unittest.TestCase):
    def test_phishing_punycode_and_brand(self):
        result = analyze_phishing("https://xn--paypa1-login.example.xyz/verify",
                                  page_text="Verify your account password",
                                  claimed_brand="paypal")
        self.assertGreaterEqual(result["score"], 50)
        self.assertEqual(result["level"], "high")

    def test_phishing_clean_url_low(self):
        result = analyze_phishing("https://example.com/about")
        self.assertEqual(result["level"], "low")

    def test_phishing_invalid_url(self):
        with self.assertRaises(ValueError):
            analyze_phishing("not-a-url")

    def test_scam_website_signals(self):
        result = analyze_scam_website({
            "url": "https://scam.example.com", "has_legal_pages": False,
            "company_names": [], "rates": [120.0], "guarantees": ["100% safe"],
            "text": "guaranteed risk-free profit"})
        self.assertEqual(result["level"], "high")
        self.assertIn("pagine_legali_assenti", result["signals"])

    def test_scam_website_missing_url(self):
        with self.assertRaises(ValueError):
            analyze_scam_website({"text": "x"})
        with self.assertRaises(ValueError):
            analyze_scam_website("not-a-mapping")  # type: ignore[arg-type]

    def test_brand_abuse_typosquat(self):
        result = analyze_brand_abuse("paypa1.com", ["paypal"])
        self.assertTrue(result["abuse_detected"])
        self.assertEqual(result["hits"][0]["type"], "typosquat_probabile")

    def test_brand_abuse_clean(self):
        self.assertFalse(analyze_brand_abuse("example.com", ["paypal"])["abuse_detected"])

    def test_fraud_indicators(self):
        result = analyze_fraud_indicators(
            {"guaranteed_returns": True, "no_company_info": True})
        self.assertEqual(result["level"], "medium")
        with self.assertRaises(ValueError):
            analyze_fraud_indicators([])  # type: ignore[arg-type]


class TestReputationWalletFraudEvidence(unittest.TestCase):
    def test_prepare_request(self):
        req = URLReputationConnector("virustotal").prepare("https://EXAMPLE.com/a?x=1")
        self.assertEqual(req["status"], "prepared_not_sent")
        self.assertEqual(req["provider"], "virustotal")
        self.assertEqual(req["host"], "example.com")

    def test_prepare_invalid(self):
        with self.assertRaises(ValueError):
            URLReputationConnector().prepare("not-a-url")
        with self.assertRaises(ValueError):
            URLReputationConnector("bad provider!").prepare("https://example.com")

    def test_wallet_validator_evm_valid(self):
        result = validate_wallet_indicator("0x742d35Cc6634C0532925a3b844Bc454e4438f44e")
        self.assertTrue(result["valid"])
        self.assertEqual(result["family"], "evm")

    def test_wallet_validator_invalid(self):
        result = validate_wallet_indicator("not-an-address")
        self.assertFalse(result["valid"])
        self.assertEqual(result["family"], "")
        with self.assertRaises(ValueError):
            validate_wallet_indicator("")

    def test_fraud_report(self):
        report = generate_fraud_report("CASE-1", [
            {"score": 60, "signals": ["a"]}, {"score": 40, "signals": ["b"]}])
        self.assertEqual(report["average_score"], 50.0)
        self.assertEqual(report["level"], "high")
        with self.assertRaises(ValueError):
            generate_fraud_report("CASE-1", [])
        with self.assertRaises(ValueError):
            generate_fraud_report("", [{"score": 1}])

    def test_evidence_manager_roundtrip(self):
        mgr = IncidentEvidenceManager()
        item = mgr.add("EV-1", "screenshot", "Schermata sito", "contenuto",
                       collected_by="analista")
        self.assertEqual(len(item.content_hash), 64)
        self.assertTrue(mgr.verify("EV-1", "contenuto"))
        self.assertFalse(mgr.verify("EV-1", "altro"))
        self.assertEqual(len(mgr.list_evidence()), 1)

    def test_evidence_duplicate_and_unknown(self):
        mgr = IncidentEvidenceManager()
        mgr.add("EV-1", "log", "Log", "x")
        with self.assertRaises(ValueError):
            mgr.add("EV-1", "log", "Log", "x")
        with self.assertRaises(ValueError):
            mgr.get("EV-99")


if __name__ == "__main__":
    unittest.main()
