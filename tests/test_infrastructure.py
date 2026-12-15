"""Test offline (unittest, stdlib, nessun network) per osintr.infrastructure."""

from __future__ import annotations

import unittest

from osintr.infrastructure.domains import (
    DomainHistory,
    HistoryEvent,
    HostingRecord,
    analyze_hosting,
    analyze_subdomains,
    classify_typosquat_variant,
    detect_typosquats,
    domain_similarity,
    generate_typosquat_variants,
    levenshtein_distance,
    normalize_domain,
    summarize_domain_history,
)
from osintr.infrastructure.network import (
    TechnicalIndicator,
    analyze_http_headers,
    correlate_infrastructure,
    fingerprint_website,
    normalize_ip,
    parse_reputation_response,
    prepare_reputation_request,
)


class LevenshteinTest(unittest.TestCase):
    def test_identical_and_empty(self):
        self.assertEqual(levenshtein_distance("abc", "abc"), 0)
        self.assertEqual(levenshtein_distance("", "abc"), 3)
        self.assertEqual(levenshtein_distance("abc", ""), 3)

    def test_known_distances(self):
        self.assertEqual(levenshtein_distance("kitten", "sitting"), 3)
        self.assertEqual(levenshtein_distance("example", "exampel"), 2)

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            levenshtein_distance(123, "abc")  # type: ignore[arg-type]

    def test_domain_similarity(self):
        result = domain_similarity("example.com", "example.com")
        self.assertEqual(result.similarity, 1.0)
        self.assertEqual(result.distance, 0)
        self.assertTrue(result.is_similar)
        close = domain_similarity("example.com", "examp1e.com")
        self.assertTrue(close.is_similar)
        far = domain_similarity("example.com", "totalmente-diverso.org")
        self.assertFalse(far.is_similar)

    def test_domain_similarity_invalid(self):
        with self.assertRaises(ValueError):
            domain_similarity("non un dominio!!", "example.com")
        with self.assertRaises(ValueError):
            domain_similarity("example.com", "example.com", threshold=0)

    def test_normalize_domain(self):
        self.assertEqual(normalize_domain("  EXAMPLE.com. "), "example.com")
        with self.assertRaises(ValueError):
            normalize_domain("192.168.1.1")
        with self.assertRaises(ValueError):
            normalize_domain("localhost")
        with self.assertRaises(ValueError):
            normalize_domain("")


class SubdomainDatasetTest(unittest.TestCase):
    def test_basic_stats(self):
        analysis = analyze_subdomains(
            ["www.example.com", "mail.example.com", "www.example.com", "api.v2.example.com"],
            "example.com",
        )
        self.assertEqual(analysis.total, 4)
        self.assertEqual(analysis.unique_count, 3)
        self.assertEqual(analysis.depth_counts, {"1": 2, "2": 1})
        self.assertIn(("www", 1), analysis.top_labels)

    def test_foreign_subdomain_rejected(self):
        with self.assertRaises(ValueError):
            analyze_subdomains(["www.altro.com"], "example.com")

    def test_empty_dataset(self):
        with self.assertRaises(ValueError):
            analyze_subdomains([], "example.com")

    def test_suspicious_long_labels(self):
        analysis = analyze_subdomains(
            ["a" * 25 + ".example.com", "www.example.com"], "example.com"
        )
        self.assertEqual(analysis.long_label_count, 1)
        self.assertEqual(len(analysis.suspicious), 1)

    def test_base_domain_itself_counts(self):
        analysis = analyze_subdomains(["example.com", "www.example.com"], "example.com")
        self.assertEqual(analysis.unique_count, 2)
        self.assertEqual(analysis.depth_counts.get("0"), 1)


class TyposquatTest(unittest.TestCase):
    def test_classify_variants(self):
        self.assertEqual(classify_typosquat_variant("example.com", "example.com"), "identical")
        self.assertEqual(classify_typosquat_variant("example.com", "example.org"), "tld_swap")
        self.assertEqual(classify_typosquat_variant("example.com", "exampel.com"), "transposition")
        self.assertEqual(classify_typosquat_variant("example.com", "exampl.com"), "omission")
        self.assertEqual(classify_typosquat_variant("example.com", "examp1e.com"), "substitution")
        self.assertEqual(classify_typosquat_variant("example.com", "example.example.com"), "subdomain_addition")
        self.assertEqual(classify_typosquat_variant("example.com", "ex-ample.com"), "hyphenation")
        self.assertEqual(classify_typosquat_variant("example.com", "altro-dominio.org"), "unrelated")

    def test_detect_orders_by_risk(self):
        findings = detect_typosquats(
            "example.com",
            ["exampel.com", "altro-dominio.org", "example.org"],
        )
        self.assertEqual(findings[0].candidate, "example.org")
        self.assertEqual(findings[0].risk, "alto")
        self.assertEqual(findings[-1].risk, "basso")

    def test_generate_variants(self):
        variants = generate_typosquat_variants("example.com")
        self.assertIn("exampel.com", variants)
        self.assertIn("exampl.com", variants)
        self.assertNotIn("example.com", variants)
        self.assertLessEqual(len(variants), 200)

    def test_generate_invalid(self):
        with self.assertRaises(ValueError):
            generate_typosquat_variants("non-valido")
        with self.assertRaises(ValueError):
            generate_typosquat_variants("example.com", max_variants=0)

    def test_detect_invalid_base(self):
        with self.assertRaises(ValueError):
            detect_typosquats("", ["example.com"])


class HostingTest(unittest.TestCase):
    def test_shared_ip_flagged_not_proven(self):
        analysis = analyze_hosting(
            [
                HostingRecord(domain="a.example.com", ip="93.184.216.34", provider="Example ISP"),
                HostingRecord(domain="b.example.com", ip="93.184.216.34", provider="Example ISP"),
                HostingRecord(domain="c.example.com", ip="151.101.1.69", provider="Altro ISP"),
            ]
        )
        self.assertEqual(analysis.total_records, 3)
        self.assertIn("93.184.216.34", analysis.shared_ips)
        self.assertEqual(
            analysis.shared_ips["93.184.216.34"], ("a.example.com", "b.example.com")
        )
        self.assertTrue(any("NON sono prove" in note for note in analysis.notes))

    def test_providers_and_countries(self):
        analysis = analyze_hosting(
            [
                HostingRecord(domain="a.example.com", ip="93.184.216.34", provider="ISP X", country="IT"),
                HostingRecord(domain="b.example.com", ip="151.101.1.69", provider="ISP X", country="DE"),
            ]
        )
        self.assertEqual(analysis.providers, {"ISP X": 2})
        self.assertEqual(analysis.countries, {"IT": 1, "DE": 1})
        self.assertEqual(analysis.shared_ips, {})

    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            HostingRecord(domain="a.example.com", ip="999.1.1.1")

    def test_empty_records(self):
        with self.assertRaises(ValueError):
            analyze_hosting([])


class DomainHistoryTest(unittest.TestCase):
    def test_summary_counts(self):
        history = DomainHistory(
            domain="example.com",
            events=(
                HistoryEvent(date="2020-01-15", event_type="registered", detail="prima registrazione", source="whois storico"),
                HistoryEvent(date="2023-05-01", event_type="registrar_change", detail="nuovo registrar", source="whois storico"),
                HistoryEvent(date="2024-02-10", event_type="nameserver_change", detail="nuovi NS", source="dns passivo"),
            ),
        )
        summary = summarize_domain_history(history)
        self.assertEqual(summary["event_count"], 3)
        self.assertEqual(summary["registrar_changes"], 1)
        self.assertEqual(summary["first_seen"], "2020-01-15")
        self.assertEqual(summary["last_seen"], "2024-02-10")
        self.assertIn("limitations", summary)
        self.assertIn("non provano", summary["limitations"])

    def test_events_sorted(self):
        history = DomainHistory(
            domain="example.com",
            events=(
                HistoryEvent(date="2024-01-01", event_type="other", detail="secondo"),
                HistoryEvent(date="2020-01-01", event_type="registered", detail="primo"),
            ),
        )
        self.assertEqual(history.first_seen.isoformat(), "2020-01-01")

    def test_empty_history(self):
        history = DomainHistory(domain="example.com")
        summary = summarize_domain_history(history)
        self.assertEqual(summary["event_count"], 0)
        self.assertIsNone(summary["first_seen"])

    def test_invalid_event_type(self):
        with self.assertRaises(ValueError):
            HistoryEvent(date="2024-01-01", event_type="hackerato", detail="x")

    def test_invalid_date(self):
        with self.assertRaises(ValueError):
            HistoryEvent(date="ieri", event_type="other", detail="x")


class ReputationTest(unittest.TestCase):
    def test_prepare_request_normalizes(self):
        request = prepare_reputation_request("8.8.8.8", ["abuseipdb", "virustotal"], 30)
        self.assertEqual(request.ip, "8.8.8.8")
        self.assertEqual(request.max_age_days, 30)
        self.assertEqual(len(request.requests), 2)
        abuse = request.requests[0]
        self.assertEqual(abuse["parameters"]["ipAddress"], "8.8.8.8")
        self.assertEqual(abuse["parameters"]["maxAgeInDays"], 30)

    def test_prepare_rejects_private_ip(self):
        with self.assertRaises(ValueError):
            prepare_reputation_request("192.168.1.1")
        with self.assertRaises(ValueError):
            prepare_reputation_request("non-un-ip")

    def test_prepare_unknown_source(self):
        with self.assertRaises(ValueError):
            prepare_reputation_request("8.8.8.8", ["fonte-inventata"])

    def test_prepare_invalid_max_age(self):
        with self.assertRaises(ValueError):
            prepare_reputation_request("8.8.8.8", max_age_days=0)
        with self.assertRaises(ValueError):
            prepare_reputation_request("8.8.8.8", max_age_days=400)

    def test_normalize_ip(self):
        self.assertEqual(normalize_ip("8.8.8.8"), "8.8.8.8")
        with self.assertRaises(ValueError):
            normalize_ip("127.0.0.1")

    def test_parse_abuseipdb_malicious(self):
        result = parse_reputation_response(
            "abuseipdb",
            "45.33.32.156",
            {"data": {"abuseConfidenceScore": 92, "totalReports": 40, "countryCode": "NL"}},
        )
        self.assertEqual(result.score, 92)
        self.assertEqual(result.total_reports, 40)
        self.assertEqual(result.verdict, "malevolo")

    def test_parse_virustotal_clean(self):
        result = parse_reputation_response(
            "virustotal",
            "8.8.8.8",
            {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 80, "undetected": 10}}}},
        )
        self.assertEqual(result.score, 0)
        self.assertEqual(result.verdict, "pulito")

    def test_parse_unknown_source(self):
        with self.assertRaises(ValueError):
            parse_reputation_response("fonte", "8.8.8.8", {})


class CorrelationTest(unittest.TestCase):
    def test_shared_ip_is_weak_only(self):
        result = correlate_infrastructure(
            [
                TechnicalIndicator(kind="ip", value="93.184.216.34", target="a.example.com"),
                TechnicalIndicator(kind="ip", value="93.184.216.34", target="b.example.com"),
            ],
            target="a.example.com",
        )
        self.assertEqual(len(result.groups), 1)
        self.assertEqual(result.groups[0].strength, "debole")
        self.assertTrue(any("NON sono prove" in note for note in result.limitations))

    def test_multiple_shared_kinds_raise_to_medium(self):
        result = correlate_infrastructure(
            [
                TechnicalIndicator(kind="ip", value="93.184.216.34", target="a.example.com"),
                TechnicalIndicator(kind="ip", value="93.184.216.34", target="b.example.com"),
                TechnicalIndicator(kind="asn", value="AS1234", target="a.example.com"),
                TechnicalIndicator(kind="asn", value="AS1234", target="b.example.com"),
            ]
        )
        strengths = {group.kind: group.strength for group in result.groups}
        self.assertEqual(strengths["ip"], "media")
        self.assertNotIn("forte", strengths.values())

    def test_no_shared_indicators(self):
        result = correlate_infrastructure(
            [
                TechnicalIndicator(kind="ip", value="93.184.216.34", target="a.example.com"),
                TechnicalIndicator(kind="ip", value="151.101.1.69", target="b.example.com"),
            ]
        )
        self.assertEqual(result.groups, ())

    def test_invalid_indicator_kind(self):
        with self.assertRaises(ValueError):
            TechnicalIndicator(kind="colore-preferito", value="blu", target="a.example.com")

    def test_empty_indicators(self):
        with self.assertRaises(ValueError):
            correlate_infrastructure([])


class FingerprintTest(unittest.TestCase):
    def test_wordpress_and_nginx(self):
        fp = fingerprint_website(
            {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2.0"},
            '<html><head><meta name="generator" content="WordPress 6.5"></head>'
            '<body><link href="/wp-content/themes/x/style.css"></body></html>',
            ["wordpress_logged_in_abc=1"],
        )
        names = fp.names()
        self.assertIn("WordPress", names)
        self.assertIn("Nginx", names)
        self.assertIn("PHP", names)
        self.assertEqual(fp.generator, "WordPress 6.5")

    def test_no_technology(self):
        fp = fingerprint_website({"Server": "sconosciuto"}, "<html><body>ciao</body></html>")
        self.assertEqual(fp.names(), ())

    def test_invalid_headers(self):
        with self.assertRaises(ValueError):
            fingerprint_website("non-una-mappa", "<html></html>")  # type: ignore[arg-type]

    def test_cloudflare_header(self):
        fp = fingerprint_website({"CF-Ray": "abc123"}, "<html></html>")
        self.assertIn("Cloudflare", fp.names())


class HeaderAnalysisTest(unittest.TestCase):
    def test_full_security_headers_score_100(self):
        analysis = analyze_http_headers(
            {
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
                "Server": "nginx",
            }
        )
        self.assertEqual(analysis.missing_security_headers, ())
        self.assertEqual(analysis.score, 100)
        self.assertEqual(analysis.hsts_max_age, 31536000)

    def test_missing_headers_lower_score(self):
        analysis = analyze_http_headers({"Server": "Apache/2.4.52"})
        self.assertEqual(len(analysis.missing_security_headers), 6)
        self.assertLess(analysis.score, 50)
        self.assertIn("Apache/2.4.52", analysis.server)

    def test_cookie_issues(self):
        analysis = analyze_http_headers(
            {"Content-Security-Policy": "default-src 'self'"},
            ["sessione=abc123"],
        )
        self.assertEqual(len(analysis.cookie_issues), 1)
        self.assertIn("secure", analysis.cookie_issues[0])

    def test_cors_risky(self):
        analysis = analyze_http_headers(
            {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            }
        )
        self.assertTrue(analysis.cors_risky)
        self.assertTrue(analysis.cors_allow_credentials)

    def test_invalid_headers(self):
        with self.assertRaises(ValueError):
            analyze_http_headers("non-una-mappa")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            analyze_http_headers({}, set_cookies="non-una-sequenza")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
