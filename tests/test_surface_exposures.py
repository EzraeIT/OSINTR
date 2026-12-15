"""Test superficie dominio + esposizioni (v0.10.0), mock DNS/HTTP."""

from __future__ import annotations

import json
import unittest
from dataclasses import dataclass, field

from osintr.analysis.correlation import extract_fingerprints
from osintr.analysis.verdict import _FINDING_CODE_POINTS
from osintr.sources.exposures import (
    bucket_candidates,
    check_buckets,
    check_paths,
    check_takeover,
    exposures,
    fingerprint_site,
)
from osintr.sources.surface import domain_surface, generate_permutations
from osintr.use_cases.pivot import extract_entities


@dataclass
class FakeResponse:
    status: int = 404
    text: str = ""
    body: bytes = b""
    headers: dict = field(default_factory=dict)
    url: str = ""
    error: str = ""

    def json(self):
        return json.loads(self.text or "null")


class FakeHttp:
    def __init__(self, routes):
        self.routes = routes
        self.requested = []

    def get(self, url, headers=None):
        self.requested.append(url)
        for suffix, response in self.routes.items():
            if url.endswith(suffix) or suffix in url:
                return response
        return FakeResponse(404, "not found")


def dns_map(mapping):
    def resolver(host, record, timeout):
        return mapping.get((host, record), [])
    return resolver


class SurfaceTests(unittest.TestCase):
    def test_aggregate_provenance_and_groups(self):
        sections = {
            "subdomains": {"subdomains": ["api.esempio-cripto.com",
                                          "www.esempio-cripto.com"]},
            "hackertarget_host_search": {"hosts": [
                {"hostname": "api.esempio-cripto.com", "ip": "1.2.3.4"},
                {"hostname": "dev.esempio-cripto.com", "ip": "1.2.3.4"}]},
            "historical_urls": {"urls": [
                {"url": "https://old.esempio-cripto.com/login",
                 "first_seen": "2024-01-01", "last_seen": "2025-06-01"}]},
            "otx": {"passive_dns": [{"hostname": "mail.esempio-cripto.com"}]},
        }
        resolver = dns_map({
            ("api.esempio-cripto.com", "A"): ["1.2.3.4"],
            ("dev.esempio-cripto.com", "A"): ["1.2.3.4"],
        })
        result = domain_surface("esempio-cripto.com", sections,
                                dns_resolver=resolver, permutation_limit=0,
                                main_ip="1.2.3.4", main_asn="AS123 Esempio")
        data = result.data
        hosts = {h["host"]: h for h in data["hosts"]}
        self.assertIn("api.esempio-cripto.com", hosts)
        self.assertGreaterEqual(len(hosts["api.esempio-cripto.com"]["sources"]), 2)
        self.assertEqual(hosts["old.esempio-cripto.com"]["first_seen"], "2024-01-01")
        self.assertIn("dev.esempio-cripto.com", data["interesting_hosts"])
        group = [g for g in data["groups_by_ip"] if g["ip"] == "1.2.3.4"][0]
        self.assertTrue(group["same_ip_as_main"])
        self.assertEqual(group["asn"], "AS123 Esempio")

    def test_permutations_wildcard_filtered(self):
        def wildcard_resolver(host, record, timeout):
            return ["9.9.9.9"] if record == "A" else []
        result = domain_surface("esempio-cripto.com", {},
                                dns_resolver=wildcard_resolver,
                                permutation_limit=30)
        self.assertTrue(result.data["wildcard_dns"])
        self.assertEqual(result.data["permutations_resolved"], [])

    def test_permutations_resolved_marked_generated(self):
        resolver = dns_map({("staging.esempio-cripto.com", "A"): ["5.6.7.8"]})
        result = domain_surface("esempio-cripto.com", {},
                                dns_resolver=resolver, permutation_limit=60)
        self.assertIn("staging.esempio-cripto.com",
                      result.data["permutations_resolved"])
        entry = [h for h in result.data["hosts"]
                 if h["host"] == "staging.esempio-cripto.com"][0]
        self.assertTrue(entry["generated"])
        self.assertFalse(entry["observed"])

    def test_cgnat_ips_never_count_as_resolution(self):
        def cgnat_resolver(host, record, timeout):
            return ["198.18.0.7"] if record == "A" else []
        result = domain_surface("esempio-cripto.com", {},
                                dns_resolver=cgnat_resolver,
                                permutation_limit=20)
        self.assertEqual(result.data["permutations_resolved"], [])
        self.assertFalse(result.data["wildcard_dns"])

    def test_permutation_limit(self):
        self.assertLessEqual(len(generate_permutations("x.com", 10)), 10)


class ExposureTests(unittest.TestCase):
    def test_env_redacted_never_clear(self):
        secret = "SUPERSECRETVALUE123456"
        http = FakeHttp({"/.env": FakeResponse(
            200, f"DB_PASSWORD={secret}\nAPI_KEY=abc\n",
            headers={"content-type": "text/plain"})})
        paths = check_paths(http, "esempio-cripto.com")
        env = [p for p in paths if p["path"] == "/.env"][0]
        self.assertTrue(env["exposed"])
        self.assertNotIn(secret, json.dumps(paths))
        self.assertIn("redatto", env["evidence_masked"])

    def test_spa_fallback_not_env(self):
        http = FakeHttp({"/.env": FakeResponse(
            200, "<!doctype html><html><body>app</body></html>",
            headers={"content-type": "text/html"})})
        env = [p for p in check_paths(http, "esempio-cripto.com")
               if p["path"] == "/.env"][0]
        self.assertFalse(env["exposed"])

    def test_git_and_dir_listing(self):
        http = FakeHttp({
            "/.git/HEAD": FakeResponse(200, "ref: refs/heads/main\n"),
            "/uploads/": FakeResponse(200, "<title>Index of /uploads</title>"),
        })
        codes = {p["finding_code"] for p in check_paths(http, "esempio-cripto.com")
                 if p["exposed"]}
        self.assertIn("WEB_GIT_EXPOSED", codes)
        self.assertIn("WEB_DIR_LISTING", codes)

    def test_takeover_fingerprint(self):
        http = FakeHttp({"old.esempio-cripto.com": FakeResponse(
            404, "There isn't a GitHub Pages site here.")})
        hosts = [{"host": "old.esempio-cripto.com",
                  "cname": ["utente.github.io"]}]
        result = check_takeover(http, hosts)
        self.assertTrue(result[0]["takeover_risk"])
        self.assertEqual(result[0]["service"], "GitHub Pages")

    def test_bucket_existence_only(self):
        http = FakeHttp({
            "esempio-cripto-backup.s3.amazonaws.com": FakeResponse(
                200, "<ListBucketResult><Contents><Key>segreto.sql</Key>"
                     "</Contents></ListBucketResult>"),
            "esempio-cripto.s3.amazonaws.com": FakeResponse(403, "AccessDenied"),
        })
        buckets = check_buckets(http, "esempio-cripto.com")
        public = [b for b in buckets if b["public_listing"]]
        self.assertEqual(len(public), 1)
        self.assertNotIn("segreto.sql", json.dumps(buckets))
        self.assertEqual(bucket_candidates("www.com"), [])

    def test_fingerprint_analytics_favicon(self):
        html = ("<html><head><meta name='generator' content='WordPress 6.5'>"
                "<script>gtag('config','G-ABC123XYZ9');"
                "fbq('init','123456789012345');</script></head>"
                "<body class='wp-content/themes'>x</body></html>")
        http = FakeHttp({
            "/favicon.ico": FakeResponse(200, "", body=b"\x00\x00\x01\x00fakeicon"),
            "esempio-cripto.com/": FakeResponse(
                200, html, headers={"server": "nginx", "cf-ray": "abc"}),
        })
        fp = fingerprint_site(http, "esempio-cripto.com")
        self.assertIn("G-ABC123XYZ9", fp["analytics_ids"]["google_analytics_ga4"])
        self.assertIn("WordPress", fp["stack"])
        self.assertIn("Cloudflare", fp["waf_cdn"])
        self.assertTrue(fp["favicon_sha256"])

    def test_full_exposures_shape(self):
        http = FakeHttp({"/.env": FakeResponse(200, "SECRET_KEY=xyz123\n")})
        data = exposures(http, "esempio-cripto.com").data
        self.assertGreaterEqual(data["exposed_count"], 1)
        self.assertIn("mai scaricato", data["method"])

    def test_verdict_weights(self):
        self.assertEqual(_FINDING_CODE_POINTS["WEB_ENV_EXPOSED"], 25)
        self.assertEqual(_FINDING_CODE_POINTS["WEB_ADMIN_PANEL"], 3)
        self.assertEqual(_FINDING_CODE_POINTS["WEB_TAKEOVER_RISK"], 20)


class IntegrationTests(unittest.TestCase):
    def test_pivot_surface_entities(self):
        report = {"data": {"domain_surface": {"hosts": [
            {"host": "dev.esempio-cripto.com", "interesting": True,
             "generated": False, "sources": ["crt.sh"]},
            {"host": "staging.esempio-cripto.com", "interesting": True,
             "generated": True, "sources": ["permutazione"]},
            {"host": "www.esempio-cripto.com", "interesting": False,
             "generated": False, "sources": ["crt.sh"]},
        ]}}}
        entities = extract_entities(report["data"], "esempio-cripto.com")
        values = {e.value: e for e in entities}
        self.assertIn("dev.esempio-cripto.com", values)
        self.assertIn("staging.esempio-cripto.com", values)
        self.assertNotIn("www.esempio-cripto.com", values)

    def test_correlation_analytics_strong_stack_weak(self):
        data = {"exposures": {"fingerprint": {
            "analytics_ids": {"google_analytics_ga4": ["G-ABC123XYZ9"]},
            "favicon_sha256": "a" * 64, "stack": ["WordPress"]}}}
        strong, weak = extract_fingerprints("esempio-cripto.com", data)
        self.assertTrue(any("Analytics" in kind for kind, _ in strong))
        self.assertTrue(any("Favicon" in kind for kind, _ in weak))
        self.assertTrue(any("Stack" in kind for kind, _ in weak))


if __name__ == "__main__":
    unittest.main()
