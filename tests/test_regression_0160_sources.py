"""Regressioni v0.16.0: fonti lente/bloccate, calibrazione banda ESEMPIO,
install theHarvester. Solo HTTP fittizio, nessuna rete, nessuna chiave
reale (solo "TEST-KEY-NON-REALE").

Banda reale di riferimento (Archivia-6b01fca7.zip, 13/12/2026):
cripto-esempio 66 -> 56 SOSPETTO, lotteria-esempio 49 -> 44 SOSPETTO,
banca-esempio 32 SOSPETTO. Qui gli stessi segnali sono ricostruiti in
report sintetici equivalenti (i JSON reali non stanno nel repo).
"""

from __future__ import annotations

import json
import os
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from osintr.analysis.verdict import compute_verdict
from osintr.sources import infrastructure as infra_module
from osintr.sources.hackertarget import HackerTargetConfig, HackerTargetSource
from osintr.sources.infrastructure import (
    InfrastructureConfig,
    InfrastructureSources,
)
from osintr.sources.web_content import WebContentSources
from osintr.testing.fakes import FakeResponse, hermetic_infrastructure_kwargs

ROOT = Path(__file__).resolve().parents[1]


class SequenceHttp:
    """HTTP fittizio: risposte in sequenza, conta le chiamate."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[str] = []

    def get(self, url, headers=None, params=None):
        self.calls.append(url)
        if self.responses:
            status, body = self.responses.pop(0)
        else:
            status, body = 404, b""
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        return FakeResponse(url, status, {}, body, [], error="" if status else "rete non raggiungibile (fake)")

    def post(self, url, data=None, headers=None):  # pragma: no cover
        return self.get(url, headers)


def _infra(http, **kwargs):
    return InfrastructureSources(
        http, config=InfrastructureConfig(**kwargs),
        **hermetic_infrastructure_kwargs(),
    )


class TestHackerTargetDedup(unittest.TestCase):
    def test_reverse_ip_e_hackertarget_una_sola_chiamata(self):
        http = SequenceHttp([(200, "a.example\nb.example\n")])
        infra = _infra(http)
        first = infra.reverse_ip("93.184.215.14")
        second = infra.hackertarget_reverse_ip("93.184.215.14")
        self.assertEqual(len(http.calls), 1, http.calls)
        self.assertEqual(first.status.status, "ok")
        self.assertEqual(first.data["co_hosted_domains"], ["a.example", "b.example"])
        self.assertEqual(second.status.status, "ok")
        self.assertEqual(second.data["domains"], ["a.example", "b.example"])
        self.assertIn("_riuso", second.data)
        self.assertTrue(second.metadata.get("riusato"))

    def test_quota_riusata_senza_seconda_chiamata_errore_italiano(self):
        http = SequenceHttp([(200, "API count exceeded - Increase Quota with Membership")])
        infra = _infra(http)
        first = infra.reverse_ip("93.184.215.14")
        second = infra.hackertarget_reverse_ip("93.184.215.14")
        self.assertEqual(len(http.calls), 1, http.calls)
        for result in (first, second):
            self.assertEqual(result.status.status, "error")
            self.assertIn("Quota giornaliera gratuita HackerTarget", result.status.error)
            self.assertNotIn("API count exceeded", result.status.error)
            self.assertIsNotNone(result.data)  # sezione mai persa

    def test_retry_solo_transitorio_mai_quota(self):
        http = SequenceHttp([(503, "errore"), (200, "a.example\n")])
        source = HackerTargetSource(
            http, HackerTargetConfig(retry_delay_seconds=0)
        )
        result = source.reverse_ip("93.184.215.14")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(len(http.calls), 2)

        http = SequenceHttp([(429, "rate limit"), (200, "a.example\n")])
        source = HackerTargetSource(
            http, HackerTargetConfig(retry_delay_seconds=0)
        )
        result = source.reverse_ip("93.184.215.14")
        self.assertEqual(result.status.status, "error")
        self.assertIn("Quota", result.status.error)
        self.assertEqual(len(http.calls), 1)


class TestGreyNoise(unittest.TestCase):
    def test_429_senza_chiave_specifico_e_riuso(self):
        http = SequenceHttp([(429, {"message": "rate limit"})])
        infra = _infra(http)
        first = infra.greynoise("93.184.215.14")
        second = infra.greynoise("93.184.215.14")
        self.assertEqual(len(http.calls), 1, http.calls)
        self.assertEqual(first.status.status, "error")
        self.assertIn("Quota anonima GreyNoise", first.status.error)
        self.assertIn("nessuna chiave configurata", first.status.error)
        self.assertIn("10 ricerche/giorno", first.status.error)
        self.assertFalse(first.data["chiave_configurata"])
        self.assertIn("_riuso", second.data)

    def test_429_con_chiave_specifico(self):
        http = SequenceHttp([(429, {"message": "rate limit"})])
        infra = _infra(http, greynoise_api_key="TEST-KEY-NON-REALE")
        result = infra.greynoise("93.184.215.14")
        self.assertIn("nonostante la chiave configurata", result.status.error)
        self.assertTrue(result.data["chiave_configurata"])

    def test_retry_transitorio_una_volta(self):
        http = SequenceHttp(
            [
                (503, {"message": "errore"}),
                (200, {"noise": False, "riot": True, "classification": "benign"}),
            ]
        )
        infra = _infra(http)
        result = infra.greynoise("93.184.215.14")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(len(http.calls), 2)
        self.assertIn("senza chiave", result.data["_note"])


class TestTls(unittest.TestCase):
    def test_timeout_retry_e_sezione_preservata(self):
        calls = []

        def probe(domain, timeout):
            calls.append(timeout)
            raise TimeoutError("The handshake operation timed out")

        infra = InfrastructureSources(
            SequenceHttp([]), tls_probe=probe,
            config=InfrastructureConfig(http_timeout=8),
        )
        result = infra.tls("esempio.com")
        self.assertEqual(len(calls), 2)
        self.assertLessEqual(calls[1], 5)
        self.assertEqual(result.status.status, "error")
        self.assertIn("timeout TLS", result.status.error)
        self.assertIn("IPv4/IPv6", result.status.error)
        self.assertIsNone(result.data["certificate"])
        # Riuso: lo scanner che riprova non paga una seconda attesa.
        again = infra.tls("esempio.com")
        self.assertEqual(len(calls), 2)
        self.assertIn("_riuso", again.data)

    def test_certificato_non_verificabile_nessun_retry(self):
        calls = []

        def probe(domain, timeout):
            calls.append(1)
            raise ssl.SSLCertVerificationError("certificate verify failed: expired")

        infra = InfrastructureSources(SequenceHttp([]), tls_probe=probe)
        result = infra.tls("esempio.com")
        self.assertEqual(len(calls), 1)
        self.assertIn("non verificabile", result.status.error)
        self.assertIsNone(result.data["certificate"])

    def test_probe_default_fallback_ipv6_su_timeout_ipv4(self):
        attempts = []

        def fake_attempt(domain, ip, timeout):
            attempts.append(ip)
            if ":" not in ip:
                raise TimeoutError("handshake timed out")
            return {"issuer": {}, "subject": {}, "ip": ip, "famiglia_ip": "IPv6"}

        with (
            mock.patch.object(
                infra_module, "_default_host_resolver",
                return_value="93.184.215.14",
            ),
            mock.patch.object(
                infra_module, "_default_dns_resolver",
                return_value=["2606:2800:21f:cb07:6820:80da:af6b:8b2c"],
            ),
            mock.patch.object(infra_module, "_tls_attempt", fake_attempt),
        ):
            result = infra_module._default_tls_probe("esempio.com", 8)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(result["famiglia_ip"], "IPv6")


class TestMediaAnalysis(unittest.TestCase):
    JPEG = b"\xff\xd8\xff\xd9"  # JPEG senza EXIF: ok, has_exif False

    def test_non_jpeg_skip_altri_processati_nessun_errore_globale(self):
        http = SequenceHttp([(200, self.JPEG)])
        sources = WebContentSources(http=http)
        result = sources.media_analysis(
            {
                "image_urls_found": [
                    "https://esempio.com/logo.png",
                    "https://esempio.com/icona.svg",
                    "https://esempio.com/foto.jpg",
                ],
                "pdf_urls_found": [],
            }
        )
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["skipped_count"], 2)
        self.assertEqual(result.data["processed_count"], 1)
        self.assertEqual(
            {s["format"] for s in result.data["skipped_media"]}, {"PNG", "SVG"}
        )
        # PNG/SVG saltati senza scaricare: una sola GET (il JPEG).
        self.assertEqual(len(http.calls), 1)

    def test_solo_non_jpeg_ok_non_errore(self):
        sources = WebContentSources(http=SequenceHttp([]))
        result = sources.media_analysis(
            {"image_urls_found": ["https://esempio.com/brand.png"], "pdf_urls_found": []}
        )
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["skipped_count"], 1)

    def test_magic_byte_png_dietro_jpg_skip(self):
        http = SequenceHttp([(200, b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)])
        sources = WebContentSources(http=http)
        result = sources.image_metadata("https://esempio.com/foto.jpg")
        self.assertEqual(result.status.status, "skipped")
        self.assertEqual(result.data["format"], "PNG")

    def test_tutti_falliti_errore_globale_con_dati(self):
        http = SequenceHttp([(404, b""), (404, b"")])  # + retry prudente
        sources = WebContentSources(http=http)
        result = sources.media_analysis(
            {"image_urls_found": ["https://esempio.com/foto.jpg"], "pdf_urls_found": []}
        )
        self.assertEqual(result.status.status, "error")
        self.assertIsNotNone(result.data)
        self.assertIn("image_metadata", result.data)


def _finding(code, severity="medium", confidence="high"):
    return {"code": code, "severity": severity, "confidence": confidence}


def _base_report(target, findings, **extra):
    report = {
        "target": target,
        "type": "domain",
        "site_findings": findings,
        "virustotal": {"verdetto": "pulito", "motori_malevoli": 0, "totale_motori": 92},
        "otx": {"in_pulse": False, "numero_pulse": 0},
        "abusech": {"malicious": False},
        "whois": {"raw": "domain: esempio.com"},
        "http_fingerprint": {"content_red_flags": {}},
        "source_status": {
            name: {"status": "ok"}
            for name in (
                "virustotal", "urlscan_search", "abuseipdb", "otx",
                "greynoise", "whois", "abusech", "http_fingerprint",
            )
        },
        "errors": [],
    }
    report.update(extra)
    return report


class TestCalibrazioneBandaSintetica(unittest.TestCase):
    def _assert_breakdown_coerente(self, verdict):
        contributions = verdict["score_breakdown"]["finding_contributions"]
        self.assertEqual(
            sum(c["counted_points"] for c in contributions),
            verdict["score_breakdown"]["punti_rischio"],
        )
        for row in contributions:
            self.assertIn("code", row)
            self.assertIn("raw_points", row)
            self.assertIn("counted_points", row)
            self.assertIn("group", row)
            self.assertIn("duplicate_or_cap_reason", row)
            if row["counted_points"] < row["raw_points"]:
                self.assertTrue(row["duplicate_or_cap_reason"], row)
        return {c["code"]: c for c in contributions}

    def test_cripto_esempio_sospetto_forte_non_alto(self):
        report = _base_report(
            "cripto-esempio.com",
            [
                _finding("WEB_ADMIN_PANEL", "low"),
                _finding("WEB_HEADERS_MISSING", "low"),
                _finding("DOM_YOUNG"),
                _finding("ENT_VAT_INVALID", "high", "medium"),
                _finding("INF_TYPO_REGISTERED", "low", "low"),
                _finding("INF_DARKWEB_HITS", "low", "low"),
                _finding("WEB_NOINDEX"),
                _finding("WEB_CLIENT_AREA", "low"),
                _finding("WEB_CRYPTO_ARBITRAGE"),
            ],
            http_fingerprint={
                "content_red_flags": {
                    "noindex": True,
                    "client_area": True,
                    "crypto_arbitrage": True,
                    "crypto_services_mentioned": True,
                }
            },
            regulators={"authorized_casp": [], "non_compliant": []},
            darkweb={"count": 1, "results": [{"bucket": "whois"}]},
            similar_domains={
                "registered_found": [
                    {"domain": "cripto-esempio.net", "resolved_ip": "93.184.215.14"},
                    {"domain": "cripto-esempio.org", "resolved_ip": "93.184.215.15"},
                ]
            },
            abuseipdb={"abuse_confidence_score": 0, "isp": "Cloudflare, Inc."},
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "SOSPETTO")
        self.assertEqual(verdict["score"], 56)
        rows = self._assert_breakdown_coerente(verdict)
        # Gruppo regolatorio cap 30: 15 + 5 + CASP conteggiato 10.
        self.assertEqual(rows["casp_absent_client_services"]["raw_points"], 20)
        self.assertEqual(rows["casp_absent_client_services"]["counted_points"], 10)
        self.assertIn("cap gruppo regolatorio", rows["casp_absent_client_services"]["duplicate_or_cap_reason"])
        self.assertEqual(rows["INF_TYPO_REGISTERED"]["counted_points"], 0)
        self.assertEqual(rows["INF_DARKWEB_HITS"]["counted_points"], 0)

    def test_lotteria_esempio_44(self):
        report = _base_report(
            "lotteria-esempio.com",
            [
                _finding("WEB_ADMIN_PANEL", "low"),
                _finding("ENT_NO_ENTITY", "high", "medium-high"),
                _finding("WEB_LEGAL_THIN", "high"),
                _finding("DOM_YOUNG"),
                _finding("INF_TYPO_REGISTERED", "low", "low"),
                _finding("INF_TYPO_SAME_IP", "medium", "medium"),
                _finding("INF_ABUSE_IP", "medium", "medium"),
                _finding("INF_DARKWEB_HITS", "low", "low"),
                _finding("WEB_NOINDEX"),
            ],
            abuseipdb={"abuse_confidence_score": 27, "isp": "Squarespace, Inc."},
            ip_info={"isp": "Squarespace, Inc.", "org": "Squarespace, Inc."},
            darkweb={
                "count": 6,
                "results": [
                    {"bucket": b}
                    for b in ("dns", "whois", "dns", "dns", "leaks.logs", "whois")
                ],
            },
            similar_domains={
                "registered_found": [
                    {"domain": "lotteria-esempio.net", "resolved_ip": "93.184.215.14"}
                ]
            },
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "SOSPETTO")
        self.assertEqual(verdict["score"], 44)
        rows = self._assert_breakdown_coerente(verdict)
        self.assertEqual(rows["WEB_LEGAL_THIN"]["counted_points"], 0)  # cap opacita'
        self.assertEqual(rows["INF_ABUSE_IP"]["counted_points"], 0)
        self.assertEqual(rows["abuseipdb"]["raw_points"], 12)
        self.assertEqual(rows["abuseipdb"]["counted_points"], 5)
        self.assertEqual(rows["typosquat"]["counted_points"], 2)  # 1 variante

    def test_banca_esempio_32(self):
        report = _base_report(
            "banca-esempio.com.br",
            [
                _finding("ENT_NO_ENTITY", "high", "medium-high"),
                _finding("WEB_HEADERS_MISSING", "low"),
                _finding("GEO_ADDRESS_VAGUE", "low", "medium"),
                _finding("ENT_DOMAIN_BEFORE_INCORP", "medium", "medium-high"),
                _finding("INF_TYPO_REGISTERED", "low", "low"),
                _finding("INF_EXPOSED_PORTS", "low", "medium"),
            ],
            abuseipdb={"abuse_confidence_score": 21, "isp": "Wix.com Ltd."},
            similar_domains={
                "registered_found": [
                    {"domain": f"banca-esempio-{i}.com", "resolved_ip": "93.184.215.14"}
                    for i in range(5)
                ]
            },
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "SOSPETTO")
        self.assertEqual(verdict["score"], 32)
        self._assert_breakdown_coerente(verdict)


class TestInstallTheHarvester(unittest.TestCase):
    def _fallback_reason(self, env_extra, fake_python_body=None):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        start = script.index("theharvester_fallback_reason() {")
        end = script.index("\n}\n", start) + 3
        function = script[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env.update(env_extra)
            if fake_python_body is not None:
                fake = Path(tmp) / "python-finto"
                fake.write_text(fake_python_body, encoding="utf-8")
                fake.chmod(0o755)
                env["PYBIN"] = str(fake)
            else:
                env["PYBIN"] = os.sys.executable
            proc = subprocess.run(
                ["sh", "-c", function + '\ntheharvester_fallback_reason\n'],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return proc.stdout.strip()

    def test_rilevamento_alpine_musl(self):
        fake = (
            "#!/bin/sh\n"
            'case "$2" in *musl*) exit 0 ;; *) exit 1 ;; esac\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            os_release = Path(tmp) / "os-release"
            os_release.write_text('ID=alpine\n', encoding="utf-8")
            reason = self._fallback_reason(
                {"OSINTR_OS_RELEASE_FILE": str(os_release)},
                fake_python_body=fake,
            )
        self.assertIn("Alpine musl", reason)

    def test_rilevamento_python_314(self):
        fake = (
            "#!/bin/sh\n"
            'case "$2" in *version_info*) exit 0 ;; *) exit 1 ;; esac\n'
        )
        reason = self._fallback_reason(
            {"OSINTR_OS_RELEASE_FILE": "/percorso/inesistente"},
            fake_python_body=fake,
        )
        self.assertIn("Python >= 3.14", reason)

    def test_fallback_diretto_senza_primo_errore_e_standard_altrove(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        direct = script.index("Uso direttamente il fallback")
        standard = script.index('info "Installo $_url')
        self.assertLess(direct, standard)
        self.assertIn("senza tentare prima l'installazione standard", script)
        self.assertIn("Installazione standard theHarvester non riuscita: provo fallback", script)


if __name__ == "__main__":
    unittest.main()
