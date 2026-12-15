"""Doctor live opt-in v0.17 (osintr/doctor_live.py).

Tutto mock: nessuna rete vera, nessuna chiave vera.  La chiave finta
non deve mai comparire in risultati, stampa, JSON o cache su file.
"""

import io
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from osintr.config import CONFIG_KEYS
from osintr.doctor_live import (
    ACCESS_DISABLED,
    ACCESS_FREE,
    ACCESS_FREE_KEY,
    ACCESS_OPTIONAL_KEY,
    ACCESS_PAID,
    ALL_STATES,
    HealthCache,
    SOURCE_CATALOG,
    STATE_AUTH,
    STATE_BLOCKED,
    STATE_DEGRADED,
    STATE_EXCLUDED,
    STATE_NOT_CONFIGURED,
    STATE_OK,
    STATE_RATE_LIMIT,
    catalog_by_id,
    classify_response,
    clear_default_cache,
    print_live_doctor_report,
    run_live_doctor,
)
from osintr.sources.http_client import HttpClientAdapter, HttpResponse

FAKE_KEY = "FAKE-KEY-DOCTOR-LIVE-12345"


class FakeHttp:
    """Client HTTP finto: registra le chiamate, risponde da una tabella."""

    def __init__(self, routes=None, default_status=200, default_body=b"{}",
                 delay=0.0):
        self.routes = routes or {}  # prefisso URL -> (status, body, headers)
        self.default_status = default_status
        self.default_body = default_body
        self.delay = delay
        self.calls = []  # (method, url, headers, body)
        self._lock = threading.Lock()
        self.active = 0
        self.max_active = 0

    def _handle(self, method, url, headers, body):
        with self._lock:
            self.calls.append((method, url, dict(headers or {}), body))
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                time.sleep(self.delay)
            for prefix, (status, payload, hdrs) in self.routes.items():
                if url.startswith(prefix):
                    raw = payload if isinstance(payload, bytes) else str(payload).encode()
                    return HttpResponse(url, status, dict(hdrs), raw)
            return HttpResponse(url, self.default_status, {}, self.default_body)
        finally:
            with self._lock:
                self.active -= 1

    def get(self, url, headers=None, params=None):
        return self._handle("GET", url, headers, None)

    def post(self, url, data=None, headers=None, params=None, json=None):
        return self._handle("POST", url, headers, data)

    def request(self, url, method="GET", headers=None, data=None):
        return self._handle(method, url, headers, data)


def run(fake, keys=None, **kwargs):
    kwargs.setdefault("use_cache", False)
    return run_live_doctor(http=fake, key_provider=keys or {}, **kwargs)


class TestCatalogo(unittest.TestCase):
    def test_copre_tutte_le_chiavi_di_config(self):
        catalog_keys = {s.key_env for s in SOURCE_CATALOG if s.key_env}
        for name, _desc, _url in CONFIG_KEYS:
            self.assertIn(name, catalog_keys, name)

    def test_accessi_e_stati_validi(self):
        ids = [s.source_id for s in SOURCE_CATALOG]
        self.assertEqual(len(ids), len(set(ids)))
        for spec in SOURCE_CATALOG:
            self.assertIn(spec.access, {
                ACCESS_FREE, ACCESS_FREE_KEY, ACCESS_OPTIONAL_KEY,
                ACCESS_PAID, ACCESS_DISABLED, "account",
            })
            if spec.access == ACCESS_FREE:
                self.assertIsNone(spec.key_env)
            if spec.requires_key:
                self.assertTrue(spec.key_env)
            # Probe harmless: solo GET o POST di sola lettura dichiarati.
            self.assertIn(spec.method, ("GET", "POST"))
            if spec.url:
                self.assertTrue(spec.url.startswith("https://"), spec.source_id)
                self.assertNotIn(FAKE_KEY, spec.url)

    def test_pagamento_e_scelti_dichiarati_esclusi(self):
        by_id = catalog_by_id()
        for source_id in ("censys", "securitytrails", "opencorporates"):
            self.assertEqual(by_id[source_id].access, ACCESS_PAID)
            self.assertIn("non e' una chiave mancante",
                          by_id[source_id].excluded_reason)
        self.assertEqual(by_id["instagram"].access, ACCESS_DISABLED)
        self.assertFalse(by_id["instagram"].probeable)
        self.assertIn("BNB Chain", by_id["etherscan"].note)
        self.assertIn("esclusa", by_id["etherscan"].note)

    def test_public_dict_senza_query(self):
        for spec in SOURCE_CATALOG:
            public = spec.public_dict()
            self.assertNotIn("?", public["endpoint"] or "")
            self.assertNotIn(FAKE_KEY, json.dumps(public))


class TestClassificazione(unittest.TestCase):
    def setUp(self):
        self.by_id = catalog_by_id()

    def classify(self, source_id, **kwargs):
        kwargs.setdefault("key_configured", True)
        return classify_response(self.by_id[source_id], **kwargs)

    def test_ok_e_lento(self):
        ok = self.classify("virustotal", status=200, body=b'{"data":{}}',
                           latency_ms=120, slow_threshold_ms=3000)
        self.assertEqual(ok.state, STATE_OK)
        self.assertIn("accetta VIRUSTOTAL_API_KEY", ok.detail_it)
        slow = self.classify("virustotal", status=200, body=b"{}",
                             latency_ms=3900, slow_threshold_ms=3000)
        self.assertEqual(slow.state, STATE_DEGRADED)
        self.assertIn("lentamente", slow.detail_it)

    def test_auth_rate_crediti(self):
        self.assertEqual(
            self.classify("virustotal", status=401, body=b"{}").state,
            STATE_AUTH)
        rate = self.classify("virustotal", status=429, body=b"{}",
                             headers={"Retry-After": "120"})
        self.assertEqual(rate.state, STATE_RATE_LIMIT)
        self.assertEqual(rate.retry_after_seconds, 120)
        self.assertIn("120 secondi", rate.detail_it)
        credits = self.classify(
            "openrouter", status=402,
            body=b'{"error":"insufficient credits"}')
        self.assertEqual(credits.state, STATE_AUTH)
        self.assertIn("Non e' una chiave mancante", credits.detail_it)

    def test_200_con_errore_nel_corpo(self):
        quota = self.classify(
            "hackertarget", status=200, key_configured=None,
            body=b"API count exceeded - Increase Quota with Membership")
        self.assertEqual(quota.state, STATE_RATE_LIMIT)
        bad_key = self.classify(
            "etherscan", status=200,
            body=b'{"status":"0","message":"Invalid API Key"}')
        self.assertEqual(bad_key.state, STATE_AUTH)
        challenge = self.classify(
            "duckduckgo", status=200, key_configured=None,
            body=b"<html>Please complete the captcha</html>")
        self.assertEqual(challenge.state, STATE_BLOCKED)

    def test_degraded_vari(self):
        for status in (400, 404, 500, 503, 504):
            result = self.classify("gleif", status=status, body=b"{}",
                                   key_configured=None)
            self.assertEqual(result.state, STATE_DEGRADED, status)
            self.assertTrue(result.remedy_it)
        empty = self.classify("gleif", status=200, body=b"",
                              key_configured=None)
        self.assertEqual(empty.state, STATE_DEGRADED)
        not_json = self.classify("gleif", status=200, body=b"<html>x",
                                 key_configured=None)
        self.assertEqual(not_json.state, STATE_DEGRADED)
        self.assertIn("non in JSON", not_json.detail_it)

    def test_rete_timeout_e_blocco(self):
        timeout = self.classify("crtsh", status=0, key_configured=None,
                                error="TimeoutError: timed out")
        self.assertEqual(timeout.state, STATE_DEGRADED)
        self.assertIn("timeout", timeout.detail_it)
        blocked = self.classify(
            "crtsh", status=0, key_configured=None,
            error="security: destinazione non consentita: 198.18.0.1 CGNAT")
        self.assertEqual(blocked.state, STATE_BLOCKED)
        self.assertIn("CGNAT", blocked.remedy_it)
        refused = self.classify("gleif", status=0, key_configured=None,
                                error="ConnectionRefusedError: [Errno 111]")
        self.assertEqual(refused.state, STATE_BLOCKED)

    def test_free_403_bloccata_optional_403_non_configurata(self):
        free = self.classify("duckduckgo", status=403, body=b"no",
                             key_configured=None)
        self.assertEqual(free.state, STATE_BLOCKED)
        optional = self.classify("urlscan", status=403, body=b"no",
                                 key_configured=False)
        self.assertEqual(optional.state, STATE_NOT_CONFIGURED)

    def test_404_atteso_ok(self):
        result = self.classify("greynoise", status=404, body=b"{}",
                               key_configured=False)
        self.assertEqual(result.state, STATE_OK)

    def test_messaggi_italiani_senza_corpo_grezzo(self):
        secret_body = f'{{"error":"invalid api key {FAKE_KEY}"}}'.encode()
        result = self.classify("virustotal", status=200, body=secret_body)
        self.assertNotIn(FAKE_KEY, result.detail_it)
        self.assertNotIn(FAKE_KEY, json.dumps(result.to_dict()))


class TestRunLiveDoctor(unittest.TestCase):
    def setUp(self):
        clear_default_cache()

    def test_non_configurata_nessuna_chiamata(self):
        fake = FakeHttp()
        report = run(fake, source_ids=["virustotal", "gleif"])
        by_id = report.by_id()
        self.assertEqual(by_id["virustotal"].state, STATE_NOT_CONFIGURED)
        self.assertIn("VIRUSTOTAL_API_KEY non impostata",
                      by_id["virustotal"].detail_it)
        self.assertEqual(by_id["gleif"].state, STATE_OK)
        self.assertEqual(len(fake.calls), 1)  # solo gleif
        self.assertIn("api.gleif.org", fake.calls[0][1])

    def test_escluse_nessuna_chiamata_e_non_mancanti(self):
        fake = FakeHttp()
        keys = {name: FAKE_KEY for name, _d, _u in CONFIG_KEYS}
        report = run(fake, keys=keys, source_ids=[
            "censys", "securitytrails", "opencorporates", "instagram"])
        self.assertEqual(fake.calls, [])
        for item in report.results:
            self.assertEqual(item.state, STATE_EXCLUDED)
            self.assertIn("non", item.detail_it)
        self.assertEqual(report.exit_code(), 0)
        self.assertEqual(report.summary()[STATE_EXCLUDED], 4)
        self.assertEqual(report.summary()[STATE_NOT_CONFIGURED], 0)

    def test_include_paid_sonda_solo_con_chiave(self):
        fake = FakeHttp()
        report = run(fake, keys={"CENSYS_API_TOKEN": FAKE_KEY},
                     source_ids=["censys"], include_paid=True)
        self.assertEqual(report.results[0].state, STATE_OK)
        self.assertEqual(len(fake.calls), 1)
        fake2 = FakeHttp()
        report2 = run(fake2, keys={}, source_ids=["censys"],
                      include_paid=True)
        self.assertEqual(report2.results[0].state, STATE_EXCLUDED)
        self.assertEqual(fake2.calls, [])

    def test_chiave_in_header_query_basic_mai_in_output(self):
        fake = FakeHttp()
        keys = {
            "VIRUSTOTAL_API_KEY": FAKE_KEY,
            "ETHERSCAN_API_KEY": FAKE_KEY,
            "COMPANIES_HOUSE_KEY": FAKE_KEY,
        }
        report = run(fake, keys=keys, source_ids=[
            "virustotal", "etherscan", "companies_house"])
        self.assertTrue(all(r.state == STATE_OK for r in report.results))
        # La chiave viaggia nella richiesta (header/query/basic)...
        sent = json.dumps([(m, u, h) for m, u, h, _b in fake.calls])
        self.assertIn(FAKE_KEY, sent)
        # ...ma mai in risultati, JSON o stampa.
        out = io.StringIO()
        print_live_doctor_report(report, out=out)
        self.assertNotIn(FAKE_KEY, out.getvalue())
        self.assertNotIn(FAKE_KEY, json.dumps(report.to_dict()))
        self.assertNotIn(FAKE_KEY, repr(report.results))

    def test_optional_key_senza_chiave_sonda_comunque(self):
        fake = FakeHttp()
        report = run(fake, source_ids=["urlscan", "greynoise"])
        self.assertEqual(len(fake.calls), 2)
        for item in report.results:
            self.assertEqual(item.state, STATE_OK)
            self.assertIn("senza chiave", item.detail_it)
        for _m, _u, headers, _b in fake.calls:
            self.assertNotIn("API-Key", headers)
            self.assertNotIn("key", headers)

    def test_ai_solo_elenco_modelli_nessuna_generazione(self):
        fake = FakeHttp()
        keys = {name: FAKE_KEY for name in
                ("GOOGLE_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY")}
        report = run(fake, keys=keys,
                     source_ids=["gemini", "groq", "openrouter"])
        self.assertTrue(all(r.state == STATE_OK for r in report.results))
        for method, url, _h, body in fake.calls:
            self.assertEqual(method, "GET")
            self.assertIsNone(body)
            self.assertNotIn("generateContent", url)
            self.assertNotIn("chat/completions", url)

    def test_post_sola_lettura_payload_esempio(self):
        fake = FakeHttp()
        keys = {"ABUSECH_API_KEY": FAKE_KEY, "INTELX_API_KEY": FAKE_KEY,
                "OPENSANCTIONS_API_KEY": FAKE_KEY}
        report = run(fake, keys=keys, source_ids=[
            "abusech", "intelx", "opensanctions", "icij"])
        self.assertTrue(all(r.state == STATE_OK for r in report.results))
        for method, _url, _h, body in fake.calls:
            self.assertEqual(method, "POST")
            self.assertIn(b"example", body.lower())

    def test_urlscan_mai_avvia_scansione(self):
        fake = FakeHttp()
        run(fake, keys={"URLSCAN_API_KEY": FAKE_KEY},
            source_ids=["urlscan"])
        method, url, _h, _b = fake.calls[0]
        self.assertEqual(method, "GET")
        self.assertIn("/api/v1/search/", url)
        self.assertNotIn("/api/v1/scan/", url)

    def test_fonte_sconosciuta_errore_italiano(self):
        with self.assertRaises(ValueError) as ctx:
            run(FakeHttp(), source_ids=["fonte-inventata"])
        self.assertIn("fonti sconosciute", str(ctx.exception))

    def test_concorrenza_prudente_e_clamp(self):
        fake = FakeHttp(delay=0.05)
        report = run(fake, source_ids=[
            "gleif", "rdap", "doh", "wayback", "ripestat", "mempool",
            "github", "commoncrawl"], workers=99)
        self.assertEqual(report.workers, 4)
        self.assertLessEqual(fake.max_active, 4)
        self.assertGreater(fake.max_active, 1)
        self.assertTrue(all(r.state == STATE_OK for r in report.results))
        # Ordine del catalogo/selezione conservato.
        self.assertEqual(
            [r.source_id for r in report.results],
            ["gleif", "rdap", "doh", "wayback", "ripestat", "mempool",
             "github", "commoncrawl"])

    def test_eccezione_client_senza_testo_grezzo(self):
        class Boom:
            def get(self, url, headers=None, params=None):
                raise ValueError(f"Invalid header value {FAKE_KEY}")

            def post(self, url, data=None, headers=None, **kw):
                raise ValueError(f"Invalid header value {FAKE_KEY}")

        report = run(Boom(), keys={"VIRUSTOTAL_API_KEY": FAKE_KEY},
                     source_ids=["virustotal"])
        self.assertEqual(report.results[0].state, STATE_BLOCKED)
        self.assertNotIn(FAKE_KEY, json.dumps(report.to_dict()))

    def test_exit_code(self):
        fake = FakeHttp(default_status=503, default_body=b"{}")
        report = run(fake, source_ids=["gleif"])
        self.assertEqual(report.results[0].state, STATE_DEGRADED)
        self.assertEqual(report.exit_code(), 0)  # degraded = avviso
        fake_blocked = FakeHttp(default_status=403, default_body=b"no")
        report_blocked = run(fake_blocked, source_ids=["duckduckgo"])
        self.assertEqual(report_blocked.results[0].state, STATE_BLOCKED)
        self.assertEqual(report_blocked.exit_code(), 1)
        self.assertEqual(report_blocked.exit_code(strict=True), 1)
        mixed = run(
            FakeHttp(routes={
                "https://html.duckduckgo.com": (403, b"no", {}),
            }),
            source_ids=["duckduckgo", "gleif"])
        self.assertEqual(mixed.exit_code(), 0)  # una ok: si procede
        self.assertEqual(mixed.exit_code(strict=True), 1)


class TestCacheTtl(unittest.TestCase):
    def setUp(self):
        clear_default_cache()
        self.now = [1_000_000.0]

    def test_cache_memoria_ttl_e_refresh(self):
        fake = FakeHttp()
        kwargs = dict(source_ids=["gleif"], use_cache=True,
                      now_fn=lambda: self.now[0])
        first = run_live_doctor(http=fake, key_provider={}, **kwargs)
        second = run_live_doctor(http=fake, key_provider={}, **kwargs)
        self.assertEqual(len(fake.calls), 1)
        self.assertFalse(first.results[0].cached)
        self.assertTrue(second.results[0].cached)
        refreshed = run_live_doctor(http=fake, key_provider={},
                                    refresh=True, **kwargs)
        self.assertEqual(len(fake.calls), 2)
        self.assertFalse(refreshed.results[0].cached)
        self.now[0] += 10_000  # oltre il TTL ok (900 s)
        run_live_doctor(http=fake, key_provider={}, **kwargs)
        self.assertEqual(len(fake.calls), 3)

    def test_cache_rate_limit_rispetta_retry_after(self):
        fake = FakeHttp(default_status=429, default_body=b"{}")
        # Retry-After assente: TTL rate-limit di default 300 s.
        kwargs = dict(source_ids=["gleif"], use_cache=True,
                      now_fn=lambda: self.now[0])
        run_live_doctor(http=fake, key_provider={}, **kwargs)
        self.now[0] += 100
        cached = run_live_doctor(http=fake, key_provider={}, **kwargs)
        self.assertTrue(cached.results[0].cached)
        self.assertEqual(len(fake.calls), 1)
        self.now[0] += 250
        run_live_doctor(http=fake, key_provider={}, **kwargs)
        self.assertEqual(len(fake.calls), 2)

    def test_cache_file_senza_chiavi(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "doctor-live.json"
            fake = FakeHttp()
            kwargs = dict(source_ids=["virustotal"], use_cache=True,
                          cache_path=path, now_fn=lambda: self.now[0])
            run_live_doctor(http=fake,
                            key_provider={"VIRUSTOTAL_API_KEY": FAKE_KEY},
                            **kwargs)
            self.assertTrue(path.exists())
            self.assertNotIn(FAKE_KEY, path.read_text(encoding="utf-8"))
            # Nuova istanza cache da file: nessuna nuova chiamata.
            again = run_live_doctor(
                http=fake, key_provider={"VIRUSTOTAL_API_KEY": FAKE_KEY},
                **kwargs)
            self.assertTrue(again.results[0].cached)
            self.assertEqual(len(fake.calls), 1)

    def test_cache_non_salva_non_configurate(self):
        cache = HealthCache(now_fn=lambda: self.now[0])
        fake = FakeHttp()
        run_live_doctor(http=fake, key_provider={},
                        source_ids=["virustotal"], cache=cache)
        self.assertEqual(cache._entries, {})


class TestStampaEAdapter(unittest.TestCase):
    def test_stampa_italiana_raggruppata(self):
        fake = FakeHttp(routes={
            "https://www.virustotal.com": (401, b"{}", {}),
        })
        report = run(fake, keys={"VIRUSTOTAL_API_KEY": FAKE_KEY},
                     source_ids=["virustotal", "gleif", "censys",
                                 "hunter"])
        out = io.StringIO()
        code = print_live_doctor_report(report, out=out)
        text = out.getvalue()
        self.assertEqual(code, 0)  # gleif ok
        self.assertIn("CONTROLLO LIVE DELLE FONTI", text)
        self.assertIn("CHIAVE/ACCESSO (1)", text)
        self.assertIn("ESCLUSA (non mancante) (1)", text)
        self.assertIn("NON CONFIGURATA (1)", text)
        self.assertIn("non mancanti", text)
        self.assertIn("Rimedio:", text)
        self.assertNotIn(FAKE_KEY, text)

    def test_adapter_clonato_timeout_breve_senza_retry(self):
        from osintr.doctor_live import _probe_http

        adapter = HttpClientAdapter(timeout=15, retries=2, delay=0.4,
                                    proxy="http://127.0.0.1:8080")
        probe = _probe_http(adapter, 4.0)
        self.assertIsNot(probe, adapter)
        self.assertEqual(probe.timeout, 4.0)
        self.assertEqual(probe.retries, 0)
        self.assertEqual(probe.proxy_url, "http://127.0.0.1:8080")
        fake = FakeHttp()
        self.assertIs(_probe_http(fake, 4.0), fake)

    def test_runtime_duck_typing(self):
        class Runtime:
            http = FakeHttp()

            @staticmethod
            def api_key(name):
                return FAKE_KEY if name == "VIRUSTOTAL_API_KEY" else None

        report = run_live_doctor(Runtime(), source_ids=["virustotal"],
                                 use_cache=False)
        self.assertEqual(report.results[0].state, STATE_OK)

    def test_tutti_gli_stati_nel_riepilogo(self):
        report = run(FakeHttp(), source_ids=["gleif"])
        summary = report.summary()
        for state in ALL_STATES:
            self.assertIn(state, summary)


if __name__ == "__main__":
    unittest.main()
