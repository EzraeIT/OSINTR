"""Regressioni concorrenza/thread/cache/database (solo sintetici)."""

from __future__ import annotations

import math
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from osintr.analysis.concurrency import clamp_workers, map_ordered
from osintr.persistence.cases import CaseStore
from osintr.sources.cache import CachedHttpClient, HttpCache, cache_key
from osintr.sources.crtsh import CrtShSource
from osintr.sources.http_client import HttpResponse
from osintr.sources.infrastructure import InfrastructureSources
from osintr.use_cases.pivot import PivotConfig, PivotEngine


class _Inner:
    def __init__(self) -> None:
        self.calls = 0
        self.lock = threading.Lock()

    def request(self, url, method="GET", headers=None, data=None):
        with self.lock:
            self.calls += 1
        time.sleep(0.05)
        lang = (headers or {}).get("Accept-Language", "")
        return HttpResponse(
            url=url, status=200, headers={}, body=f"ok:{lang}".encode()
        )


class ConcurrencyCacheDbTests(unittest.TestCase):
    def test_clamp_workers_non_finite_and_bool(self) -> None:
        self.assertEqual(clamp_workers(math.inf), 4)
        self.assertEqual(clamp_workers(math.nan), 4)
        self.assertEqual(clamp_workers(True), 4)  # type: ignore[arg-type]
        self.assertEqual(clamp_workers(2.9), 2)

    def test_map_ordered_cancels_pending_after_error(self) -> None:
        started: list[int] = []

        def work(value: int) -> int:
            started.append(value)
            if value == 0:
                raise ValueError("sintetico")
            time.sleep(0.2)
            return value

        with self.assertRaises(ValueError):
            map_ordered(work, list(range(8)), workers=2)
        time.sleep(0.25)
        self.assertLess(len(started), 8)

    def test_cache_singleflight_and_variant_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp) / "c.db")
            inner = _Inner()
            client = CachedHttpClient(inner=inner, cache=cache)
            results: list[bytes] = []

            def fetch() -> None:
                results.append(
                    client.get(
                        "https://api.example.invalid/x",
                        headers={"Accept-Language": "it"},
                    ).body
                )

            threads = [threading.Thread(target=fetch) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(5)
            self.assertEqual(inner.calls, 1)
            self.assertEqual(set(results), {b"ok:it"})
            other = client.get(
                "https://api.example.invalid/x",
                headers={"Accept-Language": "en"},
            )
            self.assertEqual(other.body, b"ok:en")
            self.assertEqual(inner.calls, 2)
            self.assertNotEqual(
                cache_key("GET", "https://api.example.invalid/x",
                          {"Accept-Language": "it"}),
                cache_key("GET", "https://api.example.invalid/x",
                          {"Accept-Language": "en"}),
            )
            cache.close()
            cache.close()  # idempotente

    def test_cache_malformed_row_and_userinfo_not_stored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "c.db"
            cache = HttpCache(path)
            url = "https://api.example.invalid/y"
            self.assertTrue(cache.put(
                "GET", url,
                HttpResponse(url=url, status=200, headers={}, body=b"ok"),
            ))
            conn = sqlite3.connect(str(path))
            conn.execute(
                "UPDATE http_cache SET headers='[1]', stored_at='nan'"
            )
            conn.commit()
            conn.close()
            self.assertIsNone(cache.get("GET", url))
            self.assertEqual(cache.count(), 0)
            secret_url = "https://utente:segreto-sintetico@api.example.invalid/z"
            self.assertFalse(cache.put(
                "GET", secret_url,
                HttpResponse(url=secret_url, status=200, headers={}, body=b"ok"),
            ))
            cache.close()

    def test_case_store_concurrent_same_case_and_notes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = CaseStore(Path(tmp) / "cases.db")
            errors: list[BaseException] = []

            def write(index: int) -> None:
                try:
                    store.record_event(
                        "CASO-SINT-38", "scansione",
                        target=f"target-{index}.example.invalid",
                        target_type="domain", summary="sintetico",
                    )
                    store.add_note("CASO-SINT-38", f"nota sintetica {index}")
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=write, args=(i,)) for i in range(12)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
            self.assertEqual(errors, [])
            case = store.show_case("CASO-SINT-38")
            self.assertIsNotNone(case)
            assert case is not None
            self.assertEqual(len(case["events"]), 12)
            self.assertEqual(len(case["note_utente"]), 12)
            self.assertEqual(len(case["targets"]), 12)

    def test_tls_singleflight_same_domain(self) -> None:
        calls = 0
        lock = threading.Lock()

        def probe(domain, timeout):
            nonlocal calls
            with lock:
                calls += 1
            time.sleep(0.05)
            return {"domain": domain, "certificate": {"issuer": "Sintetico"}}

        infra = InfrastructureSources(http=_Inner(), tls_probe=probe)
        threads = [
            threading.Thread(target=infra.tls, args=("example.invalid",))
            for _ in range(6)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        self.assertEqual(calls, 1)

    def test_crtsh_cache_copy_not_shared(self) -> None:
        class Http:
            def get(self, url, headers=None, params=None):
                return HttpResponse(
                    url=url, status=200, headers={},
                    body=b'[{"name_value":"www.example.invalid"}]',
                )

            def request(self, url, method="GET", headers=None, data=None):
                return self.get(url, headers=headers)

        source = CrtShSource(Http(), )
        source.config.min_interval_seconds = 0
        first = source.subdomains("example.invalid")
        first.data["subdomains"].append("mutato.example.invalid")
        second = source.subdomains("example.invalid")
        self.assertNotIn("mutato.example.invalid", second.data["subdomains"])

    def test_pivot_batch_budget_deadline(self) -> None:
        def scanner(value, entity_type):
            time.sleep(2)
            return {"verdict": {"verdict": "PULITO", "score": 0}}

        engine = PivotEngine(
            scanner=scanner,
            config=PivotConfig(
                workers=2, max_targets=4, budget_seconds=0.2,
                seed_timeout=0, target_timeout=0,
            ),
        )
        started = time.monotonic()
        result = engine.run(["a.example.invalid", "b.example.invalid"])
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertEqual(len(result["nodes"]), 2)
        # 0.18.39: timeout di budget = nodo partial con verdetto
        # provvisorio DA VERIFICARE, non piu' error senza report.
        self.assertTrue(all(n["status"] == "partial" for n in result["nodes"]))
        self.assertTrue(all(
            n["verdict"]["verdict"] == "DA VERIFICARE"
            and n["verdict"].get("provisional")
            for n in result["nodes"]
        ))


if __name__ == "__main__":
    unittest.main()
