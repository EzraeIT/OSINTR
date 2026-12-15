"""Test per osintr.providers (stdlib unittest, nessun network)."""

from __future__ import annotations

import unittest

from osintr.providers import (
    APICostTracker,
    CacheManager,
    IntegrationTestEngine,
    ProviderDocumentation,
    ProviderDocumentationRegistry,
    ProviderFallbackEngine,
    RateLimitManager,
    RetryManager,
    TimeoutManager,
    check_api_compatibility,
    normalize_api_response,
)


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class TestRateLimit(unittest.TestCase):
    def test_acquire_and_refill(self):
        clock = FakeClock()
        mgr = RateLimitManager(rate_per_second=1.0, burst=2, _clock=clock)
        self.assertTrue(mgr.try_acquire())
        self.assertTrue(mgr.try_acquire())
        self.assertFalse(mgr.try_acquire())
        self.assertGreater(mgr.wait_seconds(), 0)
        clock.now = 2.0
        self.assertTrue(mgr.try_acquire())

    def test_invalid_params(self):
        with self.assertRaises(ValueError):
            RateLimitManager(rate_per_second=0, burst=1)
        with self.assertRaises(ValueError):
            RateLimitManager(rate_per_second=1, burst=0)
        clock = FakeClock()
        mgr = RateLimitManager(rate_per_second=1, burst=1, _clock=clock)
        with self.assertRaises(ValueError):
            mgr.try_acquire(0)


class TestRetry(unittest.TestCase):
    def test_delay_schedule(self):
        mgr = RetryManager(max_attempts=3, base_delay_seconds=2.0,
                           max_delay_seconds=10.0)
        self.assertEqual(mgr.delay_for(1), 0.0)
        self.assertEqual(mgr.delay_for(2), 2.0)
        self.assertEqual(mgr.delay_for(3), 4.0)
        with self.assertRaises(ValueError):
            mgr.delay_for(0)

    def test_should_retry_status(self):
        mgr = RetryManager(max_attempts=3)
        self.assertTrue(mgr.should_retry(1, status=503))
        self.assertFalse(mgr.should_retry(1, status=404))
        self.assertFalse(mgr.should_retry(3, status=503))

    def test_execute_retries_then_succeeds(self):
        calls = {"n": 0}

        def flaky():
            calls["n"] += 1
            if calls["n"] < 3:
                err = RuntimeError("boom")
                err.status = 503  # type: ignore[attr-defined]
                raise err
            return "ok"

        self.assertEqual(RetryManager(max_attempts=3).execute(flaky, sleep=lambda _: None), "ok")
        self.assertEqual(calls["n"], 3)

    def test_execute_gives_up(self):
        def always_fail():
            err = RuntimeError("boom")
            err.status = 503  # type: ignore[attr-defined]
            raise err

        with self.assertRaises(RuntimeError):
            RetryManager(max_attempts=2).execute(always_fail, sleep=lambda _: None)

    def test_invalid_manager(self):
        with self.assertRaises(ValueError):
            RetryManager(max_attempts=0)
        with self.assertRaises(ValueError):
            RetryManager(max_delay_seconds=0.5, base_delay_seconds=1.0)
        with self.assertRaises(ValueError):
            RetryManager().execute("not-callable")  # type: ignore[arg-type]


class TestTimeoutCache(unittest.TestCase):
    def test_timeout_defaults_and_provider(self):
        mgr = TimeoutManager(default_seconds=10, max_seconds=60)
        self.assertEqual(mgr.effective_timeout(), 10)
        self.assertEqual(mgr.effective_timeout("sconosciuto"), 10)
        mgr.set_provider_timeout("slow", 45)
        self.assertEqual(mgr.effective_timeout("slow"), 45)
        with self.assertRaises(ValueError):
            mgr.set_provider_timeout("slow", 999)
        with self.assertRaises(ValueError):
            mgr.set_provider_timeout("", 5)

    def test_cache_set_get_ttl(self):
        clock = FakeClock()
        cache = CacheManager(default_ttl_seconds=10, clock=clock)
        cache.set("k", "v")
        self.assertEqual(cache.get("k"), "v")
        clock.now = 11.0
        self.assertIsNone(cache.get("k"))
        self.assertEqual(cache.stats()["misses"], 1)
        self.assertEqual(cache.stats()["hits"], 1)

    def test_cache_invalidate_and_invalid(self):
        cache = CacheManager()
        cache.set("k", 1)
        self.assertTrue(cache.invalidate("k"))
        self.assertFalse(cache.invalidate("k"))
        self.assertIsNone(cache.get("k"))
        with self.assertRaises(ValueError):
            cache.set("", 1)
        with self.assertRaises(ValueError):
            cache.set("k", 1, ttl_seconds=0)


class TestFallback(unittest.TestCase):
    def test_fallback_after_failure(self):
        engine = ProviderFallbackEngine(["a", "b", "c"])
        self.assertEqual(engine.current(), "a")
        self.assertEqual(engine.record_failure("a"), "b")
        self.assertEqual(engine.next_provider("b"), "c")
        self.assertEqual(engine.next_provider("c"), "a")

    def test_success_resets_failures(self):
        engine = ProviderFallbackEngine(["a", "b"], max_failures_before_fallback=2)
        engine.record_failure("a")
        self.assertEqual(engine.current(), "a")
        engine.record_success("a")
        engine.record_failure("a")
        self.assertEqual(engine.current(), "a")

    def test_invalid_fallback(self):
        with self.assertRaises(ValueError):
            ProviderFallbackEngine([])
        with self.assertRaises(ValueError):
            ProviderFallbackEngine(["a", "a"])
        engine = ProviderFallbackEngine(["a"])
        with self.assertRaises(ValueError):
            engine.record_failure("sconosciuto")
        with self.assertRaises(ValueError):
            engine.next_provider("sconosciuto")


class TestNormalizeCostCompatibility(unittest.TestCase):
    def test_normalize_ok_and_error(self):
        ok = normalize_api_response({"data": {"x": 1}}, provider="p1")
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["status"], 200)
        self.assertEqual(ok["data"], {"x": 1})
        err = normalize_api_response({"status": 404, "error": "nope"})
        self.assertFalse(err["ok"])
        self.assertEqual(err["error"], "nope")

    def test_normalize_invalid(self):
        with self.assertRaises(ValueError):
            normalize_api_response("nope")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            normalize_api_response({"status": 999})
        with self.assertRaises(ValueError):
            normalize_api_response({"status": "abc"})

    def test_cost_tracker_budget(self):
        tracker = APICostTracker(budget=1.0)
        tracker.record_call("a", 0.4)
        tracker.record_call("a", 0.4)
        tracker.record_call("b", 0.3)
        self.assertEqual(tracker.total_cost(), 1.1)
        self.assertTrue(tracker.budget_exceeded())
        self.assertEqual(tracker.total_calls("a"), 2)
        with self.assertRaises(ValueError):
            tracker.record_call("a", -1)
        with self.assertRaises(ValueError):
            tracker.record_call("", 1)

    def test_compatibility(self):
        spec = {"name": "p", "capabilities": ["search", "lookup"]}
        result = check_api_compatibility(spec, ["search"])
        self.assertTrue(result["compatible"])
        result = check_api_compatibility(spec, ["search", "write"])
        self.assertFalse(result["compatible"])
        self.assertEqual(result["missing"], ["write"])
        with self.assertRaises(ValueError):
            check_api_compatibility({"capabilities": "search"}, ["search"])
        with self.assertRaises(ValueError):
            check_api_compatibility([], ["search"])  # type: ignore[arg-type]


class TestIntegrationDocs(unittest.TestCase):
    def test_mock_suite(self):
        engine = IntegrationTestEngine()
        engine.register_mock("echo", lambda x: x * 2)
        engine.register_mock("boom", lambda: 1 / 0)
        suite = engine.run_suite([
            {"mock": "echo", "args": (21,), "expected": 42},
            {"mock": "echo", "args": (1,), "expected": 99},
            {"mock": "boom"},
        ])
        self.assertEqual(suite["total"], 3)
        self.assertEqual(suite["passed"], 1)
        self.assertEqual(suite["failed"], 2)

    def test_mock_unknown_and_invalid(self):
        engine = IntegrationTestEngine()
        with self.assertRaises(ValueError):
            engine.run_case("inesistente")
        with self.assertRaises(ValueError):
            engine.register_mock("x", "not-callable")  # type: ignore[arg-type]

    def test_documentation(self):
        doc = ProviderDocumentation(name="Acme", base_url="https://api.acme.test",
                                    auth="api_key", capabilities=["search"],
                                    notes="Test.")
        self.assertIn("# Acme", doc.to_markdown())
        registry = ProviderDocumentationRegistry()
        registry.add(doc)
        self.assertEqual(registry.list_names(), ["Acme"])
        self.assertIn("Acme", registry.to_json())
        with self.assertRaises(ValueError):
            registry.add(doc)
        with self.assertRaises(ValueError):
            registry.get("inesistente")
        with self.assertRaises(ValueError):
            ProviderDocumentation(name="X", base_url="https://x", auth="magica")


if __name__ == "__main__":
    unittest.main()
