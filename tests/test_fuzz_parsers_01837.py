"""Fuzz/property deterministico su parser e input malformati (0.18.37).

Solo fixture sintetiche. Le mutazioni sono generate con seed fisso:
stesso input a ogni run, niente rete, niente dipendenze nuove.
Proprieta' verificate: nessun crash inatteso (solo errori di dominio
dichiarati), score verdetto sempre in [0, 100], normalizzazioni
idempotenti, nesting ostile e CSV enormi gestiti senza eccezioni
interne (csv.Error/RecursionError) che trapelano.
"""
import json
import random
import unittest

from osintr.analysis import content, entities
from osintr.analysis.ai_insights import parse_ai_json
from osintr.analysis.correlation import _host
from osintr.analysis.crypto_dataset import (
    CSV_FIELDS as CRYPTO_FIELDS,
    CryptoDatasetError,
    parse_csv as parse_crypto_csv,
)
from osintr.analysis.forge import _parse_csv, parse_subtitles
from osintr.analysis.graph_model import redact_obj
from osintr.analysis.outcomes import source_outcomes
from osintr.analysis.risk_datasets import (
    CSV_FIELDS as RISK_FIELDS,
    RiskDatasetError,
    parse_csv as parse_risk_csv,
)
from osintr.analysis.verdict import compute_verdict
from osintr.domain.targets import normalize_target
from osintr.geospatial.coordinates import parse_coordinate
from osintr.geospatial.formats import parse_geo_csv
from osintr.geospatial.geojson import validate_geojson
from osintr.media.exif_local import extract_exif_from_bytes
from osintr.media.pdf_metadata import extract_pdf_metadata_from_bytes
from osintr.threatintel.ioc import normalize_ioc, validate_wallet_indicator
from osintr.timeline.engine import normalize_timestamp

SEEDS = [
    "", " ", "example.invalid", "https://sub.example.invalid/path?q=1#x",
    "user@example.invalid", "+39 000 0000000", "2024-02-29T23:59:59Z",
    "41.9, 12.5", "v=spf1 -all", '{"a": [1, 2]}', "a,b\n1,2",
    "<html><title>X</title></html>", "User-agent: *\nDisallow: /x",
    "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "0x" + "ab" * 20,
    "\x00\x01", "NaN", "1e999", "https://[::1", "[::1",
]
CHARS = list("abcXYZ0129 .,_-/@:;?=&#%+()[]{}<>\"'\\\n\t\x00|~^`$*!")


def mutate(rng, text):
    chars = list(text)
    for _ in range(rng.randint(1, 8)):
        if not chars:
            chars = list(rng.choice(SEEDS))
            continue
        i = rng.randrange(len(chars))
        op = rng.random()
        if op < 0.4:
            chars[i] = rng.choice(CHARS)
        elif op < 0.6:
            chars.insert(i, rng.choice(CHARS))
        elif op < 0.8:
            del chars[i]
        else:
            j = rng.randrange(len(chars))
            chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def rand_obj(rng, depth=0):
    r = rng.random()
    if depth > 3 or r < 0.35:
        return rng.choice(
            [None, True, False, 0, -1, 3.14, float("nan"), float("inf"), "",
             mutate(rng, rng.choice(SEEDS)), [], {}]
        )
    if r < 0.65:
        return [rand_obj(rng, depth + 1) for _ in range(rng.randint(0, 5))]
    return {
        mutate(rng, rng.choice(["type", "name", "value", "date", "a"])):
        rand_obj(rng, depth + 1)
        for _ in range(rng.randint(0, 5))
    }


class FuzzParsersTest(unittest.TestCase):
    def test_text_parsers_never_crash_unexpectedly(self):
        rng = random.Random(1837)
        parsers = [
            content.extract_emails_clean, content.extract_social_media_links,
            content.extract_crypto_addresses, content.extract_company_ids,
            content.extract_phone_numbers, content.parse_robots,
            entities.extract_entities, normalize_target, validate_wallet_indicator,
            parse_coordinate, parse_subtitles, parse_ai_json,
            lambda s: normalize_ioc(s),
        ]
        for parser in parsers:
            for _ in range(600):
                text = mutate(rng, rng.choice(SEEDS))
                try:
                    out = parser(text)
                except (ValueError, TypeError, KeyError, OverflowError):
                    continue
                if isinstance(out, (dict, list)):
                    json.dumps(out, default=str)

    def test_binary_parsers_never_crash_unexpectedly(self):
        rng = random.Random(1838)
        for parser in (extract_exif_from_bytes, extract_pdf_metadata_from_bytes):
            for _ in range(400):
                data = mutate(rng, rng.choice(SEEDS)).encode("utf-8", "ignore")
                data += bytes(rng.randrange(256) for _ in range(rng.randint(0, 60)))
                try:
                    parser(data)
                except (ValueError, TypeError, KeyError, OverflowError):
                    pass

    def test_geojson_malformed_objects(self):
        rng = random.Random(1839)
        for _ in range(800):
            try:
                validate_geojson(rand_obj(rng))
            except (ValueError, TypeError, KeyError, OverflowError):
                pass

    def test_verdict_score_always_bounded(self):
        rng = random.Random(1840)
        for _ in range(800):
            findings = [
                {
                    "code": rng.choice(["A", "B", "EMAIL_DISPOSABLE"]),
                    "points": rng.choice(
                        [0, 5, -5, 100, 999, None, "x", float("nan")]
                    ),
                    "confidence": rng.choice([0, 0.5, 1, 2, None]),
                    "source": "sintetica",
                }
                for _ in range(rng.randint(0, 8))
            ]
            report = {
                "target": "example.invalid",
                "findings": findings,
                "sources": [{"name": "sintetica", "status": "ok"}],
                # errors scalare: regressione crash outcomes (fuzz 0.18.37)
                "errors": rng.choice([3.14, True, 7, "testo", None, []]),
            }
            verdict = compute_verdict(report)
            self.assertIsInstance(verdict["score"], (int, float))
            self.assertGreaterEqual(verdict["score"], 0)
            self.assertLessEqual(verdict["score"], 100)

    def test_source_outcomes_scalar_errors(self):
        for errors in (3.14, True, 7, "testo", {"a": 1}, None):
            out = source_outcomes({"errors": errors}, {"fonte": "error"})
            self.assertEqual(out["fonte"]["outcome"], "error")

    def test_host_invalid_ipv6(self):
        self.assertEqual(_host("https://[::1"), "")
        self.assertEqual(_host("[::1"), "")
        self.assertEqual(_host("https://www.example.invalid/x"), "example.invalid")

    def test_csv_huge_field_domain_errors(self):
        big = "x" * 200_000
        with self.assertRaises(CryptoDatasetError):
            parse_crypto_csv(",".join(CRYPTO_FIELDS) + "\n" + big + "," * 9)
        with self.assertRaises(RiskDatasetError):
            parse_risk_csv(",".join(RISK_FIELDS) + "\n" + big + "," * 9)
        with self.assertRaises(ValueError):
            parse_geo_csv("lat,lon\n" + big + ",1")
        columns, rows, warnings = _parse_csv("a,b\n" + big + ",y")
        self.assertEqual((columns, rows), ([], []))
        self.assertTrue(warnings)

    def test_deep_nesting_capped(self):
        deep = {}
        cur = deep
        for _ in range(5000):
            cur["a"] = {}
            cur = cur["a"]
        json.dumps(redact_obj(deep))
        parsed = parse_ai_json('{"a":' * 3000 + "1" + "}" * 3000)
        json.dumps(parsed)
        self.assertEqual(parse_ai_json({"a": "ok"}), {"a": "ok"})

    def test_ai_json_lone_surrogate_sanitized(self):
        parsed = parse_ai_json('{"a": "\\ud800x"}')
        parsed["a"].encode("utf-8")  # non deve sollevare

    def test_timestamp_malformed_bounded_errors(self):
        for value in (float("nan"), float("inf"), {"a": {"b": 1}}, "x" * 5000):
            with self.assertRaises(ValueError) as ctx:
                normalize_timestamp(value)
            self.assertLess(len(str(ctx.exception)), 200)

    def test_normalize_target_idempotent(self):
        rng = random.Random(1841)
        for _ in range(600):
            text = mutate(rng, rng.choice(SEEDS))
            once = normalize_target(text)
            self.assertEqual(normalize_target(once), once)


if __name__ == "__main__":
    unittest.main()
