"""Test hash favicon stile Shodan (osintr.infrastructure.favicon).

MurmurHash3 in Python puro, verificato contro i vettori noti della
libreria ``mmh3`` (controllo eseguito in sviluppo con mmh3 installato
in una cartella temporanea, non una dipendenza del progetto):
``mmh3.hash(b"") == 0``, ``mmh3.hash(b"foo") == -156908512``,
``mmh3.hash(base64.encodebytes(b"FAKE-FAVICON-BYTES-1234567890"))
== 238019054``, ``... (b"hello") == 1155597304``.
Solo stdlib, nessun network.
"""

from __future__ import annotations

import unittest

from osintr.infrastructure.favicon import (
    correlate_favicon_hashes,
    favicon_hash,
    favicon_hash_base64,
    murmurhash3_32,
)


class TestMurmurHash3(unittest.TestCase):
    def test_known_vector_foo(self):
        self.assertEqual(murmurhash3_32(b"foo"), -156908512)

    def test_known_vector_empty(self):
        with self.assertRaises(ValueError):
            murmurhash3_32(b"")

    def test_non_bytes_raises_italian(self):
        with self.assertRaises(ValueError):
            murmurhash3_32("foo")  # type: ignore[arg-type]

    def test_deterministic(self):
        data = bytes(range(256))
        self.assertEqual(murmurhash3_32(data), murmurhash3_32(data))

    def test_seed_changes_result(self):
        self.assertNotEqual(murmurhash3_32(b"foo", seed=0), murmurhash3_32(b"foo", seed=1))

    def test_tail_lengths_covered(self):
        # Lunghezze 1..8 coprono tutti i rami della coda (1-3 byte) e
        # un blocco intero: il risultato deve essere un int32 con segno.
        for length in range(1, 9):
            value = murmurhash3_32(b"x" * length)
            self.assertIsInstance(value, int)
            self.assertGreaterEqual(value, -(2**31))
            self.assertLess(value, 2**31)


class TestFaviconHash(unittest.TestCase):
    def test_known_shodan_hash(self):
        self.assertEqual(
            favicon_hash(b"FAKE-FAVICON-BYTES-1234567890"), 238019054
        )

    def test_known_shodan_hash_hello(self):
        self.assertEqual(favicon_hash(b"hello"), 1155597304)

    def test_base64_has_shodan_newlines(self):
        encoded = favicon_hash_base64(bytes(100))
        self.assertIn(b"\n", encoded)
        self.assertTrue(encoded.endswith(b"\n"))

    def test_empty_favicon_raises_italian(self):
        with self.assertRaises(ValueError) as ctx:
            favicon_hash(b"")
        self.assertIn("favicon assente", str(ctx.exception))

    def test_non_bytes_raises(self):
        with self.assertRaises(ValueError):
            favicon_hash("non-bytes")  # type: ignore[arg-type]

    def test_deterministic(self):
        data = b"\x89PNG\r\n\x1a\n" + bytes(range(64))
        self.assertEqual(favicon_hash(data), favicon_hash(data))

    def test_different_favicons_differ(self):
        self.assertNotEqual(favicon_hash(b"favicon-a"), favicon_hash(b"favicon-b"))

    def test_hash_is_signed_int32(self):
        for data in (b"a", b"abc", b"una favicon di prova piu' lunga"):
            value = favicon_hash(data)
            self.assertIsInstance(value, int)
            self.assertGreaterEqual(value, -(2**31))
            self.assertLess(value, 2**31)


class TestCorrelateFaviconHashes(unittest.TestCase):
    def test_shared_group(self):
        out = correlate_favicon_hashes(
            {
                "a.example": 12345,
                "b.example": 12345,
                "c.example": 999,
                "d.example": None,
            }
        )
        self.assertEqual(out["shared_groups"], {"12345": ["a.example", "b.example"]})
        self.assertEqual(out["shared_group_count"], 1)
        self.assertEqual(out["domains_without_favicon"], ["d.example"])
        self.assertIn("debole", out["note"])

    def test_no_shared_groups(self):
        out = correlate_favicon_hashes({"a.example": 1, "b.example": 2})
        self.assertEqual(out["shared_groups"], {})
        self.assertEqual(out["shared_group_count"], 0)

    def test_empty_map_raises_italian(self):
        with self.assertRaises(ValueError):
            correlate_favicon_hashes({})

    def test_invalid_hash_raises_italian(self):
        with self.assertRaises(ValueError) as ctx:
            correlate_favicon_hashes({"a.example": "non-un-numero"})
        self.assertIn("favicon_hash non valido", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
