"""Test per osintr.validation (email.py, phone.py, identifiers.py).
Solo stdlib, nessun network."""

from __future__ import annotations

import unittest

from osintr.validation import (
    analyze_email,
    analyze_number_type,
    carrier_metadata,
    email_risk_indicators,
    format_iban,
    identify_hash_algorithm,
    is_disposable_domain,
    is_valid_codice_fiscale,
    is_valid_iban,
    is_valid_partita_iva,
    is_valid_uuid,
    load_disposable_domains,
    lookup_carrier,
    normalize_e164,
    parse_phone_number,
    phone_metadata,
    validate_codice_fiscale,
    validate_email_format,
    validate_hash,
    validate_iban,
    validate_identifier,
    validate_partita_iva,
    validate_phone_format,
    validate_uuid,
)


class TestEmail(unittest.TestCase):
    def test_validate_email_format_valida(self):
        self.assertEqual(validate_email_format("  Mario.Rossi@Example.IT "),
                         "mario.rossi@example.it")

    def test_validate_email_format_non_valide(self):
        for bad in ("", "no-at", "a@b", "a@@b.com", "a b@c.com", "a@" * 40 + "c.com"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_email_format(bad)
        with self.assertRaises(ValueError):
            validate_email_format(123)  # type: ignore[arg-type]

    def test_is_disposable_domain(self):
        self.assertTrue(is_disposable_domain("mailinator.com"))
        self.assertTrue(is_disposable_domain("sub.mailinator.com"))
        self.assertTrue(is_disposable_domain("MAILINATOR.COM"))
        self.assertFalse(is_disposable_domain("gmail.com"))
        self.assertFalse(is_disposable_domain("mailinator.com.evil.it"))

    def test_load_disposable_domains(self):
        loaded = load_disposable_domains(
            ["# commento", "", "  Example.COM ", "spam.test", "spam.test"]
        )
        self.assertEqual(loaded, frozenset({"example.com", "spam.test"}))
        self.assertTrue(is_disposable_domain("spam.test", loaded))

    def test_load_disposable_domains_non_valide(self):
        with self.assertRaises(ValueError):
            load_disposable_domains("mailinator.com")  # singola stringa
        with self.assertRaises(ValueError):
            load_disposable_domains(["dominio con spazi"])
        with self.assertRaises(ValueError):
            load_disposable_domains([123])  # type: ignore[list-item]

    def test_analyze_email_basso_rischio(self):
        risk = analyze_email("mario.rossi@example.it")
        self.assertEqual(risk.score, 0)
        self.assertEqual(risk.level, "basso")
        self.assertFalse(risk.is_disposable)
        self.assertEqual(risk.indicators, ())

    def test_analyze_email_disposable(self):
        risk = analyze_email("utente@mailinator.com")
        self.assertTrue(risk.is_disposable)
        self.assertIn("dominio temporaneo noto", risk.indicators)
        self.assertEqual(risk.level, "medio")  # 50 punti

    def test_analyze_email_alto_rischio(self):
        risk = analyze_email("a123456789@tempmail.com")
        self.assertGreaterEqual(risk.score, 60)
        self.assertEqual(risk.level, "alto")
        self.assertIn("parte locale prevalentemente numerica", risk.indicators)

    def test_analyze_email_tld_sospetto_e_provider_gratuito(self):
        risk = analyze_email("mario@gmail.com")
        self.assertTrue(risk.is_free_provider)
        self.assertIn("provider di posta gratuito", risk.indicators)
        risk2 = analyze_email("utente@example.xyz")
        self.assertIn("tld sospetto (.xyz)", risk2.indicators)

    def test_analyze_email_non_valida(self):
        with self.assertRaises(ValueError):
            analyze_email("non-un-email")

    def test_email_risk_indicators_scorciatoia(self):
        self.assertEqual(email_risk_indicators("mario.rossi@example.it"), ())
        self.assertIn("dominio temporaneo noto",
                      email_risk_indicators("x@yopmail.com"))


class TestPhone(unittest.TestCase):
    def test_parse_e164_italia(self):
        parsed = parse_phone_number("+39 333 1234567")
        self.assertEqual(parsed.e164, "+393331234567")
        self.assertEqual(parsed.country_code, "39")
        self.assertEqual(parsed.country, "Italia")
        self.assertEqual(parsed.national_number, "3331234567")

    def test_parse_prefisso_00_e_nazionale_con_default(self):
        self.assertEqual(parse_phone_number("00393331234567").e164, "+393331234567")
        self.assertEqual(parse_phone_number("3331234567", "39").e164, "+393331234567")
        self.assertEqual(parse_phone_number("(333) 123-4567", "39").e164, "+393331234567")

    def test_parse_fisso_italiano_mantiene_zero(self):
        parsed = parse_phone_number("06 12345678", "39")
        self.assertEqual(parsed.e164, "+390612345678")

    def test_parse_stati_uniti(self):
        parsed = parse_phone_number("+1 415 555 0132")
        self.assertEqual(parsed.country, "Stati Uniti/Canada")
        self.assertEqual(parsed.national_number, "4155550132")

    def test_parse_non_validi(self):
        for raw, default in (("", None), ("abc", None), ("+999123456", None),
                             ("+39 123", None), ("3331234567", None),
                             ("3331234567", "99"), ("+39 333 12345678901234", None)):
            with self.assertRaises(ValueError, msg=repr(raw)):
                parse_phone_number(raw, default)
        with self.assertRaises(ValueError):
            parse_phone_number(123)  # type: ignore[arg-type]

    def test_normalize_e164_e_validate_format(self):
        self.assertEqual(normalize_e164("0034 600 123 456"), "+34600123456")
        self.assertTrue(validate_phone_format("+393331234567"))
        self.assertTrue(validate_phone_format("3331234567", "39"))
        self.assertFalse(validate_phone_format("non un numero"))
        self.assertFalse(validate_phone_format("+999123456"))

    def test_phone_metadata(self):
        meta = phone_metadata("+393331234567")
        self.assertEqual(meta.country_code, "39")
        self.assertEqual(meta.country, "Italia")
        self.assertEqual(meta.national_prefix, "3331")
        self.assertEqual(meta.length, 10)

    def test_analyze_number_type(self):
        self.assertEqual(analyze_number_type("+393331234567")["type"], "mobile")
        self.assertEqual(analyze_number_type(parse_phone_number("0612345678", "39"))["type"], "fisso")
        self.assertEqual(analyze_number_type("+34600123456")["type"], "mobile")
        self.assertEqual(analyze_number_type("+34911234567")["type"], "fisso")
        result = analyze_number_type("+491511234567")
        self.assertEqual(result["type"], "sconosciuto")

    def test_carrier_metadata_dichiara_limite(self):
        meta = carrier_metadata("+393331234567")
        self.assertIsNone(meta["carrier"])
        self.assertFalse(meta["determinable"])
        self.assertIn("portabilita", str(meta["note"]))

    def test_lookup_carrier_con_mappa_fornita(self):
        mapping = {"333": "Operatore Esempio", "33": "Altro Operatore"}
        self.assertEqual(lookup_carrier("+393331234567", mapping), "Operatore Esempio")
        self.assertIsNone(lookup_carrier("+393991234567", mapping))
        with self.assertRaises(ValueError):
            lookup_carrier("+393331234567", "non un dict")  # type: ignore[arg-type]


class TestIdentifiers(unittest.TestCase):
    def test_validate_iban_italiano_e_tedesco(self):
        self.assertEqual(validate_iban("it60 x054 2811 1010 0000 0123 456"),
                         "IT60X0542811101000000123456")
        self.assertEqual(validate_iban("DE89370400440532013000"),
                         "DE89370400440532013000")

    def test_validate_iban_non_validi(self):
        for bad in ("IT60X0542811101000000123457",  # checksum errato
                    "IT60X054281110100000012345",   # lunghezza errata
                    "US123456789",                  # paese senza IBAN
                    "XX60X0542811101000000123456",  # paese non in tabella
                    "non un iban"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_iban(bad)  # type: ignore[arg-type]

    def test_is_valid_iban_e_format(self):
        self.assertTrue(is_valid_iban("IT60X0542811101000000123456"))
        self.assertFalse(is_valid_iban("IT60X0542811101000000123457"))
        self.assertEqual(format_iban("IT60X0542811101000000123456"),
                         "IT60 X054 2811 1010 0000 0123 456")

    def test_validate_codice_fiscale_valido(self):
        self.assertEqual(validate_codice_fiscale("rssmra80a01h501u"),
                         "RSSMRA80A01H501U")
        self.assertTrue(is_valid_codice_fiscale("RSSMRA80A01H501U"))

    def test_validate_codice_fiscale_non_validi(self):
        for bad in ("RSSMRA80A01H501A",  # carattere di controllo errato
                    "RSSMRA80Z01H501U",  # mese non valido
                    "RSSMRA80A99H501U",  # giorno non valido
                    "RSSMRA80A01H501",   # troppo corto
                    "1234567890123456"):  # struttura errata
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_codice_fiscale(bad)
        self.assertFalse(is_valid_codice_fiscale("RSSMRA80A01H501A"))

    def test_validate_partita_iva(self):
        self.assertEqual(validate_partita_iva("12345678903"), "12345678903")
        self.assertEqual(validate_partita_iva("07643520567"), "07643520567")
        self.assertTrue(is_valid_partita_iva("12345678903"))

    def test_validate_partita_iva_non_valide(self):
        for bad in ("12345678904", "1234567890", "1234567890A", "123456789012"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_partita_iva(bad)
        self.assertFalse(is_valid_partita_iva("12345678904"))

    def test_validate_uuid(self):
        value = "123e4567-e89b-12d3-a456-426614174000"
        self.assertEqual(validate_uuid(value), value)
        self.assertEqual(validate_uuid(value.upper()), value)
        self.assertTrue(is_valid_uuid(value))
        self.assertFalse(is_valid_uuid("non-un-uuid"))
        with self.assertRaises(ValueError):
            validate_uuid("123e4567-e89b-12d3-a456")

    def test_validate_hash_e_identify(self):
        sha256_empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertEqual(validate_hash(sha256_empty), sha256_empty)
        self.assertEqual(identify_hash_algorithm(sha256_empty), "SHA-256")
        self.assertEqual(identify_hash_algorithm("d41d8cd98f00b204e9800998ecf8427e"), "MD5")
        self.assertEqual(identify_hash_algorithm("da39a3ee5e6b4b0d3255bfef95601890afd80709"), "SHA-1")
        with self.assertRaises(ValueError):
            validate_hash("abcd1234")  # lunghezza non nota
        with self.assertRaises(ValueError):
            validate_hash("zz" * 32)  # non esadecimale

    def test_validate_identifier_dispatcher(self):
        result = validate_identifier("IT60X0542811101000000123456", "iban")
        self.assertTrue(result.valid)
        self.assertEqual(result.normalized, "IT60X0542811101000000123456")
        bad = validate_identifier("IT60X0542811101000000123457", "iban")
        self.assertFalse(bad.valid)
        self.assertIn("checksum", bad.detail)
        hash_result = validate_identifier("d41d8cd98f00b204e9800998ecf8427e", "hash")
        self.assertTrue(hash_result.valid)
        self.assertIn("MD5", hash_result.detail)

    def test_validate_identifier_kind_sconosciuto(self):
        with self.assertRaises(ValueError):
            validate_identifier("123", "passaporto")


if __name__ == "__main__":
    unittest.main()
