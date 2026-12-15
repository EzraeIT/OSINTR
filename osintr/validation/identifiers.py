"""Validazione formale di identificatori strutturati (prevenzione frodi).

Questi moduli di validazione servono alla prevenzione delle frodi e
all'analisi tecnica di identificatori forniti dal chiamante: NON servono
a identificare o localizzare privati. La validazione è SOLO formale
(formato e checksum): un identificatore formalmente valido non prova che
esista, che appartenga a qualcuno o che sia autentico.

Modulo puro: solo libreria standard, nessuna rete, nessun filesystem.
Solleva ``ValueError`` su input non validi. Le funzioni ``is_*`` invece
restituiscono un booleano e non sollevano eccezioni.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

__all__ = [
    "IdentifierResult",
    "IBAN_COUNTRY_LENGTHS",
    "validate_iban",
    "is_valid_iban",
    "format_iban",
    "validate_codice_fiscale",
    "is_valid_codice_fiscale",
    "validate_partita_iva",
    "is_valid_partita_iva",
    "validate_uuid",
    "is_valid_uuid",
    "validate_hash",
    "identify_hash_algorithm",
    "validate_identifier",
]

# Lunghezze IBAN per i paesi principali (ISO 13616). Tabella minima.
IBAN_COUNTRY_LENGTHS: dict[str, int] = {
    "IT": 27,
    "DE": 22,
    "ES": 24,
    "FR": 27,
    "GB": 22,
    "NL": 18,
    "BE": 16,
    "AT": 20,
    "CH": 21,
    "PT": 25,
    "IE": 22,
    "GR": 27,
    "PL": 28,
    "LU": 20,
    "MT": 31,
    "CY": 28,
    "US": 0,  # gli Stati Uniti non usano l'IBAN
}

_CF_MONTHS = frozenset("ABCDEHLMPRST")
_CF_ODD: dict[str, int] = {
    "0": 1, "1": 0, "2": 5, "3": 7, "4": 9, "5": 13, "6": 15, "7": 17,
    "8": 19, "9": 21, "A": 1, "B": 0, "C": 5, "D": 7, "E": 9, "F": 13,
    "G": 15, "H": 17, "I": 19, "J": 21, "K": 2, "L": 4, "M": 18, "N": 20,
    "O": 11, "P": 3, "Q": 6, "R": 8, "S": 12, "T": 14, "U": 16, "V": 10,
    "W": 22, "X": 25, "Y": 24, "Z": 23,
}
_CF_RE = re.compile(r"^[A-Z]{6}[0-9]{2}[A-Z][0-9]{2}[A-Z][0-9]{3}[A-Z]$")
_PIVA_RE = re.compile(r"^[0-9]{11}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_HASH_LENGTHS = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}


@dataclass(frozen=True)
class IdentifierResult:
    kind: str
    value: str
    valid: bool
    normalized: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "value": self.value,
            "valid": self.valid,
            "normalized": self.normalized,
            "detail": self.detail,
        }


def _iban_mod97(iban: str) -> int:
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(int(char, 36)) if char.isalpha() else char for char in rearranged)
    return int(numeric) % 97


def validate_iban(iban: str) -> str:
    """Valida un IBAN (formato, lunghezza per paese e mod-97) e lo
    restituisce normalizzato (maiuscolo, senza spazi). Solleva ValueError
    se non valido. Nota: la validità formale non prova l'esistenza del conto."""
    if not isinstance(iban, str):
        raise ValueError("iban deve essere una stringa")
    value = re.sub(r"\s+", "", iban).upper()
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]+", value):
        raise ValueError(f"formato IBAN non valido: {iban!r}")
    country = value[:2]
    expected = IBAN_COUNTRY_LENGTHS.get(country)
    if expected is None:
        raise ValueError(f"paese IBAN non in tabella: {country}")
    if expected == 0:
        raise ValueError(f"il paese {country} non usa l'IBAN")
    if len(value) != expected:
        raise ValueError(f"lunghezza IBAN errata per {country}: attesi {expected} caratteri")
    if _iban_mod97(value) != 1:
        raise ValueError("checksum IBAN (mod-97) non valido")
    return value


def is_valid_iban(iban: str) -> bool:
    try:
        validate_iban(iban)
    except (ValueError, TypeError):
        return False
    return True


def format_iban(iban: str) -> str:
    """Restituisce l'IBAN validato in gruppi di 4 caratteri (formato stampa)."""
    value = validate_iban(iban)
    return " ".join(value[i : i + 4] for i in range(0, len(value), 4))


def _cf_check_char(first15: str) -> str:
    total = 0
    for index, char in enumerate(first15):
        if index % 2 == 0:  # posizione dispari (1-based): tabella dispari
            total += _CF_ODD[char]
        else:  # posizione pari: valore numerico o A=0..Z=25
            total += int(char) if char.isdigit() else ord(char) - 65
    return chr(65 + total % 26)


def validate_codice_fiscale(code: str) -> str:
    """Valida un codice fiscale italiano (struttura e carattere di controllo).

    Non gestisce l'omocodia (caratteri sostitutivi nelle posizioni
    numeriche): i codici omocodici vengono rifiutati con ValueError.
    La validità formale non prova l'identità del titolare.
    """
    if not isinstance(code, str):
        raise ValueError("codice fiscale deve essere una stringa")
    value = code.strip().upper()
    if not _CF_RE.match(value):
        raise ValueError(f"struttura codice fiscale non valida: {code!r}")
    if value[8] not in _CF_MONTHS:
        raise ValueError("mese di nascita non valido nel codice fiscale")
    day = int(value[9:11])
    if not 1 <= day <= 31 and not 41 <= day <= 71:
        raise ValueError("giorno di nascita non valido nel codice fiscale")
    if _cf_check_char(value[:15]) != value[15]:
        raise ValueError("carattere di controllo del codice fiscale non valido")
    return value


def is_valid_codice_fiscale(code: str) -> bool:
    try:
        validate_codice_fiscale(code)
    except (ValueError, TypeError):
        return False
    return True


def validate_partita_iva(number: str) -> str:
    """Valida una partita IVA italiana (11 cifre + checksum).

    Checksum: somma delle cifre in posizione dispari (1-based) e delle
    cifre in posizione pari raddoppiate (con somma delle cifre del
    doppio); il totale deve essere multiplo di 10.
    """
    if not isinstance(number, str):
        raise ValueError("partita IVA deve essere una stringa")
    value = number.strip()
    if not _PIVA_RE.match(value):
        raise ValueError(f"partita IVA deve avere 11 cifre: {number!r}")
    total = 0
    for index, char in enumerate(value[:10]):
        digit = int(char)
        if index % 2 == 1:  # posizione pari (1-based): raddoppia
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    if (total + int(value[10])) % 10 != 0:
        raise ValueError("checksum partita IVA non valido")
    return value


def is_valid_partita_iva(number: str) -> bool:
    try:
        validate_partita_iva(number)
    except (ValueError, TypeError):
        return False
    return True


def validate_uuid(value: str) -> str:
    """Valida un UUID (qualsiasi versione) e lo restituisce in minuscolo
    nella forma canonica con trattini."""
    if not isinstance(value, str):
        raise ValueError("uuid deve essere una stringa")
    try:
        parsed = uuid.UUID(value.strip())
    except (ValueError, AttributeError, TypeError):
        raise ValueError(f"UUID non valido: {value!r}") from None
    return str(parsed)


def is_valid_uuid(value: str) -> bool:
    try:
        validate_uuid(value)
    except (ValueError, TypeError):
        return False
    return True


def identify_hash_algorithm(value: str) -> str | None:
    """Individua il probabile algoritmo da un hash esadecimale in base
    alla lunghezza (32 MD5, 40 SHA-1, 64 SHA-256, 96 SHA-384, 128 SHA-512).

    La lunghezza suggerisce l'algoritmo ma non lo prova: hash diversi
    possono avere la stessa lunghezza.
    """
    if not isinstance(value, str):
        raise ValueError("hash deve essere una stringa")
    text = value.strip().lower()
    if not _HEX_RE.match(text) or len(text) % 2 != 0:
        raise ValueError("hash deve essere una stringa esadecimale di lunghezza pari")
    return _HASH_LENGTHS.get(len(text))


def validate_hash(value: str) -> str:
    """Valida un hash esadecimale di lunghezza nota (MD5/SHA-1/SHA-256/
    SHA-384/SHA-512) e lo restituisce in minuscolo."""
    algorithm = identify_hash_algorithm(value)
    if algorithm is None:
        raise ValueError("lunghezza hash non corrispondente ad algoritmi noti")
    return value.strip().lower()


def validate_identifier(value: str, kind: str) -> IdentifierResult:
    """Dispatcher di validazione formale per kind in
    ``iban``, ``codice_fiscale``, ``partita_iva``, ``uuid``, ``hash``.

    Non solleva eccezioni: restituisce un IdentifierResult con valid=False
    e il dettaglio dell'errore. Solleva ValueError solo se ``kind`` non
    è riconosciuto.
    """
    kinds = {"iban", "codice_fiscale", "partita_iva", "uuid", "hash"}
    if kind not in kinds:
        raise ValueError(f"tipo identificatore non riconosciuto: {kind!r} (attesi: {sorted(kinds)})")
    validators = {
        "iban": validate_iban,
        "codice_fiscale": validate_codice_fiscale,
        "partita_iva": validate_partita_iva,
        "uuid": validate_uuid,
        "hash": validate_hash,
    }
    try:
        normalized = validators[kind](value)
        detail = ""
        if kind == "hash":
            detail = f"probabile algoritmo: {identify_hash_algorithm(value)}"
        return IdentifierResult(kind=kind, value=value, valid=True, normalized=normalized, detail=detail)
    except (ValueError, TypeError) as exc:
        return IdentifierResult(kind=kind, value=value, valid=False, detail=str(exc))
