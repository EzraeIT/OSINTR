"""Parsing, normalizzazione E.164 e metadati tecnici di numeri di telefono.

Questi moduli di validazione servono alla prevenzione delle frodi e
all'analisi tecnica di identificatori forniti dal chiamante: NON servono
a identificare o localizzare privati. Un numero di telefono da solo non
identifica il titolare e non ne rivela la posizione; la portabilità rende
inoltre inaffidabile qualsiasi attribuzione di operatore basata sul
solo prefisso.

Modulo puro: solo libreria standard, nessuna rete, nessun filesystem.
Solleva ``ValueError`` su input non validi.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = [
    "PhoneNumber",
    "PhoneMetadata",
    "COUNTRY_CODES",
    "parse_phone_number",
    "normalize_e164",
    "validate_phone_format",
    "phone_metadata",
    "analyze_number_type",
    "carrier_metadata",
    "lookup_carrier",
]

# Prefissi internazionali minimi (principali paesi UE + US/CA + GB/CH).
# Tabella statica parziale, da integrare con il piano di numerazione
# ufficiale (ITU E.164) per usi operativi.
COUNTRY_CODES: dict[str, str] = {
    "39": "Italia",
    "34": "Spagna",
    "55": "Brasile",
    "49": "Germania",
    "33": "Francia",
    "44": "Regno Unito",
    "31": "Paesi Bassi",
    "32": "Belgio",
    "43": "Austria",
    "41": "Svizzera",
    "351": "Portogallo",
    "353": "Irlanda",
    "30": "Grecia",
    "48": "Polonia",
    "1": "Stati Uniti/Canada",
}

# Lunghezza nazionale attesa (senza prefisso) per i paesi in tabella;
# intervalli indicativi E.164 (max 15 cifre totali).
_NATIONAL_LENGTH: dict[str, tuple[int, int]] = {
    "39": (9, 11),
    "34": (9, 9),
    "55": (10, 11),
    "49": (6, 13),
    "33": (9, 9),
    "44": (9, 10),
    "31": (9, 9),
    "32": (8, 9),
    "43": (7, 13),
    "41": (9, 9),
    "351": (9, 9),
    "353": (8, 9),
    "30": (10, 10),
    "48": (9, 9),
    "1": (10, 10),
}

_SEPARATORS_RE = re.compile(r"[\s\-()./]+")


@dataclass(frozen=True)
class PhoneNumber:
    """Numero normalizzato in formato E.164."""

    e164: str
    country_code: str
    national_number: str
    country: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "e164": self.e164,
            "country_code": self.country_code,
            "national_number": self.national_number,
            "country": self.country,
        }


@dataclass(frozen=True)
class PhoneMetadata:
    country_code: str
    country: str | None
    national_number: str
    national_prefix: str
    length: int

    def to_dict(self) -> dict[str, object]:
        return {
            "country_code": self.country_code,
            "country": self.country,
            "national_number": self.national_number,
            "national_prefix": self.national_prefix,
            "length": self.length,
        }


def _clean(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("numero deve essere una stringa")
    value = raw.strip()
    if not value:
        raise ValueError("numero vuoto")
    if value.startswith("00"):
        value = "+" + value[2:]
    value = _SEPARATORS_RE.sub("", value)
    return value


def _split_country_code(digits: str) -> tuple[str, str]:
    """Divide le cifre (senza '+') in (prefisso internazionale, nazionale).

    Prova i prefissi più lunghi prima (3, 2, 1 cifre) tra quelli noti;
    se nessuno corrisponde, solleva ValueError.
    """
    for length in (3, 2, 1):
        code = digits[:length]
        if code in COUNTRY_CODES:
            return code, digits[length:]
    raise ValueError("prefisso internazionale non riconosciuto")


def parse_phone_number(raw: str, default_country_code: str | None = None) -> PhoneNumber:
    """Parsa e normalizza un numero in E.164.

    Accetta ``+39...``, ``0039...`` e, se ``default_country_code`` è
    fornito (es. ``"39"``), numeri nazionali senza prefisso. Solleva
    ``ValueError`` su formato, prefisso o lunghezza non validi.
    """
    value = _clean(raw)
    if value.startswith("+"):
        digits = value[1:]
        if not digits.isdigit():
            raise ValueError("numero E.164 non valido: solo cifre dopo '+'")
        code, national = _split_country_code(digits)
    else:
        if not value.isdigit():
            raise ValueError("numero non valido: caratteri non ammessi")
        if default_country_code is None:
            raise ValueError("manca il prefisso internazionale; fornire default_country_code")
        code = default_country_code.strip().lstrip("+")
        if code not in COUNTRY_CODES:
            raise ValueError(f"prefisso internazionale predefinito non riconosciuto: {code!r}")
        national = value.lstrip("0") if code in {"39", "49", "43", "41"} else value
        # Per l'Italia lo '0' iniziale fa parte del numero nazionale e va
        # conservato: lo ripristiniamo se era presente.
        if code == "39" and value.startswith("0"):
            national = value
    if not national:
        raise ValueError("numero nazionale mancante")
    if len("+" + code + national) > 16 or len(code + national) > 15:
        raise ValueError("numero troppo lungo per E.164 (max 15 cifre)")
    low, high = _NATIONAL_LENGTH.get(code, (4, 15))
    if not low <= len(national) <= high:
        raise ValueError(
            f"lunghezza nazionale non valida per +{code}: attese {low}-{high} cifre"
        )
    return PhoneNumber(
        e164=f"+{code}{national}",
        country_code=code,
        national_number=national,
        country=COUNTRY_CODES.get(code),
    )


def normalize_e164(raw: str, default_country_code: str | None = None) -> str:
    """Restituisce la forma E.164 di un numero (scorciatoia di parse)."""
    return parse_phone_number(raw, default_country_code).e164


def validate_phone_format(raw: str, default_country_code: str | None = None) -> bool:
    """Restituisce True se il numero è parsabile in E.164, False altrimenti."""
    try:
        parse_phone_number(raw, default_country_code)
    except ValueError:
        return False
    return True


def phone_metadata(number: PhoneNumber | str) -> PhoneMetadata:
    """Metadati tecnici di un numero già normalizzato (o parsabile):
    prefisso, paese (da tabella statica), numero nazionale e prefisso
    nazionale (prime 2-4 cifre del numero nazionale)."""
    parsed = number if isinstance(number, PhoneNumber) else parse_phone_number(number)
    return PhoneMetadata(
        country_code=parsed.country_code,
        country=parsed.country,
        national_number=parsed.national_number,
        national_prefix=parsed.national_number[:4],
        length=len(parsed.national_number),
    )


def analyze_number_type(number: PhoneNumber | str) -> dict[str, object]:
    """Analizza il tipo di numero da prefissi nazionali noti.

    Solo per Italia, Spagna e Brasile esistono regole affidabili sui prefissi
    (IT: 3xx mobile, 0x fisso; ES: 6/7 mobile, 9 fisso; BR: DDD di 2 cifre +
    9 cifre con 9 iniziale mobile, 8 cifre fisso); per gli altri paesi
    restituisce ``"sconosciuto"`` con il limite dichiarato. Il tipo è
    un'euristica sul prefisso, non una verifica sull'utenza reale.
    """
    parsed = number if isinstance(number, PhoneNumber) else parse_phone_number(number)
    national = parsed.national_number
    if parsed.country_code == "39":
        kind = "mobile" if national.startswith("3") else "fisso" if national.startswith("0") else "sconosciuto"
    elif parsed.country_code == "34":
        kind = "mobile" if national[0] in "67" else "fisso" if national.startswith("9") else "sconosciuto"
    elif parsed.country_code == "55":
        # Nazionale BR: DDD (2 cifre) + 8 cifre (fisso) o 9 cifre con 9
        # iniziale (mobile). Il 9 iniziale dopo il DDD indica il mobile.
        kind = (
            "mobile"
            if len(national) == 11 and national[2] == "9"
            else "fisso"
            if len(national) == 10
            else "sconosciuto"
        )
    else:
        kind = "sconosciuto"
    return {
        "e164": parsed.e164,
        "country_code": parsed.country_code,
        "country": parsed.country,
        "type": kind,
        "method": "euristica sul prefisso nazionale (solo IT/ES affidabili)",
    }


def carrier_metadata(number: PhoneNumber | str) -> dict[str, object]:
    """Metadati sull'operatore: SOLO limiti dichiarati.

    L'operatore NON è ricavabile dal numero in modo affidabile a causa
    della portabilità del numero (MNP). Questa funzione dichiara il limite
    e non inventa un operatore. Usare ``lookup_carrier`` solo con una
    mappa prefissi->operatore fornita e aggiornata dal chiamante.
    """
    parsed = number if isinstance(number, PhoneNumber) else parse_phone_number(number)
    return {
        "e164": parsed.e164,
        "carrier": None,
        "determinable": False,
        "note": (
            "operatore non determinabile dal solo numero: la portabilita' "
            "(MNP) rende inaffidabile l'attribuzione per prefisso"
        ),
    }


def lookup_carrier(number: PhoneNumber | str, carrier_prefix_map: dict[str, str]) -> str | None:
    """Cerca l'operatore in una mappa prefissi->operatore FORNITA dal
    chiamante (chiavi: prefisso nazionale iniziale, es. ``"333"``).

    La mappa è responsabilità del chiamante (deve essere aggiornata e
    tenere conto della portabilità); None significa "non in mappa", non
    "operatore assente".
    """
    if not isinstance(carrier_prefix_map, dict):
        raise ValueError("carrier_prefix_map deve essere un dict")
    parsed = number if isinstance(number, PhoneNumber) else parse_phone_number(number)
    best: str | None = None
    for prefix, carrier in carrier_prefix_map.items():
        if not isinstance(prefix, str) or not isinstance(carrier, str):
            raise ValueError("carrier_prefix_map deve avere chiavi e valori stringa")
        if parsed.national_number.startswith(prefix) and (
            best is None or len(prefix) > len(best)
        ):
            best = prefix
    return carrier_prefix_map.get(best) if best is not None else None
