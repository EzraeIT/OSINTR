"""Target immutabili, acquisizione e classificazione pura.

Questo modulo non conosce scanner, fonti o CLI.  I valori sono ricevuti già
tokenizzati dal chiamante e la classificazione applica la cascata stabilita nei
task T01--T03 senza importare il percorso legacy.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import re
import unicodedata
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlparse


INVISIBLE_CHARS_RE = re.compile(
    "[\u0000-\u001f\u007f\u00ad\u200b\u200c\u200d\u200e\u200f"
    "\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069\ufeff]"
)
TARGET_QUOTE_CHARS = frozenset("\"'`“”‘’«»‹›„‟＂＇")


class TargetType(str, Enum):
    """Classi di target conservate come stringhe nel contratto JSON."""

    EMAIL = "email"
    PHONE = "phone"
    CNPJ = "cnpj"
    PIVA = "piva"
    NIF_PT = "nif_pt"
    IBAN = "iban"
    WALLET_TRON = "wallet_tron"
    WALLET_BLOCKCHAIN = "wallet_blockchain"
    PERSON = "person"
    COMPANY_NAME = "company_name"
    USERNAME = "username"
    DOMAIN = "domain"
    MALFORMED = "malformed"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AcquiredTarget:
    """Valore ricevuto dal chiamante e rappresentazione normalizzata."""

    raw: str
    normalized: str


@dataclass(frozen=True)
class Classification:
    """Esito tipizzato della classificazione, inclusa la motivazione eventuale."""

    target_type: TargetType
    reason: str | None = None
    cnpj_valid: bool | None = None

    @property
    def type(self) -> str:
        """Nome storico usato dalle chiavi ``type`` dei risultati."""
        return self.target_type.value

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"type": self.type}
        if self.cnpj_valid is not None:
            data["cnpj_valid"] = self.cnpj_valid
        if self.reason is not None:
            data["reason"] = self.reason
        return data


@dataclass(frozen=True)
class Target:
    """Target classificato pronto per essere passato a un caso d'uso."""

    raw: str
    normalized: str
    target_type: TargetType
    classification_reason: str | None = None

    @property
    def type(self) -> str:
        return self.target_type.value

    @classmethod
    def from_acquired(cls, acquired: AcquiredTarget) -> "Target":
        result = classify_target_details(acquired.normalized)
        return cls(
            raw=acquired.raw,
            normalized=acquired.normalized,
            target_type=TargetType(result["type"]),
            classification_reason=result.get("reason"),
        )

    def to_dict(self) -> dict[str, str]:
        return {"raw": self.raw, "normalized": self.normalized, "class": self.type}


MARKDOWN_LINK_RE = re.compile(r"\[([^\[\]]+)\]\(https?://[^)\s]+\)")


def normalize_target(raw: str) -> str:
    """Normalizza un target già tokenizzato senza indovinare nuovi confini."""
    if not isinstance(raw, str):
        raise TypeError("il target deve essere una stringa")

    cleaned = unicodedata.normalize("NFKC", raw)
    cleaned = INVISIBLE_CHARS_RE.sub("", cleaned)
    cleaned = " ".join(cleaned.split())
    while cleaned and cleaned[0] in TARGET_QUOTE_CHARS:
        cleaned = cleaned[1:].lstrip()
    while cleaned and cleaned[-1] in TARGET_QUOTE_CHARS:
        cleaned = cleaned[:-1].rstrip()
    # Link markdown incollato da chat/smartphone: "[testo](https://url)" -> "testo".
    link = MARKDOWN_LINK_RE.fullmatch(cleaned)
    if link:
        cleaned = link.group(1).strip()
    return cleaned


def acquire_targets(raw_targets: str | Sequence[str]) -> list[AcquiredTarget]:
    """Acquisisce una stringa o una sequenza di argomenti già tokenizzati."""
    values: Sequence[str] = (
        [raw_targets] if isinstance(raw_targets, str) else raw_targets
    )
    return [
        AcquiredTarget(raw=value, normalized=normalize_target(value))
        for value in values
    ]


def sanitize_target(raw: str) -> str:
    """Nome descrittivo equivalente all'alias storico T02."""
    return normalize_target(raw)


def is_email_target(target: str) -> bool:
    from ..validation.email import validate_email_format
    try:
        validate_email_format(target.strip())
        return True
    except ValueError:
        return False


def is_pt_nif_target(target: str) -> bool:
    """NIF portoghese di persona giuridica: 9 cifre, checksum valido.

    Prima cifra 5/6/8/9 (pessoa coletiva e assimilati): un numero di
    9 cifre cosi' fatto veniva letto come telefono (caso 512345678,
    ALFA CRIPTO). Il checksum scarta circa 9 numeri su 10, quindi un
    telefono spagnolo di 9 cifre resta telefono salvo coincidenza
    del checksum con prima cifra societaria: ambiguita' dichiarata.
    """
    digits = re.sub(r"[\s.\-]", "", target.strip())
    if not re.fullmatch(r"[5689]\d{8}", digits) or len(set(digits)) == 1:
        return False
    total = sum(int(d) * (9 - i) for i, d in enumerate(digits[:8]))
    check = 11 - (total % 11)
    return (0 if check >= 10 else check) == int(digits[8])


def is_phone_target(target: str) -> bool:
    cleaned = re.sub(r"[\s\-().]", "", target)
    return bool(re.match(r"^\+?\d{6,15}$", cleaned))


def cnpj_format_status(target: str) -> str:
    value = target.strip()
    if re.fullmatch(r"\d{14}", value) or re.fullmatch(
        r"\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}", value
    ):
        return "formatted"
    # Solo cifre e separatori: "sorte10.com.br" o "a-1.example" sono domini, non CNPJ.
    if (
        re.fullmatch(r"[\d./\-\s]+", value)
        and re.search(r"\d", value)
        and any(mark in value for mark in "/.-")
    ):
        return "partial"
    return "not_cnpj"


def is_cnpj_target(target: str) -> bool:
    return cnpj_format_status(target) == "formatted"


def _normalize_cnpj(cnpj: str) -> str:
    return re.sub(r"[.\-/]", "", cnpj.strip())


def is_valid_cnpj(cnpj: str) -> bool:
    digits = _normalize_cnpj(cnpj)
    if not re.fullmatch(r"\d{14}", digits) or len(set(digits)) == 1:
        return False
    for length, weights in (
        (12, (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)),
        (13, (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)),
    ):
        total = sum(
            int(digit) * weight for digit, weight in zip(digits[:length], weights)
        )
        check = 0 if total % 11 < 2 else 11 - total % 11
        if check != int(digits[length]):
            return False
    return True


def is_piva_target(target: str) -> bool:
    cleaned = target.strip().upper().replace(" ", "")
    return bool(re.match(r"^[A-Z]{2}\d{8,12}$", cleaned))


def is_iban_target(target: str) -> bool:
    value = re.sub(r"\s+", "", target.strip()).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", value):
        return False
    moved = value[4:] + value[:4]
    remainder = 0
    for char in moved:
        for digit in str(ord(char) - 55) if char.isalpha() else char:
            remainder = (remainder * 10 + int(digit)) % 97
    return remainder == 1


def is_evm_wallet_target(target: str) -> bool:
    value = target.strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", value):
        return False
    from ..analysis.addresses import classify_address
    return classify_address(value) == "evm"


def is_crypto_wallet_target(target: str) -> bool:
    """Wallet checksum-validi di tutte le famiglie supportate.

    Solana senza contesto e' ambiguo con stringhe base58 generiche:
    come target nudo si accetta solo da 40 caratteri in su; in cascata,
    dove la provenienza dichiara che e' un wallet, vale classify_address.
    """
    from ..analysis.addresses import classify_address
    value = target.strip()
    family = classify_address(value)
    if family in {"evm", "btc", "ltc", "tron", "doge", "xrp", "xlm"}:
        return True
    return family == "sol" and len(value) >= 40


_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58check_payload(value: str) -> bytes | None:
    number = 0
    for char in value:
        index = _B58_ALPHABET.find(char)
        if index < 0:
            return None
        number = number * 58 + index
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    raw = b"\0" * (len(value) - len(value.lstrip("1"))) + raw
    if len(raw) < 5:
        return None
    checksum = hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4]
    return raw[:-4] if checksum == raw[-4:] else None


def _is_bech32_btc(value: str) -> bool:
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    if value.lower() != value and value.upper() != value:
        return False
    lowered = value.lower()
    if not lowered.startswith("bc1") or len(lowered) > 90:
        return False
    pos = lowered.rfind("1")
    if pos < 1 or pos + 7 > len(lowered):
        return False
    data = [charset.find(char) for char in lowered[pos + 1 :]]
    if min(data, default=-1) < 0:
        return False
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    check = 1
    for item in (
        [ord(c) >> 5 for c in lowered[:pos]]
        + [0]
        + [ord(c) & 31 for c in lowered[:pos]]
        + data
    ):
        top = check >> 25
        check = ((check & 0x1FFFFFF) << 5) ^ item
        for i, generator in enumerate(generators):
            if (top >> i) & 1:
                check ^= generator
    return check in (1, 0x2BC830A3)


def is_btc_wallet_target(target: str) -> bool:
    """Indirizzo Bitcoin legacy/P2SH (base58check) o bech32 (bc1...)."""
    value = target.strip()
    if re.fullmatch(r"[13][1-9A-HJ-NP-Za-km-z]{25,34}", value):
        payload = _b58check_payload(value)
        return payload is not None and len(payload) == 21 and payload[0] in (0, 5)
    if re.fullmatch(r"(?:bc1|BC1)[0-9a-zA-Z]{11,87}", value):
        return _is_bech32_btc(value)
    return False


def is_tron_wallet_target(target: str) -> bool:
    value = target.strip()
    if not re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", value):
        return False
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for char in value:
        number = number * 58 + alphabet.index(char)
    raw = number.to_bytes(25, "big")
    if raw[0] != 0x41:
        return False
    checksum = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4]
    return checksum == raw[21:]


def is_person_target(target: str) -> bool:
    value = re.sub(r"\s+", " ", target.strip())
    if any(char in value for char in "@./") or re.search(r"\d", value):
        return False
    parts = value.split(" ")
    return 2 <= len(parts) <= 5 and all(
        re.match(r"^[\w'’-]+$", part, re.UNICODE) for part in parts
    )


_COMPANY_LEGAL_FORMS = frozenset({
    "LTDA", "LDA", "UNIPESSOAL", "SRL", "S.R.L", "SPA", "S.P.A", "SA", "S.A",
    "SL", "S.L", "SAS", "S.A.S", "EIRELI", "ME", "EPP", "INC", "LLC", "LTD",
    "GMBH", "BV", "B.V", "NV", "N.V", "PLC", "SARL", "S.A.R.L", "AG", "KG",
    "SNC", "S.N.C", "SCS", "COOP", "FUNDACAO", "ASSOCIACAO",
})


def is_company_name_target(target: str) -> bool:
    """Nome societa' riconoscibile dalla forma giuridica dichiarata.

    Un marchio senza forma giuridica (es. due parole) resta ambiguo con
    un nome persona e NON viene classificato societa' dal solo testo:
    in cascata pivot il tipo ``company_name`` arriva dalla provenienza
    (titolo canale, registro, WHOIS), non da un'euristica sul nome.
    """
    value = re.sub(r"\s+", " ", target.strip().strip(","))
    if any(char in value for char in "@/") or re.search(r"\d", value):
        return False
    parts = [part.strip(",").upper() for part in value.split(" ")]
    if not 2 <= len(parts) <= 10:
        return False
    return any(part in _COMPANY_LEGAL_FORMS for part in parts)


def is_username_target(target: str) -> bool:
    if "." in target or "@" in target or target.isdigit():
        return False
    return bool(re.match(r"^[a-zA-Z0-9_]{2,32}$", target))


def is_domain_target(target: str) -> bool:
    value = target.strip()
    host = (
        urlparse(value).netloc
        if value.startswith(("http://", "https://"))
        else value.rstrip("/")
    )
    if not host or any(char.isspace() for char in host) or "@" in host:
        return False
    host = host.split(":", 1)[0].rstrip(".")
    labels = host.split(".")
    return (
        len(labels) >= 2
        and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in labels
        )
        and bool(re.fullmatch(r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})", labels[-1], re.I))
    )


def classify_target_details(target: str) -> dict[str, Any]:
    """Restituisce la shape compatibile con T03 senza avviare I/O."""
    value = normalize_target(target)
    if is_email_target(value):
        return {"type": TargetType.EMAIL.value}
    if is_pt_nif_target(value):
        return {"type": TargetType.NIF_PT.value}
    # CNPJ prima del telefono: 14 cifre rientrano nel formato telefonico
    # generico, ma checksum/formato societario sono piu' specifici.
    cnpj_status = cnpj_format_status(value)
    if cnpj_status == "formatted":
        if is_valid_cnpj(value):
            return {"type": TargetType.CNPJ.value, "cnpj_valid": True}
        return {
            "type": TargetType.MALFORMED.value,
            "reason": "CNPJ con formato riconoscibile ma checksum non valido",
            "cnpj_valid": False,
        }
    if cnpj_status == "partial":
        return {
            "type": TargetType.MALFORMED.value,
            "reason": "identificativo societario/CNPJ incompleto o malformato",
        }
    if is_phone_target(value):
        return {"type": TargetType.PHONE.value}
    if is_piva_target(value):
        return {"type": TargetType.PIVA.value}
    if is_iban_target(value):
        return {"type": TargetType.IBAN.value}
    if is_tron_wallet_target(value):
        return {"type": TargetType.WALLET_TRON.value}
    if is_crypto_wallet_target(value):
        return {"type": TargetType.WALLET_BLOCKCHAIN.value}
    if is_company_name_target(value):
        return {"type": TargetType.COMPANY_NAME.value}
    if is_person_target(value):
        return {"type": TargetType.PERSON.value}
    if is_username_target(value):
        return {"type": TargetType.USERNAME.value}
    if is_domain_target(value):
        return {"type": TargetType.DOMAIN.value}
    return {"type": TargetType.UNKNOWN.value, "reason": "formato non riconosciuto"}


def classify_target(target: str) -> str:
    return str(classify_target_details(target)["type"])


def classify(acquired: AcquiredTarget) -> Target:
    """Costruisce il modello classificato mantenendo il raw originale."""
    return Target.from_acquired(acquired)
