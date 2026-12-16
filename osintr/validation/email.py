"""Indicatori di rischio tecnici per indirizzi email (prevenzione frodi).

Questi moduli di validazione servono alla prevenzione delle frodi e
all'analisi tecnica di identificatori forniti dal chiamante: NON servono
a identificare o localizzare privati. Gli indicatori sono segnali tecnici
(formato, dominio, pattern) e non provano da soli che un indirizzo sia
fraudolento.

Modulo puro: solo libreria standard, nessuna rete, nessun filesystem.
Solleva ``ValueError`` su input non validi.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

__all__ = [
    "EmailRisk",
    "DISPOSABLE_DOMAINS",
    "SUSPICIOUS_TLDS",
    "validate_email_format",
    "is_disposable_domain",
    "load_disposable_domains",
    "analyze_email",
    "email_risk_indicators",
]

# Lista minima di domini di posta temporanea noti. Parziale per definizione:
# nuovi servizi compaiono continuamente; il chiamante può (e dovrebbe)
# fornire una lista esterna aggiornata con load_disposable_domains().
DISPOSABLE_DOMAINS: frozenset[str] = frozenset(
    {
        "10minutemail.com",
        "20minutemail.com",
        "guerrillamail.com",
        "guerrillamail.info",
        "mailinator.com",
        "mailinator.net",
        "sharklasers.com",
        "tempmail.com",
        "temp-mail.org",
        "trashmail.com",
        "yopmail.com",
        "yopmail.net",
        "getnada.com",
        "maildrop.cc",
        "tempail.com",
        "dispostable.com",
    }
)

# TLD storicamente più usati in campagne di phishing/spam. Segnale debole:
# da solo non prova nulla, va combinato con altri indicatori.
SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {"zip", "mov", "xyz", "top", "club", "online", "site", "fun", "icu", "buzz"}
)

FREE_PROVIDERS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "yahoo.com",
        "yahoo.it",
        "icloud.com",
        "proton.me",
        "protonmail.com",
        "gmx.com",
        "libero.it",
        "virgilio.it",
    }
)

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$"
)


@dataclass(frozen=True)
class EmailRisk:
    """Esito dell'analisi tecnica di un indirizzo email."""

    email: str
    domain: str
    score: int  # 0-100, somma pesata degli indicatori rilevati
    level: str  # "basso", "medio", "alto"
    indicators: tuple[str, ...] = field(default_factory=tuple)
    is_disposable: bool = False
    is_free_provider: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "email": self.email,
            "domain": self.domain,
            "score": self.score,
            "level": self.level,
            "indicators": list(self.indicators),
            "is_disposable": self.is_disposable,
            "is_free_provider": self.is_free_provider,
        }


def validate_email_format(email: str) -> str:
    """Valida il formato di un indirizzo email e lo restituisce normalizzato
    (minuscolo, senza spazi). Solleva ``ValueError`` se non valido."""
    if not isinstance(email, str):
        raise ValueError("email deve essere una stringa")
    value = email.strip().lower()
    if not value or len(value) > 254 or value.count("@") != 1:
        raise ValueError("email vuota, troppo lunga o con piu' di un @")
    local, domain = value.rsplit("@", 1)
    if len(local) > 64 or not local:
        raise ValueError("parte locale vuota o troppo lunga (max 64 caratteri)")
    if local.startswith(".") or local.endswith(".") or ".." in local:
        raise ValueError("parte locale con punti iniziali/finali/consecutivi non valida")
    if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", local):
        raise ValueError(f"formato email non valido: {email!r}")
    # Dominio IDNA: un dominio unicode valido diventa punycode, mai rifiutato
    # ne' lasciato ambiguo; label vuote o con trattino ai bordi sono invalide.
    try:
        domain = domain.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise ValueError("dominio non valido") from None
    labels = domain.split(".")
    if len(labels) < 2 or len(domain) > 253:
        raise ValueError("dominio non valido")
    if any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels):
        raise ValueError("dominio non valido")
    if not re.fullmatch(r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})", labels[-1], re.I):
        raise ValueError("TLD non valido")
    return f"{local}@{domain}"


def _normalize_domain(domain: str) -> str:
    value = domain.strip().lower().rstrip(".")
    if not value:
        raise ValueError("dominio vuoto")
    return value


def is_disposable_domain(domain: str, disposable: frozenset[str] | None = None) -> bool:
    """Dice se un dominio è nella lista dei domini temporanei noti.

    Controlla anche i sottodomini (es. ``x.mailinator.com``). Se
    ``disposable`` è fornito, usa quella lista al posto di quella minima.
    """
    known = DISPOSABLE_DOMAINS if disposable is None else disposable
    value = _normalize_domain(domain)
    return any(value == d or value.endswith("." + d) for d in known)


def load_disposable_domains(lines: object) -> frozenset[str]:
    """Costruisce una lista di domini temporanei da righe fornite dal
    chiamante (es. contenuto di un file o di una lista esterna).

    Accetta un iterabile di stringhe; ignora righe vuote e commenti che
    iniziano con ``#``. Solleva ``ValueError`` su righe malformate o se
    l'argomento non è un iterabile di stringhe.
    """
    if isinstance(lines, (str, bytes)):
        raise ValueError("lines deve essere un iterabile di stringhe, non una singola stringa")
    try:
        items = list(lines)  # type: ignore[arg-type]
    except TypeError:
        raise ValueError("lines deve essere un iterabile di stringhe") from None
    result: set[str] = set()
    for raw in items:
        if not isinstance(raw, str):
            raise ValueError("ogni riga deve essere una stringa")
        line = raw.strip().lower()
        if not line or line.startswith("#"):
            continue
        if " " in line or "@" in line or "/" in line:
            raise ValueError(f"riga non valida come dominio: {raw!r}")
        result.add(line.rstrip("."))
    return frozenset(result)


def analyze_email(email: str, disposable: frozenset[str] | None = None) -> EmailRisk:
    """Analizza gli indicatori di rischio tecnici di un indirizzo email.

    Indicatori (segnali tecnici, non prove): dominio temporaneo noto,
    TLD sospetto, parte locale con sequenze numeriche lunghe o aspetto
    casuale, uso di ``+`` (sottoindirizzamento), provider gratuito.
    Il punteggio è una somma pesata 0-100; il livello è basso <30,
    medio 30-59, alto >=60.
    """
    value = validate_email_format(email)
    local, domain = value.rsplit("@", 1)
    indicators: list[str] = []
    score = 0
    disposable_hit = is_disposable_domain(domain, disposable)
    if disposable_hit:
        indicators.append("dominio temporaneo noto")
        score += 50
    tld = domain.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        indicators.append(f"tld sospetto (.{tld})")
        score += 15
    if "+" in local:
        indicators.append("sottoindirizzamento con '+'")
        score += 5
    digits = sum(c.isdigit() for c in local)
    if local and digits / len(local) >= 0.5 and len(local) >= 6:
        indicators.append("parte locale prevalentemente numerica")
        score += 15
    if len(local) >= 12 and len(set(local)) / len(local) < 0.4:
        indicators.append("parte locale con bassa varieta' di caratteri")
        score += 10
    free = domain in FREE_PROVIDERS
    if free:
        indicators.append("provider di posta gratuito")
        score += 5
    score = min(score, 100)
    level = "alto" if score >= 60 else "medio" if score >= 30 else "basso"
    return EmailRisk(
        email=value,
        domain=domain,
        score=score,
        level=level,
        indicators=tuple(indicators),
        is_disposable=disposable_hit,
        is_free_provider=free,
    )


def email_risk_indicators(email: str, disposable: frozenset[str] | None = None) -> tuple[str, ...]:
    """Restituisce solo gli indicatori di rischio tecnici di un'email."""
    return analyze_email(email, disposable).indicators
