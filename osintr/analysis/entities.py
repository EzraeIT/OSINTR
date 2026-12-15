"""Pure company/domain/geo entity helpers (mentions, VAT parsing, similarity, findings).

Ported from the legacy forensic-case modules; no I/O happens here.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any, Optional

from ..domain.findings import Finding

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def extract_entities(text: str) -> dict[str, Any]:
    return {
        "emails": sorted(set(EMAIL_RE.findall(text))),
        "phones": sorted(
            set(re.findall(r"(?<!\w)\+?[0-9][0-9 .()-]{6,}[0-9](?!\w)", text))
        ),
        "wallets": [],
    }


LEGAL_SUFFIX = r"(?:LLC|L\.L\.C\.|Ltd\.?|Limited|GmbH|S\.?r\.?l\.?|S\.?p\.?A\.?|S\.?A\.?S?\.?|Lda\.?|LDA|Unipessoal|Inc\.?|Corp\.?|OÜ|B\.?V\.?|N\.?V\.?|AG|Pty|Pte|Sdn Bhd|Ltda\.?|S\.?L\.?|Oy|AB|ApS|FZE|FZCO|FZ-LLC)"


COMPANY_RE = re.compile(
    rf"([A-Z][\w&.,'’\-]*(?:\s+[A-Z0-9][\w&.,'’\-]*){{0,5}}\s+{LEGAL_SUFFIX}(?:\s+{LEGAL_SUFFIX})?)(?![\w])"
)


VAT_RE = re.compile(
    r"\b(?:VAT|IVA|NIPC|NIF|P\.?\s?IVA|Tax ID|Company (?:No|Number)|Reg(?:istration)?\.? ?(?:No|Number))\b[\s:.#-]*([A-Z]{0,2}\s?\d[\d\s.-]{5,16}\d)",
    re.I,
)


def find_company_mentions(text: str) -> dict:
    names = []
    for m in COMPANY_RE.finditer(text):
        n = re.sub(r"\s+", " ", m.group(1)).strip(" ,.")
        if n not in names and len(n) < 90:
            names.append(n)
    ids = []
    for m in VAT_RE.finditer(text):
        v = re.sub(r"[\s.-]", "", m.group(1))
        if v not in ids:
            ids.append(v)
    return {"names": names[:5], "ids": ids[:5]}


def parse_vat(vat: Optional[str], country: Optional[str]) -> tuple[str, str]:
    """'PT500000000' -> ('PT','123456789'); '500000000' + country 'PT' -> ('PT','500000000')."""
    if not vat:
        return "", ""
    v = re.sub(r"[\s.-]", "", vat).upper()
    m = re.match(r"^([A-Z]{2})(\w{4,})$", v)
    if m:
        return m.group(1), m.group(2)
    return (country or "").upper(), v


def _norm_name(s: str) -> set[str]:
    s = re.sub(rf"\b{LEGAL_SUFFIX}\b", " ", s, flags=re.I)
    return {t for t in re.sub(r"[^\w]+", " ", s.casefold()).split() if len(t) > 1}


def name_similarity(a: str, b: str) -> float:
    ta, tb = _norm_name(a), _norm_name(b)
    return len(ta & tb) / max(1, min(len(ta), len(tb))) if ta and tb else 0.0


def domain_findings(dom: dict) -> list[Finding]:
    if not dom.get("available"):
        return [
            Finding(
                "DOM_RDAP_UNAVAILABLE",
                "info",
                "low",
                "limit",
                "domain",
                "RDAP",
                {"domain": dom.get("domain", "")},
            )
        ]
    age = dom.get("age_days")
    if age is None:
        return []
    if age < 30:
        sev = "high"
    elif age < 180:
        sev = "medium"
    elif age < 365:
        sev = "low"
    else:
        return []
    return [
        Finding(
            "DOM_YOUNG",
            sev,
            "high",
            "fact",
            "domain",
            "RDAP",
            {"date": (dom.get("registered") or "")[:10], "days": age},
        )
    ]


def incorporation_findings(
    incorporated: Optional[str],
    domain_registered: Optional[str],
    now: Optional[date] = None,
) -> list[Finding]:
    """`incorporated` = data di costituzione letta dal registro ufficiale (YYYY-MM-DD), fornita dall'analista."""
    if not incorporated:
        return []
    now = now or date.today()
    inc = date.fromisoformat(incorporated[:10])
    out = []
    days = (now - inc).days
    if days < 365:
        out.append(
            Finding(
                "ENT_RECENT_INCORP",
                "medium",
                "high",
                "fact",
                "entity",
                "Registro (da analista)",
                {"date": inc.isoformat(), "days": days},
            )
        )
    if domain_registered:
        dd = date.fromisoformat(domain_registered[:10])
        if dd < inc:
            out.append(
                Finding(
                    "ENT_DOMAIN_BEFORE_INCORP",
                    "medium",
                    "medium-high",
                    "fact",
                    "entity",
                    "RDAP + registro",
                    {"domain_date": dd.isoformat(), "inc_date": inc.isoformat()},
                )
            )
    return out


def assess_declared_address(
    geo: Optional[dict], address_text: str, expected_country: Optional[str], basis: str
) -> list[Finding]:
    """Confronta l'esito della geocodifica con il paese atteso (es. il paese della partita IVA/CNPJ dichiarati).
    Le euristiche qui sono indicative: un indirizzo vago o non trovato non e' prova di frode, solo un segnale
    da verificare a mano (es. domiciliazione presso uno studio, sede in co-working, errore di trascrizione)."""
    fs: list[Finding] = []
    exp = (expected_country or "").upper()
    if geo is None:
        if address_text and len(address_text.strip()) >= 4:
            fs.append(
                Finding(
                    "GEO_ADDRESS_NOT_FOUND",
                    "medium",
                    "low",
                    "fact",
                    "entity",
                    basis,
                    {"address": address_text.strip()},
                )
            )
        return fs
    if exp and geo["country_code"] and geo["country_code"] != exp:
        fs.append(
            Finding(
                "GEO_COUNTRY_MISMATCH",
                "medium",
                "medium",
                "fact",
                "entity",
                basis,
                {
                    "address": address_text.strip(),
                    "expected": exp,
                    "found": geo["country_code"].upper(),
                },
            )
        )
    if not geo["precise"]:
        fs.append(
            Finding(
                "GEO_ADDRESS_VAGUE",
                "low",
                "medium",
                "interpretation",
                "entity",
                basis,
                {
                    "address": address_text.strip(),
                    "resolved": geo["display_name"] or "n/d",
                },
            )
        )
    return fs
