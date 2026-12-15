"""Red flag di contenuto del sito: indicatori, non prove.

Analisi pura su HTML/header/robots gia' raccolti (nessuna richiesta
aggiuntiva): sito nascosto ai motori di ricerca (noindex), area
clienti/piattaforma, linguaggio di arbitraggio/rendimenti in
IT/EN/PT/ES. Ogni segnale da solo e' debole e comune anche su siti
legittimi (un login clienti non e' una truffa): conta la
combinazione, ed e' il motore di verdetto a pesare i finding con
pesi documentati in VERDICT_RULES.md.
"""

from __future__ import annotations
from .html_text import html_to_text

import re
from typing import Any, Mapping

_META_ROBOTS_RE = re.compile(
    r"""<meta[^>]+name\s*=\s*["']robots["'][^>]*content\s*=\s*["']([^"']+)["']"""
    r"""|<meta[^>]+content\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']robots["']""",
    re.I,
)

_CLIENT_AREA_PATTERNS = (
    r"area\s+(?:clienti|riservata|privata)",
    r"[aá]rea\s+(?:de\s+)?clientes",
    r"client\s+(?:area|zone|portal|login)",
    r"[aá]rea\s+(?:de\s+)?cliente\b",
    r"accedi\s+alla\s+piattaforma",
    r"aceda\s+[àa]\s+plataforma",
    r"access\s+(?:the\s+)?platform",
    r"accede\s+a\s+la\s+plataforma",
    r"webtrader|trading\s+platform|plataforma\s+de\s+(?:trading|negocia)",
    r"piattaforma\s+di\s+trading",
    r"clientzone|client-zone|/client-area|/area-clienti|/area-cliente",
)
_CLIENT_AREA_RE = re.compile("|".join(_CLIENT_AREA_PATTERNS), re.I)

_ARBITRAGE_RE = re.compile(
    r"arbitrag(?:gio|em|e|io)\b[^.]{0,80}?"
    r"(?:cripto|crypto|bitcoin|btc|usdt|exchange|corretora|mercat|market|mercado)"
    r"|(?:cripto|crypto|bitcoin)[^.]{0,80}?arbitrag(?:gio|em|e|io)\b",
    re.I,
)

_RETURN_PROMISE_PATTERNS = (
    r"rendiment\w+\s+(?:garantit\w+|sicuri|mensili|giornalieri)",
    r"guadagn\w+\s+(?:garantit\w+|sicuri|certi)",
    r"profitto\s+(?:garantito|sicuro|certo)",
    r"guaranteed\s+(?:returns?|profits?|income)",
    r"rendimientos?\s+(?:garantizados|seguros|mensuales)",
    r"ganancias?\s+garantizadas",
    r"retornos?\s+(?:garantidos|seguros|mensais)",
    r"lucros?\s+garantidos",
    r"passive\s+income\s+(?:guaranteed|monthly)",
    r"rendita\s+passiva\s+garantita",
)
_RETURN_PROMISE_RE = re.compile("|".join(_RETURN_PROMISE_PATTERNS), re.I)

_CRYPTO_SERVICE_RE = re.compile(
    r"cripto-?attiv|criptoativ|crypto-?asset|criptomoeda|cryptocurrency|"
    r"bitcoin|usdt|stablecoin",
    re.I,
)


def _visible_text(html: str) -> str:
    text = html_to_text(html)
    text = text
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text)


def _snippets(pattern: re.Pattern[str], text: str, limit: int = 3) -> list[str]:
    out: list[str] = []
    for match in pattern.finditer(text):
        start = max(0, match.start() - 40)
        snippet = text[start : match.end() + 60].strip()
        if snippet not in out:
            out.append(snippet[:180])
        if len(out) >= limit:
            break
    return out


def analyze_content_red_flags(
    html: str,
    headers: Mapping[str, str] | None = None,
    robots_txt: str = "",
) -> dict[str, Any]:
    """Indicatori di contenuto dalla homepage gia' scaricata.

    Restituisce sempre la stessa shape (anche vuota) cosi' il JSON
    persistito permette di ricostruire i finding offline.
    """
    html = html or ""
    headers_lower = {
        str(key).lower(): str(value) for key, value in (headers or {}).items()
    }
    meta_match = _META_ROBOTS_RE.search(html)
    meta_robots = ""
    if meta_match:
        meta_robots = (meta_match.group(1) or meta_match.group(2) or "").lower()
    x_robots = headers_lower.get("x-robots-tag", "").lower()
    robots_disallow_all = bool(
        re.search(r"(?im)^\s*disallow:\s*/\s*$", robots_txt or "")
    )
    noindex = "noindex" in meta_robots or "noindex" in x_robots
    text = _visible_text(html)
    # I link contano quanto il testo: /area-clienti puo' stare solo
    # nell'href. Cerchiamo in testo visibile + href, non negli script.
    hrefs = " ".join(re.findall(r"""href\s*=\s*["']([^"']+)["']""", html, re.I))
    haystack = f"{text} {hrefs}"
    client_area = _snippets(_CLIENT_AREA_RE, haystack)
    arbitrage = _snippets(_ARBITRAGE_RE, text)
    return_promise = _snippets(_RETURN_PROMISE_RE, text)
    return {
        "noindex": noindex,
        "nofollow": "nofollow" in meta_robots or "nofollow" in x_robots,
        "meta_robots": meta_robots or None,
        "x_robots_tag": x_robots or None,
        "robots_disallow_all": robots_disallow_all,
        "client_area": bool(client_area),
        "client_area_evidence": client_area,
        "crypto_arbitrage": bool(arbitrage),
        "crypto_arbitrage_evidence": arbitrage,
        "return_promise": bool(return_promise),
        "return_promise_evidence": return_promise,
        "crypto_services_mentioned": bool(_CRYPTO_SERVICE_RE.search(text)),
        "_note": (
            "Indicatori di contenuto, non prove: login clienti e "
            "noindex esistono anche su siti legittimi. Conta la "
            "combinazione con registro regolatori e societa'."
        ),
    }
