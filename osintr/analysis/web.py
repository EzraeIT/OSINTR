"""Pure analysis of passively acquired site evidence.

Ported from the legacy webscan/discover modules: HTML parsing, JavaScript
and text heuristics, endpoint candidate extraction and finding generation.  No
network or filesystem access happens here; acquisition lives in
use_cases/site_scan.py.  Heuristics produce *indicators* for manual review,
not verdicts.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from html.parser import HTMLParser
from typing import Any, Optional

from ..domain.findings import Finding

FIN_KEYWORDS = (
    "profit",
    "spread",
    "amount",
    "deal",
    "arbitrag",
    "exchange",
    "trade",
    "bought",
    "sold",
    "pair",
    "yield",
    "earning",
)


FEED_WORDS = (
    "deal",
    "trade",
    "transaction",
    "recent",
    "last",
    "payout",
    "withdraw",
    "arbitrage",
)


LEGAL_HREF = re.compile(
    r"(terms|privacy|legal|imprint|impressum|condizion|terminos|termos|aviso|cookie|"
    r"disclaimer|risk|policy)",
    re.I,
)


LEGAL_COMMON = (
    "/terms",
    "/privacy",
    "/terms-of-service",
    "/privacy-policy",
    "/legal",
    "/about",
)


PERIODS = {
    "daily": r"(daily|per day|a day|/day|each day|every day|al giorno|giornalier|ogni giorno|diari|por dia|"
    r"por día|täglich|taeglich|par jour|quotidien)",
    "weekly": r"(weekly|per week|a week|/week|settiman|a settimana|semanal|por semana|wöchentlich|"
    r"hebdomadaire)",
    "monthly": r"(monthly|per month|a month|/month|al mese|mensil|mensual|por mês|por mes|monatlich|"
    r"par mois|mensuel)",
    "yearly": r"(yearly|annual|per year|a year|/year|all'anno|annuo|annual|por ano|por año|jährlich|par an)",
}


ANNUALISE = {"daily": 365, "weekly": 52, "monthly": 12, "yearly": 1}


GUARANTEE_RE = re.compile(
    r"(guarantee[sd]?|risk[- ]free|zero risk|no risk|100% safe|garantit\w+|"
    r"senza rischi\w*|nessun rischio|sin riesgo|garantizad\w+|sem risco|garantid\w+|"
    r"ohne risiko|sans risque)",
    re.I,
)


PRESSURE_RE = re.compile(
    r"(limited (?:time|spots|offer)|only \d+ (?:spots|places)|last chance|act now|"
    r"offerta limitata|ultimi posti|solo per oggi|oferta limitada|nur noch)",
    re.I,
)


REFERRAL_RE = re.compile(
    r"(referral|affiliate|invite|partner program|parrain|referid|indica|invita|"
    r"parceri|empfehl)",
    re.I,
)


PCT_RE = re.compile(r"(\d{1,3}(?:[.,]\d{1,2})?)\s?%")


SECURITY_HEADERS = {
    "content-security-policy": "CSP",
    "strict-transport-security": "HSTS",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}


# --------------------------------------------------------------------------- parsing HTML
class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.inline: list[str] = []
        self.links: list[str] = []
        self.text: list[str] = []
        self.title = ""
        self._skip = 0
        self._in_title = False
        self._cur: Optional[list[str]] = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._cur = []
            self._skip += 1
        elif tag == "style":
            self._skip += 1
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "script":
            self._skip = max(0, self._skip - 1)
            if self._cur is not None:
                self.inline.append("".join(self._cur))
                self._cur = None
        elif tag == "style":
            self._skip = max(0, self._skip - 1)
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._cur is not None:
            self._cur.append(data)
        elif self._in_title:
            self.title += data
        elif not self._skip:
            t = data.strip()
            if t:
                self.text.append(t)


def parse_html(html: str) -> _Page:
    p = _Page()
    try:
        p.feed(html)
    except (AssertionError, ValueError, TypeError):
        # malformed HTML: keep what was collected so far
        return p
    return p


def _snip(s: str, n: int = 220) -> str:
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= n else s[: n - 3] + "..."


# --------------------------------------------------------------------------- analisi JS
def analyze_js(name: str, code: str) -> dict:
    out: dict[str, Any] = {
        "file": name,
        "random_hits": [],
        "feed": [],
        "uploads": False,
    }
    for m in re.finditer(r"Math\.random\s*\(|crypto\.getRandomValues", code):
        a, b = max(0, m.start() - 300), min(len(code), m.end() + 300)
        win = code[a:b].lower()
        kws = sorted({k for k in FIN_KEYWORDS if k in win})
        if len(kws) >= 2:
            wide = code[max(0, m.start() - 1200) : m.end() + 1200].lower()
            posted = bool(
                re.search(
                    r"(method\s*:\s*['\"]post|\.post\s*\(|type\s*:\s*['\"]post|xmlhttprequest)",
                    wide,
                )
            ) and bool(re.search(r"(\.php|/api/|url\s*:)", wide))
            out["random_hits"].append(
                {
                    "offset": m.start(),
                    "keywords": kws,
                    "uploaded": posted,
                    "snippet": _snip(code[a:b]),
                }
            )
            out["uploads"] = out["uploads"] or posted
    for m in re.finditer(r"setInterval\s*\(", code):
        win = code[m.start() : m.start() + 900]
        if re.search(
            r"(fetch\s*\(|\.ajax\s*\(|xmlhttprequest|\$\.(?:get|post)|\.get\s*\()",
            win,
            re.I,
        ):
            for e in re.findall(
                r"""["'`]([\w./-]*(?:%s)[\w./?=&-]*)["'`]""" % "|".join(FEED_WORDS),
                win,
                re.I,
            ):
                if e not in out["feed"]:
                    out["feed"].append(e)
    return out


# --------------------------------------------------------------------------- analisi testo
def analyze_text(text: str) -> dict:
    rates: list[dict] = []
    seen = set()
    for m in PCT_RE.finditer(text):
        after = text[m.end() : m.end() + 45].lower()
        before = text[max(0, m.start() - 20) : m.start()].lower()
        best = None  # (distanza, periodo): vince la parola-periodo più vicina al numero
        for period, pat in PERIODS.items():
            ma = re.search(pat, after)
            if ma and (best is None or ma.start() < best[0]):
                best = (ma.start(), period)
            mb = None
            for mb in re.finditer(pat, before):
                pass
            if mb and (best is None or len(before) - mb.end() < best[0]):
                best = (len(before) - mb.end(), period)
        if best:
            period = best[1]
            v = float(m.group(1).replace(",", "."))
            if 0 < v <= 100 and (v, period) not in seen:
                seen.add((v, period))
                rates.append(
                    {
                        "rate": v,
                        "period": period,
                        "annual": round(v * ANNUALISE[period], 1),
                        "snippet": _snip(
                            text[max(0, m.start() - 50) : m.end() + 60], 140
                        ),
                    }
                )
    guarantees = sorted({m.group(1).lower() for m in GUARANTEE_RE.finditer(text)})[:5]
    pressure = sorted({m.group(1).lower() for m in PRESSURE_RE.finditer(text)})[:5]
    referral = []
    for m in REFERRAL_RE.finditer(text):
        seg = text[m.start() : m.end() + 90]
        p = PCT_RE.search(seg)
        if p and p.group(1) not in referral:
            referral.append(p.group(1) + "%")
    return {
        "rates": rates,
        "guarantees": guarantees,
        "pressure": pressure,
        "referral": referral[:4],
    }


def _cookie_issues(set_cookies: list[str]) -> list[str]:
    issues = []
    for c in set_cookies:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        miss = [
            a
            for a, k in (
                ("Secure", "secure"),
                ("HttpOnly", "httponly"),
                ("SameSite", "samesite"),
            )
            if k not in low
        ]
        if miss:
            issues.append(f"{name} ({', '.join(miss)})")
    return issues


# --------------------------------------------------------------------------- scansione
# Lingua dichiarata dalla pagina, o nei suoi URL/link (?lang=XX, /pt/, attributo <html lang="pt">), usata solo
# come INDIZIO (non prova) per sapere in quale registro verificare un identificativo societario trovato senza un
# codice paese esplicito. Mappatura volutamente limitata alle lingue che identificano un solo paese plausibile.
HTML_LANG_RE = re.compile(r"""<html[^>]*\blang\s*=\s*["']([a-zA-Z-]{2,10})["']""", re.I)


URL_LANG_RE = re.compile(
    r"""[?&]lang=([a-zA-Z]{2})\b|/(pt|it|es|fr|de|nl|pl|cs|el|sv|da|no|fi)(?:/|$)""",
    re.I,
)


LANG_TO_COUNTRY = {
    "pt": "PT",
    "it": "IT",
    "es": "ES",
    "fr": "FR",
    "de": "DE",
    "nl": "NL",
    "pl": "PL",
    "cs": "CZ",
    "el": "GR",
    "sv": "SE",
    "da": "DK",
    "no": "NO",
    "fi": "FI",
}


def detect_locale_hint(html: str, url: str) -> Optional[dict]:
    """{'lang': 'pt', 'country': 'PT', 'source': 'html_lang'|'url'} se trovato, altrimenti None. E' un indizio
    debole: una pagina in portoghese non prova che l'entita' sia portoghese, solo che vale la pena controllare
    quel registro per primo."""
    m = HTML_LANG_RE.search(html)
    if m:
        lang = m.group(1).split("-")[0].lower()
        if lang in LANG_TO_COUNTRY:
            return {
                "lang": lang,
                "country": LANG_TO_COUNTRY[lang],
                "source": "html_lang",
            }
    m = URL_LANG_RE.search(url)
    if m:
        lang = (m.group(1) or m.group(2) or "").lower()
        if lang in LANG_TO_COUNTRY:
            return {"lang": lang, "country": LANG_TO_COUNTRY[lang], "source": "url"}
    return None


# --------------------------------------------------------------------------- finding dal sito
OLD_PHP = re.compile(r"php/(\d+)\.(\d+)", re.I)


def site_findings(scan: dict) -> list[Finding]:
    fs: list[Finding] = []
    if not scan.get("status"):
        return fs
    t = scan.get("text", {})

    hits = scan.get("random_hits", [])
    if hits:
        kws = sorted({k for h in hits for k in h["keywords"]})
        files = sorted({h["file"] for h in hits})
        params = {"keywords": ", ".join(kws), "files": ", ".join(files[:4])}
        if scan.get("uploads") and len(kws) >= 3:
            fs.append(
                Finding(
                    "CODE_RANDOM_UPLOADED",
                    "critical",
                    "medium-high",
                    "interpretation",
                    "code",
                    "JavaScript pubblico (analisi statica)",
                    params,
                )
            )
        else:
            fs.append(
                Finding(
                    "CODE_RANDOM_DATA",
                    "high",
                    "medium",
                    "interpretation",
                    "code",
                    "JavaScript pubblico (analisi statica)",
                    params,
                )
            )
    if scan.get("feed"):
        fs.append(
            Finding(
                "CODE_FEED_POLLING",
                "medium",
                "medium",
                "interpretation",
                "code",
                "JavaScript pubblico (analisi statica)",
                {"endpoints": ", ".join(scan["feed"][:4])},
            )
        )

    rates = t.get("rates", [])
    big = [r for r in rates if r["annual"] >= 50]
    if big:
        top = max(big, key=lambda r: r["annual"])
        extreme = any(
            (r["period"] == "daily" and r["rate"] >= 1)
            or (r["period"] == "weekly" and r["rate"] >= 5)
            or (r["period"] == "monthly" and r["rate"] >= 10)
            for r in big
        )
        sev = "critical" if extreme else ("high" if top["annual"] >= 100 else "medium")
        fs.append(
            Finding(
                "ECO_HIGH_RETURN",
                sev,
                "medium",
                "interpretation",
                "economics",
                "Testo del sito",
                {
                    "rates": "; ".join(
                        f"{r['rate']:g}% {r['period']} (~{r['annual']:g}%/yr)"
                        for r in sorted(big, key=lambda r: -r["annual"])[:4]
                    )
                },
            )
        )
    ann = sorted({r["annual"] for r in rates})
    if len(ann) >= 2 and ann[-1] / max(ann[0], 0.01) >= 2:
        fs.append(
            Finding(
                "ECO_INCONSISTENT",
                "high",
                "medium",
                "interpretation",
                "economics",
                "Testo del sito",
                {
                    "rates": "; ".join(
                        f"{r['rate']:g}% {r['period']}" for r in rates[:5]
                    )
                },
            )
        )
    if t.get("guarantees"):
        fs.append(
            Finding(
                "ECO_GUARANTEED",
                "high",
                "medium-high",
                "fact",
                "economics",
                "Testo del sito",
                {"phrases": ", ".join(t["guarantees"])},
            )
        )
    if t.get("referral"):
        fs.append(
            Finding(
                "ECO_REFERRAL",
                "medium",
                "medium",
                "interpretation",
                "economics",
                "Testo del sito",
                {"pct": ", ".join(t["referral"])},
            )
        )
    if t.get("pressure"):
        fs.append(
            Finding(
                "ECO_PRESSURE",
                "low",
                "medium",
                "fact",
                "economics",
                "Testo del sito",
                {"phrases": ", ".join(t["pressure"])},
            )
        )

    cm = scan.get("company_mentions", {})
    if not cm.get("names") and not cm.get("ids"):
        fs.append(
            Finding(
                "ENT_NO_ENTITY",
                "high",
                "medium-high",
                "fact",
                "entity",
                "Testo del sito",
                {},
            )
        )

    legal = scan.get("legal_pages", [])
    thin = [x for x in legal if x["chars"] < 400]
    if not scan.get("legal_links_found") and not legal:
        fs.append(
            Finding(
                "WEB_LEGAL_MISSING",
                "high",
                "medium-high",
                "fact",
                "web",
                "Navigazione del sito",
                {},
            )
        )
    elif thin:
        fs.append(
            Finding(
                "WEB_LEGAL_THIN",
                "high",
                "high",
                "fact",
                "web",
                "Pagine legali",
                {
                    "pages": ", ".join(
                        f"{x['url']} ({x['chars']} car.)" for x in thin[:3]
                    )
                },
            )
        )

    server = " ".join(
        x for x in (scan.get("server", ""), scan.get("x_powered_by", "")) if x
    )
    m = OLD_PHP.search(server)
    if m and (int(m.group(1)), int(m.group(2))) < (8, 2):
        fs.append(
            Finding(
                "WEB_OLD_SERVER",
                "medium",
                "medium-high",
                "fact",
                "web",
                "Header HTTP",
                {"server": server},
            )
        )
    missing = [k for k, v in scan.get("security_headers", {}).items() if not v]
    if len(missing) >= 3:
        fs.append(
            Finding(
                "WEB_HEADERS_MISSING",
                "low",
                "high",
                "fact",
                "web",
                "Header HTTP",
                {"missing": ", ".join(missing)},
            )
        )
    cors = scan.get("cors", {})
    if cors.get("acao") == "*":
        sev = "medium" if cors.get("acac", "").lower() == "true" else "low"
        fs.append(
            Finding(
                "WEB_CORS",
                sev,
                "medium",
                "fact",
                "web",
                "Header HTTP",
                {"acao": cors["acao"], "acac": cors.get("acac") or "n/d"},
            )
        )
    if scan.get("cookie_issues"):
        fs.append(
            Finding(
                "WEB_COOKIES",
                "low",
                "high",
                "fact",
                "web",
                "Header HTTP",
                {"cookies": "; ".join(scan["cookie_issues"][:4])},
            )
        )
    return fs


MAX_ENDPOINTS = 80


MAX_PAGES = 12


MAX_BODY = 512 * 1024


STATIC_EXT = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|otf|eot|map|mp4|webm|mp3|pdf|zip)(?:$|\?)",
    re.I,
)


DENY = re.compile(
    r"(?i)(log(?:out|off)|sign(?:out|off)|delete|remove|cancel|withdraw|transfer|confirm|approve|reset|"
    r"unsubscribe|activate|admin|upload|checkout|send|exec|drop|clear)"
)


PAGE_HINT = re.compile(
    r"(?i)(deposit|wallet|invest|fund|plan|pricing|faq|how|about|contact|payment|stak|earn|finance|"
    r"topup|recharge|address|terms|legal|privacy|account|profile|kyc|verif|arbitr|trad|order|"
    r"histor|statement|report|dashboard|return|profit|yield)"
)


# categorie di campi "interessanti" nella risposta di un endpoint, per nome di chiave JSON o parola nel testo.
# Servono solo a segnalare all'analista dove guardare: non provano che i dati siano reali o utilizzabili.
FIELD_CATEGORIES: dict[str, re.Pattern] = {
    "wallet_saldo": re.compile(
        r"(?i)\b(balance|saldo|available_balance|wallet_balance|deposit_address|"
        r"withdraw(?:al)?|prelievo|deposito)\b"
    ),
    "transazioni": re.compile(
        r"(?i)\b(transactions?|transfers?|movements?|tx_?hash|txid|movimenti)\b"
    ),
    "arbitraggio_trading": re.compile(
        r"(?i)\b(arbitrage|arbitraggio|trade|trading|order_?book|exchange_?rate|"
        r"spread|pair)\b"
    ),
    "rendimenti_commissioni": re.compile(
        r"(?i)\b(profit|rendimento|yield|roi|interest_?rate|commission|fee|"
        r"referral|bonus)\b"
    ),
    "account_profilo": re.compile(
        r"(?i)\b(account_?id|user_?id|username|email|kyc|verification|profile|"
        r"full_?name)\b"
    ),
    "cronologia_statistiche": re.compile(
        r"(?i)\b(history|statement|report|stats?|total_(?:deposit|profit|"
        r"volume)|daily_)\b"
    ),
}


AUTH_HINT = re.compile(
    r"(?i)\b(sign[\s_-]?in|log[\s_-]?in|unauthorized|unauthenticated|authentication required|"
    r"accesso richiesto|effettua il login)\b"
)


# chiamate di rete nel JavaScript: fetch / axios / $.get / $.getJSON / $http.get
CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.get)?|\$\.(?:get|getJSON|ajax)|\$http\.get|"""
    r"""(?:api|http|client|rest|service|backend)\w*\.get)\s*\(\s*(['"`])([^'"`\s]{2,200})\1""",
    re.I,
)


URL_KEY_RE = re.compile(r"""\burl\s*:\s*(['"`])([^'"`\s]{2,200})\1""")


LITERAL_RE = re.compile(
    r"""(['"`])((?:https?:)?//[^'"`\s]{3,200}|/[A-Za-z0-9_\-./]*(?:api|ajax|json|wallet|deposit|finance|payment|address|config|settings)[A-Za-z0-9_\-./?=&]*|[A-Za-z0-9_\-./]+\.(?:php|json|aspx?|do)(?:\?[A-Za-z0-9_=&%.\-]*)?)\1"""
)


# Un nome di chiave come "url:" o una chiamata .get(...) non bastano: il valore va comunque validato come percorso
# plausibile. Senza questo, framework interni (es. Next.js) che usano "url" o ".get(...)" per cose che non sono
# URL (nomi di header, chiavi di cache, placeholder di template literal "${...}") venivano scambiati per endpoint.
# La validazione vera e propria (_looks_like_path) e' definita più sotto, insieme a BAD_CANDIDATE/PATH_EXT_RE.
WRITE_KEY = re.compile(
    r"""(?i)\b(?:type|method)\s*:\s*['"](?:post|put|delete|patch)['"]"""
)


WRITE_CALLEE = re.compile(r"(?i)(?:\.|\b)(?:post|put|delete|patch)\s*$")


WRITE_OPEN = re.compile(r"""(?i)^\(\s*['"](?:post|put|delete|patch)['"]""")


def _call_span(code: str, pos: int) -> Optional[tuple[int, int]]:
    """Intervallo della chiamata di funzione `f( ... )` che contiene la posizione `pos` (None se non e' in una chiamata)."""
    depth, i = 0, pos - 1
    start = None
    while i >= max(0, pos - 400):
        ch = code[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                start = i
                break
            depth -= 1
        i -= 1
    if start is None:
        return None
    depth, j = 0, start
    while j < min(len(code), start + 800):
        if code[j] == "(":
            depth += 1
        elif code[j] == ")":
            depth -= 1
            if depth == 0:
                return start, j
        j += 1
    return start, min(len(code), start + 800)


def _is_write(code: str, pos: int) -> bool:
    """True se il letterale in `pos` e' argomento di una chiamata di scrittura (post/put/delete/patch, type/method: POST, open('POST'))."""
    span = _call_span(code, pos)
    if span is None:
        return bool(
            re.search(
                r"(?i)\b(?:post|put|delete|patch)\b[^;\n]{0,30}$",
                code[max(0, pos - 40) : pos],
            )
        )
    start, end = span
    body = code[start : end + 1]
    return bool(
        WRITE_CALLEE.search(code[max(0, start - 25) : start])
        or WRITE_KEY.search(body)
        or WRITE_OPEN.search(body)
    )


def _host(u: str) -> str:
    return urllib.parse.urlparse(u).netloc.lower().removeprefix("www.")


BAD_CANDIDATE = re.compile(r"\$\{|`")  # frammento di template literal non risolto


PATH_EXT_RE = re.compile(r"\.(?:php|json|aspx?|do)(?:\?|$)", re.I)


def _looks_like_path(cand: str) -> bool:
    """Un candidato e' richiesto solo se somiglia davvero a un URL/percorso: scarta nomi di header HTTP
    (es. 'content-type', 'X-Vinext-Rsc-...'), chiavi generiche e placeholder di template literal irrisolti,
    che una qualsiasi chiamata .get() di un Map/Headers/URLSearchParams puo' restituire come falso positivo."""
    if BAD_CANDIDATE.search(cand):
        return False
    if cand.startswith(("http://", "https://", "//", "/")):
        return True
    return bool(PATH_EXT_RE.search(cand))


def endpoint_candidates(code: str) -> list[str]:
    """Percorsi/URL citati nel codice che sembrano richieste di lettura. Se il contesto lascia pensare a una scrittura
    (POST/PUT/DELETE/PATCH nelle vicinanze) il candidato viene scartato: nel dubbio non si richiede."""
    out: list[str] = []
    for rx in (CALL_RE, URL_KEY_RE, LITERAL_RE):
        for m in rx.finditer(code):
            cand = m.group(2)
            if not _looks_like_path(cand) or _is_write(code, m.start(2)):
                continue
            if cand not in out:
                out.append(cand)
    return out


def _acceptable(full: str, base_host: str, seen: set[str]) -> bool:
    pu = urllib.parse.urlparse(full)
    if pu.scheme not in ("http", "https") or _host(full) != base_host:
        return False
    key = pu.path + ("?" + pu.query if pu.query else "")
    if (
        full in seen
        or not pu.path
        or pu.path == "/"
        or STATIC_EXT.search(key)
        or DENY.search(key)
    ):
        return False
    return True


def _looks_textual(r) -> bool:
    ct = r.headers.get("content-type", "").lower()
    if any(k in ct for k in ("json", "text", "xml", "javascript")):
        return True
    return r.body[:1] in (b"{", b"[", b"<")


def _json_keys(body: bytes, depth: int = 0, out: Optional[set] = None) -> set:
    """Nomi di chiave in un JSON (ricorsivo, profondita' limitata). Ritorna un insieme vuoto se non e' JSON valido."""
    out = set() if out is None else out
    if depth == 0:
        try:
            obj = json.loads(body)
        except (ValueError, TypeError):
            return out
    else:
        obj = body
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(str(k))
            if depth < 4:
                _json_keys(v, depth + 1, out)
    elif isinstance(obj, list):
        for v in obj[:20]:
            if depth < 4:
                _json_keys(v, depth + 1, out)
    return out


def categorize_response(body: bytes) -> dict:
    """Riconosce campi interessanti in una risposta (JSON: per nome di chiave; altrimenti: parole nel testo).
    Ritorna {'fields': [...], 'categories': [...], 'auth_required': bool}. Un'etichetta riconosciuta e' un indicatore,
    non una prova che l'endpoint contenga dati finanziari reali o utilizzabili."""
    keys = _json_keys(body)
    try:
        text = body.decode("utf-8", "ignore")
    except Exception:
        text = ""
    haystack = " ".join(keys) if keys else text[:4000]
    fields, cats = [], []
    for cat, rx in FIELD_CATEGORIES.items():
        hit = rx.search(haystack)
        if hit:
            cats.append(cat)
            fields.append(hit.group(0))
    return {
        "fields": sorted(set(fields)),
        "categories": cats,
        "auth_required": bool(AUTH_HINT.search(text[:2000])),
    }
