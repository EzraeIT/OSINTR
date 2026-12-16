"""Pure content/infrastructure analysis helpers ported from the legacy monolith.

No I/O happens here: functions receive text, headers or cookies and return
plain data, so they can be unit-tested offline and reused by scanners.
"""

from __future__ import annotations
from .html_text import html_to_text

import re
from html.parser import HTMLParser
from typing import Any, Iterable, Mapping
from urllib.parse import unquote, urljoin, urlsplit

try:  # optional dependency, kept optional as in the legacy runtime
    import phonenumbers
    from phonenumbers import carrier, geocoder
    from phonenumbers import timezone as pn_timezone

    HAVE_PHONENUMBERS = True
except ImportError:  # pragma: no cover - exercised only without the extra
    phonenumbers = None  # type: ignore[assignment]
    HAVE_PHONENUMBERS = False


COMMON_ADDITIONAL_PATHS = [
    "/contact",
    "/contact-us",
    "/contatti",
    "/contato",
    "/contactenos",
    "/about",
    "/about-us",
    "/chi-siamo",
    "/sobre",
    "/sobre-nos",
    "/quem-somos",
    "/terms",
    "/termos",
    "/termini",
    "/privacy",
    "/privacy-policy",
]


def is_junk_email(email: str) -> bool:
    """Filtra email che non sono contatti reali: pixel di tracciamento/monitoraggio
    (es. Sentry error-tracking, formato hash a 32 caratteri), placeholder di template
    ('exemplo@meusite.com', 'example@example.com', ecc.)."""
    local = email.split("@")[0].lower()
    domain = email.split("@")[1].lower() if "@" in email else ""
    if re.fullmatch(r"[0-9a-f]{28,36}", local):  # hash tipico di pixel di tracciamento
        return True
    if any(
        k in domain
        for k in (
            "sentry.io",
            "sentry-next",
            "wixpress.com",
            "example.com",
            "meusite.com",
        )
    ):
        return True
    if local in ("exemplo", "example", "test", "lorem", "dummy", "placeholder"):
        return True
    return False


def extract_emails_clean(text: str) -> list[str]:
    raw = re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text)
    return sorted(set(e for e in raw if not is_junk_email(e)))


# Host esatti -> piattaforma. Il confronto avviene sull'host parsato,
# mai per sottostringa: "max.com" non e' x.com e "notinstagram.com"
# non e' instagram.com.
_SOCIAL_HOSTS = {
    "twitter.com": "twitter_x",
    "x.com": "twitter_x",
    "instagram.com": "instagram",
    "github.com": "github",
    "youtube.com": "youtube",
    "tiktok.com": "tiktok",
    "linkedin.com": "linkedin_company",
    "facebook.com": "facebook",
    "t.me": "telegram",
    "telegram.me": "telegram",
    "reddit.com": "reddit",
}

# Segmenti riservati/di servizio: non sono handle ufficiali. Senza
# questa lista facebook.com/groups, instagram.com/accounts o
# github.com/login diventavano "profili" e inquinavano la cascata.
_SOCIAL_RESERVED = {
    "twitter_x": {
        "about", "account", "compose", "download", "explore", "hashtag",
        "help", "home", "i", "intent", "jobs", "login", "logout",
        "messages", "notifications", "privacy", "search", "settings",
        "share", "signup", "tos",
    },
    "instagram": {
        "about", "accounts", "api", "challenge", "developer", "direct",
        "download", "explore", "legal", "oauth", "p", "privacy", "reel",
        "reels", "stories", "tv", "web",
    },
    "github": {
        "about", "account", "apps", "codespaces", "collections",
        "contact", "dashboard", "enterprise", "events", "explore",
        "features", "gist", "issues", "join", "login", "logout",
        "marketplace", "new", "notifications", "organizations", "orgs",
        "pricing", "pulls", "search", "security", "settings", "signup",
        "site", "sponsors", "topics", "trending",
    },
    "facebook": {
        "about", "ads", "business", "campaign", "dialog", "events",
        "gaming", "groups", "help", "home", "login", "marketplace",
        "messages", "notifications", "pages", "people", "plugins",
        "policies", "privacy", "profile.php", "public", "search",
        "settings", "share", "sharer", "sharer.php", "signup", "watch",
    },
    "telegram": {
        "addstickers", "blog", "faq", "iv", "joinchat", "proxy", "s",
        "share", "socks",
    },
    "reddit": {
        "about", "account", "advertising", "best", "community", "help",
        "hot", "login", "new", "popular", "r", "register", "rising",
        "search", "settings", "submit", "top", "user", "users",
    },
}

_SOCIAL_HANDLE_RULES = {
    "twitter_x": re.compile(r"^[A-Za-z0-9_]{1,15}$"),
    "instagram": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._]{0,28}[A-Za-z0-9_])?$"),
    "github": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$"),
    "youtube": re.compile(r"^[A-Za-z0-9._-]{3,30}$"),
    "tiktok": re.compile(r"^[A-Za-z0-9._]{2,24}$"),
    "linkedin_company": re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{1,99}$"),
    "facebook": re.compile(r"^[A-Za-z0-9.]{5,50}$"),
    "telegram": re.compile(r"^[A-Za-z][A-Za-z0-9_]{4,31}$"),
    "reddit": re.compile(r"^[A-Za-z0-9_-]{3,20}$"),
}

# Handle noti come boilerplate di piattaforme/librerie, non account reali del sito -
# compaiono spesso nel codice JS/widget di siti costruiti con questi builder (es. Wix
# inserisce riferimenti al proprio account "wix" su GitHub in ogni sito che ospita).
KNOWN_PLATFORM_NOISE = {
    "github": {"wix", "wix-private", "wixplosives", "vercel", "netlify", "squarespace"},
    "twitter_x": {"bolt", "wix", "squarespace", "wordpressdotcom", "shopify"},
}

_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)


class _SocialLinkParser(HTMLParser):
    """Raccoglie href/content fuori da script/style, senza eseguire HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.casefold()
        if lowered in {"script", "style", "noscript", "template"}:
            self._skip += 1
            return
        if self._skip:
            return
        attributes = {name.casefold(): value or "" for name, value in attrs}
        for attribute in ("href", "content"):
            value = attributes.get(attribute, "").strip()
            if value:
                self.urls.extend(_URL_IN_TEXT_RE.findall(value))
                if value.casefold().startswith(("http://", "https://", "//")):
                    self.urls.append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() in {"script", "style", "noscript", "template"} and self._skip:
            self._skip -= 1


def _social_handle_from_url(url: str) -> tuple[str, str] | None:
    candidate = str(url or "").strip().rstrip(".,;:!?")
    if candidate.startswith("//"):
        candidate = "https:" + candidate
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").casefold().removeprefix("www.")
        # Credenziali nell'URL e porte non standard sono segnali di
        # link costruiti/ostili, non profili ufficiali da seguire.
        if parts.scheme.casefold() not in {"http", "https"} or parts.username or parts.password:
            return None
        if parts.port not in {None, 80, 443}:
            return None
    except ValueError:
        return None
    platform = _SOCIAL_HOSTS.get(host)
    if not platform:
        return None
    segments = [unquote(segment).strip() for segment in parts.path.split("/") if segment]
    if not segments:
        return None
    first = segments[0].casefold()
    handle = ""
    if platform == "youtube":
        if first.startswith("@"):
            handle = segments[0][1:]
        elif first in {"channel", "c", "user"} and len(segments) > 1:
            handle = segments[1]
        else:
            return None
    elif platform == "tiktok":
        if not first.startswith("@"):
            return None
        handle = segments[0][1:]
    elif platform == "linkedin_company":
        if first != "company" or len(segments) < 2:
            return None
        handle = segments[1]
    elif platform == "reddit":
        if first in {"user", "u"} and len(segments) > 1:
            handle = segments[1]
        else:
            return None
    elif platform == "facebook" and first == "pages":
        # facebook.com/pages/<nome>/<id>: il nome da solo non e' un
        # handle univoco; non trasformarlo in username da pivotare.
        return None
    else:
        handle = segments[0].lstrip("@")
    handle = handle.strip().rstrip(".,;:!?")
    if handle.casefold() in _SOCIAL_RESERVED.get(platform, set()):
        return None
    if ".." in handle or not _SOCIAL_HANDLE_RULES[platform].match(handle):
        return None
    if handle.casefold() in KNOWN_PLATFORM_NOISE.get(platform, set()):
        return None
    return platform, handle


def extract_social_media_links(text: str) -> dict[str, list[str]]:
    """Handle social dichiarati dal sito, da href reali e testo visibile.

    I link footer sono spesso solo icone: l'URL sta nell'attributo
    ``href``, non nel testo. Script/style/noscript/template restano
    esclusi (boilerplate builder). Host e percorsi di servizio sono
    validati esattamente; share/intent/groups/login non sono profili.
    Deduplica case-insensitive mantenendo l'ordine di apparizione.
    """
    raw = str(text or "")
    urls: list[str] = []
    parser = _SocialLinkParser()
    try:
        parser.feed(raw)
        parser.close()
        urls.extend(parser.urls)
    except Exception:
        pass
    urls.extend(_URL_IN_TEXT_RE.findall(html_to_text(raw)))

    found: dict[str, list[str]] = {}
    seen: dict[str, set[str]] = {}
    for url in urls:
        parsed = _social_handle_from_url(url)
        if not parsed:
            continue
        platform, handle = parsed
        key = handle.casefold()
        if key in seen.setdefault(platform, set()):
            continue
        seen[platform].add(key)
        bucket = found.setdefault(platform, [])
        if len(bucket) < 3:
            bucket.append(handle)
    return found


CRYPTO_ADDRESS_PATTERNS = {
    "bitcoin": re.compile(r"\b(bc1[a-z0-9]{25,90}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "ethereum": re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    "tron": re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b"),
}
_CHAIN_ALIASES = {"bitcoin": "btc", "ethereum": "evm", "solana": "sol"}


def extract_crypto_addresses(text: str, max_per_chain: int = 50) -> dict[str, list[str]]:
    """Estrae wallet checksum-validi di tutte le famiglie supportate.

    Chiavi = famiglia (evm/btc/ltc/tron/doge/sol/xrp/xlm). Solana solo
    con contesto esplicito (vedi addresses.find_addresses): una stringa
    base58 generica non diventa wallet per somiglianza.
    """
    from .addresses import find_addresses
    found: dict[str, list[str]] = {}
    for hit in find_addresses(text or ""):
        bucket = found.setdefault(hit.family, [])
        if hit.address not in bucket and len(bucket) < max_per_chain:
            bucket.append(hit.address)
    return {chain: sorted(values) for chain, values in sorted(found.items())}

CNPJ_PATTERN = re.compile(r"\b(?:\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\d{14})\b")
# prefissi paese UE più comuni per intercettare Partite IVA nel testo (IT prioritario
# visto il contesto, ma copre anche altri stati membri per riuso futuro dello script)
PIVA_PATTERN = re.compile(
    r"\b(?:IT|DE|FR|ES|NL|BE|PT|AT|PL|SE|DK|FI|IE|GR|CZ|RO|HU|BG|HR|SK|SI|LT|LV|EE|LU|MT|CY)\d{8,12}\b"
)


def extract_company_ids(text: str) -> dict[str, list[str]]:
    """Estrae CNPJ (Brasile) e Partite IVA (Italia/UE) dal testo della pagina -
    tipicamente presenti nei footer dei siti per obbligo di trasparenza legale."""
    from ..domain.targets import is_valid_cnpj

    cnpj_matches = sorted(
        {match for match in CNPJ_PATTERN.findall(text) if is_valid_cnpj(match)}
    )
    piva_matches = sorted(set(PIVA_PATTERN.findall(text)))
    result = {}
    if cnpj_matches:
        result["cnpj"] = cnpj_matches[:3]
    if piva_matches:
        result["piva"] = piva_matches[:3]
    return result


TECH_SIGNATURES: dict[str, dict[str, Any]] = {
    # CMS / e-commerce
    "WordPress": {
        "html": [r"wp-content/", r"wp-includes/", r'name="generator"[^>]*WordPress']
    },
    "WooCommerce": {"html": [r"woocommerce"]},
    "Elementor": {"html": [r"elementor"]},
    "Joomla": {"html": [r"/media/jui/", r'name="generator"[^>]*Joomla']},
    "Drupal": {
        "html": [r"Drupal\.settings", r"/sites/default/files/"],
        "headers": [("X-Generator", "Drupal")],
    },
    "Shopify": {
        "html": [r"cdn\.shopify\.com", r"Shopify\.theme"],
        "headers": [("X-Shopify-Stage", "")],
    },
    "Wix": {"html": [r"wix\.com", r"wixstatic\.com"]},
    "Squarespace": {"html": [r"squarespace\.com", r"static1\.squarespace\.com"]},
    "Magento": {"html": [r"Mage\.Cookies", r"/skin/frontend/"]},
    "PrestaShop": {"html": [r"PrestaShop"]},
    # infrastruttura / CDN
    "Cloudflare": {"headers": [("Server", "cloudflare"), ("CF-Ray", "")]},
    "AWS CloudFront": {"headers": [("Via", "CloudFront"), ("X-Amz-Cf-Id", "")]},
    "Nginx": {"headers": [("Server", "nginx")]},
    "Apache": {"headers": [("Server", "Apache")]},
    "Vercel": {"headers": [("Server", "Vercel"), ("X-Vercel-Id", "")]},
    "Netlify": {"headers": [("Server", "Netlify")]},
    # frontend frameworks
    "React": {"html": [r"__REACT_DEVTOOLS", r"data-reactroot", r"react-dom"]},
    "Vue.js": {"html": [r"__vue__", r"vue\.js", r"data-v-[a-f0-9]{8}"]},
    "Angular": {"html": [r"ng-version", r"angular\.js"]},
    "jQuery": {"html": [r"jquery(?:\.min)?\.js"]},
    # analytics / marketing / captcha
    "Google Analytics": {
        "html": [r"google-analytics\.com/analytics\.js", r"gtag\('config'"]
    },
    "Google Tag Manager": {"html": [r"googletagmanager\.com/gtm\.js"]},
    "Facebook Pixel": {"html": [r"connect\.facebook\.net.*fbevents\.js"]},
    "Hotjar": {"html": [r"static\.hotjar\.com"]},
    "reCAPTCHA": {"html": [r"google\.com/recaptcha"]},
    "Cloudflare Turnstile": {"html": [r"challenges\.cloudflare\.com/turnstile"]},
    "HubSpot": {"html": [r"js\.hs-scripts\.com", r"hubspot"]},
    "Mailchimp": {"html": [r"chimpstatic\.com"]},
    # pagamenti
    "Stripe": {"html": [r"js\.stripe\.com"]},
    "PayPal": {"html": [r"paypal\.com/sdk/js", r"paypalobjects\.com"]},
    # TECHINT ampliamento (12 dicembre 2026, v0.5.0): firme da header,
    # cookie, meta generator e HTML gia' raccolti, nessuna richiesta
    # aggiuntiva. Pattern specifici per evitare falsi positivi.
    "Next.js": {"html": [r"__NEXT_DATA__", r"/_next/static/"]},
    "Nuxt": {"html": [r"__NUXT__", r"/_nuxt/"]},
    "Laravel": {
        "html": [r"laravel_session"],
        "cookie": ["laravel_session"],
        "headers": [("X-Powered-By", "Laravel")],
    },
    "Django": {
        "html": [r"csrfmiddlewaretoken"],
        "cookie": ["csrftoken", "django_language"],
    },
    "Ruby on Rails": {
        "html": [r"csrf-param.*authenticity_token", r"data-turbolinks"],
        "headers": [("X-Powered-By", "Phusion Passenger")],
    },
    "ASP.NET": {
        "headers": [("X-Powered-By", "ASP.NET"), ("X-AspNet-Version", "")],
        "cookie": ["ASP.NET_SessionId"],
    },
    "Express": {"headers": [("X-Powered-By", "Express")]},
    "IIS": {"headers": [("Server", "Microsoft-IIS")]},
    "LiteSpeed": {"headers": [("Server", "LiteSpeed")]},
    "OpenResty": {"headers": [("Server", "openresty")]},
    "Akamai": {
        "headers": [("Server", "AkamaiGHost"), ("X-Akamai-Transformed", "")]
    },
    "Fastly": {"headers": [("X-Served-By", "cache-"), ("Via", "varnish")]},
    "Sucuri": {"headers": [("X-Sucuri-ID", ""), ("Server", "Sucuri")]},
    "Ghost": {
        "html": [r'name="generator"[^>]*Ghost', r"ghost\.io"],
    },
    "Webflow": {
        "html": [r"data-wf-page", r"webflow\.com"],
        "headers": [("X-Powered-By", "Webflow")],
    },
    "BigCommerce": {"html": [r"bigcommerce\.com", r"cdn11\.bigcommerce"]},
    "Divi": {"html": [r"et_pb_", r"Divi"]},
    "Yoast SEO": {"html": [r"yoast-schema-graph", r"Yoast SEO"]},
    "Intercom": {"html": [r"widget\.intercom\.io", r"intercomSettings"]},
    "Zendesk": {"html": [r"static\.zdassets\.com", r"zendesk\.com/embeddable"]},
    "Crisp": {"html": [r"client\.crisp\.chat"]},
    "Tawk.to": {"html": [r"embed\.tawk\.to"]},
    "Matomo": {"html": [r"matomo\.js", r"piwik\.js", r"_paq\.push"]},
    "Plausible": {"html": [r"plausible\.io/js"]},
    "Microsoft Clarity": {"html": [r"clarity\.ms/tag"]},
    "TikTok Pixel": {"html": [r"analytics\.tiktok\.com", r"ttq\.load"]},
    "LinkedIn Insight": {"html": [r"snap\.licdn\.com", r"_linkedin_partner_id"]},
    "Sentry": {"html": [r"browser\.sentry-cdn\.com", r"Sentry\.init"]},
    "hCaptcha": {"html": [r"hcaptcha\.com/1/api\.js", r"h-captcha"]},
    "Klarna": {"html": [r"klarna\.com", r"klarnacdn"]},
    "Adyen": {"html": [r"checkoutshopper-live\.adyen\.com", r"adyen\.com"]},
    "Mollie": {"html": [r"js\.mollie\.com"]},
    "Google Fonts": {"html": [r"fonts\.googleapis\.com"]},
    "Bootstrap": {"html": [r"bootstrap(?:\.min)?\.(?:css|js)"]},
    "Tailwind CSS": {"html": [r"tailwindcss", r"cdn\.tailwindcss\.com"]},
    "AMP": {"html": [r"<html[^>]+(?:amp|⚡)[\s>]", r"cdn\.ampproject\.org"]},
}

COMMON_TLDS_FOR_PERMUTATION = [
    "com",
    "net",
    "org",
    "info",
    "tech",
    "online",
    "site",
    "xyz",
    "biz",
]
HOMOGLYPH_SUBSTITUTIONS = {"o": "0", "i": "1", "l": "1", "e": "3", "a": "4", "s": "5"}


def generate_domain_permutations(domain: str, max_permutations: int = 25) -> list[str]:
    """Genera varianti plausibili del dominio (typosquat) da verificare: cambio TLD,
    trattini aggiunti/rimossi, omoglifi comuni, parole aggiuntive tipiche (support,
    official, secure, login). Ispirato a dnstwist ma implementato leggero, senza
    dipendenze esterne, per restare compatibile con iSH."""
    parts = domain.rsplit(".", 1)
    if len(parts) != 2:
        return []
    name, original_tld = parts
    candidates = set()

    # variazione TLD
    for tld in COMMON_TLDS_FOR_PERMUTATION:
        if tld != original_tld:
            candidates.add(f"{name}.{tld}")

    # trattini aggiunti/rimossi
    if "-" in name:
        candidates.add(f"{name.replace('-', '')}.{original_tld}")
    else:
        for i in range(1, len(name)):
            candidates.add(f"{name[:i]}-{name[i:]}.{original_tld}")

    # omoglifi comuni (una sostituzione alla volta, per restare plausibili)
    for i, ch in enumerate(name):
        if ch in HOMOGLYPH_SUBSTITUTIONS:
            variant = name[:i] + HOMOGLYPH_SUBSTITUTIONS[ch] + name[i + 1 :]
            candidates.add(f"{variant}.{original_tld}")

    # parole aggiuntive tipiche delle campagne di phishing/squat
    for suffix in ("-support", "-official", "-secure", "-login", "-app"):
        candidates.add(f"{name}{suffix}.{original_tld}")
        candidates.add(f"{name}{suffix}.com")

    candidates.discard(domain)
    return sorted(candidates)[:max_permutations]


def generate_reverse_image_search_links(image_urls: list[str]) -> list[dict[str, str]]:
    """Prepara i link diretti per la reverse image search sui principali motori.
    Non automatizziamo la ricerca stessa (violerebbe i ToS di questi servizi se fatto
    via script) - i link sono pronti per un tap manuale, puntano direttamente
    all'immagine trovata sul sito."""
    links = []
    for url in image_urls[:5]:
        links.append(
            {
                "image": url,
                "google_lens": f"https://lens.google.com/uploadbyurl?url={url}",
                "yandex": f"https://yandex.com/images/search?rpt=imageview&url={url}",
                "tineye": f"https://tineye.com/search?url={url}",
            }
        )
    return links


def _convert_gps_to_decimal(gps_coord: Any, gps_ref: str) -> float | None:
    """Converte le coordinate EXIF (formato gradi/minuti/secondi) in decimale."""
    try:
        d, m, s = [float(x.num) / float(x.den) for x in gps_coord.values]
        decimal = d + (m / 60.0) + (s / 3600.0)
        if gps_ref in ("S", "W"):
            decimal = -decimal
        return round(decimal, 6)
    except Exception:
        return None


def extract_phone_numbers(text: str, max_results: int = 5) -> list[str]:
    """Extract valid international phone numbers (explicit ``+`` prefix only)."""
    if not HAVE_PHONENUMBERS:
        return []
    found = set()
    try:
        for match in phonenumbers.PhoneNumberMatcher(text, None):
            if phonenumbers.is_valid_number(match.number):
                found.add(
                    phonenumbers.format_number(
                        match.number, phonenumbers.PhoneNumberFormat.E164
                    )
                )
    except (ValueError, TypeError, phonenumbers.NumberParseException):
        return sorted(found)[:max_results]
    return sorted(found)[:max_results]


def detect_technologies(
    headers: Mapping[str, str], set_cookies: Iterable[str], text: str
) -> list[str]:
    """Wappalyzer-like detection from headers, cookies and HTML (no extra I/O)."""
    found = set()
    headers_lower = {str(k).lower(): v for k, v in headers.items()}
    cookies_str = "; ".join(set_cookies)
    html = text[:200000]
    for tech, sig in TECH_SIGNATURES.items():
        matched = False
        for header_name, substring in sig.get("headers", []):
            val = headers_lower.get(header_name.lower())
            if val and (substring == "" or substring.lower() in val.lower()):
                matched = True
                break
        if not matched:
            for pattern in sig.get("html", []):
                if re.search(pattern, html, re.I):
                    matched = True
                    break
        if not matched and "cookie" in sig:
            for substring in sig.get("cookie", []):
                if substring.lower() in cookies_str.lower():
                    matched = True
                    break
        if matched:
            found.add(tech)
    return sorted(found)


def extract_spf_ips(txt_records: Iterable[str]) -> dict[str, list[str]]:
    """Extract ip4/ip6 and include mechanisms from SPF TXT records."""
    spf_ips = set()
    includes = set()
    for txt in txt_records:
        if "v=spf1" not in txt:
            continue
        spf_ips.update(re.findall(r"ip4:(\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?)", txt))
        spf_ips.update(re.findall(r"ip6:([0-9a-fA-F:]+(?:/\d+)?)", txt))
        includes.update(re.findall(r"include:(\S+)", txt))
    return {"ips": sorted(spf_ips), "includes": sorted(includes)}


def parse_robots(text: str) -> dict[str, Any]:
    """Return the robots.txt sample and declared sitemaps."""
    return {
        "robots_txt": text[:2000],
        "sitemaps_declared": re.findall(r"(?i)sitemap:\s*(\S+)", text),
    }


def extract_generator_meta(html: str) -> str | None:
    gen = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html, re.I
    )
    return gen.group(1) if gen else None


def extract_page_assets(base_url: str, html: str) -> tuple[set[str], set[str]]:
    """Image and PDF URLs referenced by a page, resolved against ``base_url``.

    Con beautifulsoup4 legge gli attributi veri (anche srcset/href con
    virgolette singole o senza); senza, regex storica.
    """
    try:
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(html or "", "html.parser")
        images = {
            urljoin(base_url, str(tag["src"]))
            for tag in soup.find_all("img")
            if tag.get("src")
        }
        pdfs = {
            urljoin(base_url, str(tag["href"]))
            for tag in soup.find_all("a")
            if tag.get("href") and str(tag["href"]).lower().split("?")[0].endswith(".pdf")
        }
        return images, pdfs
    except Exception:
        pass
    images = {
        urljoin(base_url, i) for i in re.findall(r'<img[^>]+src=["\']([^"\']+)', html)
    }
    pdfs = {
        urljoin(base_url, p)
        for p in re.findall(r'href=["\']([^"\']+\.pdf)["\']', html, re.I)
    }
    return images, pdfs


def gps_to_decimal(gps_coord: Any, gps_ref: str) -> float | None:
    return _convert_gps_to_decimal(gps_coord, gps_ref)


PHONE_TYPE_LABELS = {
    0: "Fisso (linea fissa)",
    1: "Mobile",
    2: "Fisso o mobile (ambiguo)",
    3: "Numero verde (toll-free)",
    4: "Tariffa premium (a pagamento maggiorato)",
    5: "Tariffa condivisa",
    6: "VoIP (voce su internet - es. Skype, servizi VoIP)",
    7: "Segreteria telefonica personale",
    8: "Cercapersone",
    9: "UAN (numero aziendale univoco - tipico di call center/business)",
    10: "Numero personale (servizio di reindirizzamento personale)",
    27: "Non classificabile",
    99: "Sconosciuto",
}

# tipi che indicano tipicamente un uso "business"/organizzativo piuttosto che un privato
BUSINESS_LIKE_TYPES = {3, 4, 5, 6, 9}


def analyze_phone(number: str) -> dict[str, Any]:
    if not HAVE_PHONENUMBERS:
        return {
            "error": "libreria 'phonenumbers' non installata (pip install phonenumbers)"
        }
    try:
        parsed = phonenumbers.parse(number, None)
        type_code = phonenumbers.number_type(parsed)
        return {
            "engine": "phonenumbers",
            "region_code": phonenumbers.region_code_for_number(parsed),
            "valid": phonenumbers.is_valid_number(parsed),
            "possible": phonenumbers.is_possible_number(parsed),
            "country_code": parsed.country_code,
            # Stringa: l'intero perderebbe lo zero iniziale dei fissi IT.
            "national_number": ("0" * (parsed.number_of_leading_zeros if parsed.italian_leading_zero else 0)) + str(parsed.national_number),
            "region": geocoder.description_for_number(parsed, "it"),
            "carrier": carrier.name_for_number(parsed, "it"),
            "carrier_note": "operatore originario del prefisso: la portabilita' (MNP) puo' averlo cambiato, non e' l'operatore attuale certo",
            "line_type_code": int(type_code),
            "line_type": PHONE_TYPE_LABELS.get(
                int(type_code), f"Codice sconosciuto ({type_code})"
            ),
            "likely_business_number": int(type_code) in BUSINESS_LIKE_TYPES,
            "timezones": pn_timezone.time_zones_for_number(parsed),
            "e164_format": phonenumbers.format_number(
                parsed, phonenumbers.PhoneNumberFormat.E164
            ),
            "international_format": phonenumbers.format_number(
                parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
            ),
        }
    except Exception as e:
        return {"error": str(e)}


def _canonical_profile_url(value: Any) -> str:
    """URL profilo sicuro/deduplicabile, o stringa vuota.

    Query e fragment vengono rimossi: possono contenere token di
    tracking/sessione e non servono a identificare il profilo.
    Credenziali incorporate e porte non standard sono rifiutate.
    """
    match = _URL_IN_TEXT_RE.search(str(value or ""))
    if not match:
        return ""
    candidate = match.group(0).rstrip(".,;:!?")
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").casefold()
        if parts.scheme.casefold() not in {"http", "https"} or not host:
            return ""
        if parts.username or parts.password or parts.port not in {None, 80, 443}:
            return ""
    except ValueError:
        return ""
    path = re.sub(r"/{2,}", "/", parts.path or "/")
    if path != "/":
        path = path.rstrip("/")
    return f"{parts.scheme.casefold()}://{host}{path}"


def extract_profile_urls(footprint_result: Mapping[str, Any]) -> list[str]:
    """URL profili trovati, in ordine deterministico e deduplicati.

    Include Maigret (prima ignorato: i suoi profili non venivano mai
    controllati per contatti pubblici) oltre a Sherlock/socialscan e
    fallback. Il tetto resta 8 per non allungare troppo la scansione;
    l'ordine segue la priorita' delle fonti, non un set casuale.
    """
    urls: list[str] = []
    seen: set[str] = set()

    def add(value: Any) -> None:
        url = _canonical_profile_url(value)
        if url and url.casefold() not in seen and len(urls) < 8:
            seen.add(url.casefold())
            urls.append(url)

    if not isinstance(footprint_result, Mapping):
        return urls
    for source in ("sherlock", "maigret", "socialscan"):
        payload = footprint_result.get(source, {})
        if not isinstance(payload, Mapping):
            continue
        for key in ("found_on", "taken_on"):
            values = payload.get(key, [])
            if isinstance(values, (list, tuple)):
                for line in values:
                    add(line)
    platforms = footprint_result.get("platforms", {})  # fallback_basic
    if isinstance(platforms, Mapping):
        for info in platforms.values():
            if isinstance(info, Mapping) and (
                info.get("likely_exists") or info.get("status") == "found"
            ):
                add(info.get("url"))
    return urls


ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE.sub("", text)


def parse_holehe(output: str) -> dict[str, Any]:
    """Split holehe output into confirmed, absent and broken modules."""
    found: list[str] = []
    not_found: list[str] = []
    broken: list[str] = []
    for raw_line in strip_ansi(output).splitlines():
        line = raw_line.strip()
        if line.startswith("[+]"):
            found.append(line[3:].strip())
        elif line.startswith("[-]"):
            not_found.append(line[3:].strip())
        elif line.startswith("[x]"):
            broken.append(line[3:].strip())
    total = len(found) + len(not_found) + len(broken)
    return {
        "found_on": found,
        "found_count": len(found),
        "not_found_count": len(not_found),
        "broken_or_offline_modules": broken,
        "broken_count": len(broken),
        "total_modules_checked": total,
        "_summary": (
            f"{len(found)} servizi confermati su {total} moduli totali "
            f"({len(broken)} moduli offline/rotti esclusi dal conteggio utile)."
        ),
    }


def merge_site_findings(
    homepage: Mapping[str, Any], pages: Mapping[str, Any]
) -> dict[str, Any]:
    """Union homepage and additional-page findings so pivots see everything."""
    merged_crypto: dict[str, list[str]] = {}
    for source in (homepage.get("crypto_addresses_found", {}), pages.get("crypto_found", {})):
        if not isinstance(source, Mapping):
            continue
        for chain, values in source.items():
            family = _CHAIN_ALIASES.get(str(chain), str(chain))
            merged = set(merged_crypto.get(family, [])) | {str(v) for v in values or []}
            if merged:
                merged_crypto[family] = sorted(merged)
    merged_ids: dict[str, list[str]] = {}
    for kind in ("cnpj", "piva"):
        values = set(homepage.get("company_ids_found", {}).get(kind, [])) | set(
            pages.get("company_ids_found", {}).get(kind, [])
        )
        if values:
            merged_ids[kind] = sorted(values)
    social: dict[str, set[str]] = {}
    for source in (
        homepage.get("social_links_found", {}),
        pages.get("social_links_found", {}),
    ):
        for platform, handles in source.items():
            social.setdefault(platform, set()).update(handles)
    return {
        "emails": sorted(
            set(homepage.get("emails_found", [])) | set(pages.get("emails_found", []))
        ),
        "phones": sorted(
            set(homepage.get("phones_found", [])) | set(pages.get("phones_found", []))
        ),
        "crypto": merged_crypto,
        "company_ids": merged_ids,
        "social": {k: sorted(v) for k, v in social.items()},
    }


def build_dork_queries(target: str, target_type: str) -> list[str]:
    """Search-engine dork set for one target (kept identical to the legacy tool)."""

    if target_type == "domain":
        return [
            f"site:{target}",
            f"site:{target} filetype:pdf",
            f"site:{target} filetype:xls OR filetype:xlsx OR filetype:doc OR filetype:docx",
            f"site:{target} inurl:admin OR inurl:login",
            f'"{target}" -site:{target}',
        ]
    if target_type == "email":
        return [
            f'"{target}"',
            f'"{target}" leak OR breach OR pastebin',
            f'"{target}" filetype:pdf OR filetype:xls OR filetype:xlsx',
        ]
    if target_type == "phone":
        return [f'"{target}"', f'"{target}" leak OR pastebin OR breach']
    if target_type == "username":
        return [
            f'"{target}"',
            f'"{target}" site:github.com OR site:reddit.com OR site:x.com',
            f'"{target}" leak OR pastebin OR breach',
        ]
    if target_type == "person":
        return [
            f'"{target}"',
            f'"{target}" empresa OR administrador OR diretor OR sócio',
            f'"{target}" site:gov.br OR site:jus.br OR site:linkedin.com',
            f'"{target}" leak OR breach OR pastebin',
        ]
    return [f'"{target}"']
