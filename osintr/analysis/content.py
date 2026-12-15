"""Pure content/infrastructure analysis helpers ported from the legacy monolith.

No I/O happens here: functions receive text, headers or cookies and return
plain data, so they can be unit-tested offline and reused by scanners.
"""

from __future__ import annotations
from .html_text import html_to_text

import re
from typing import Any, Iterable, Mapping
from urllib.parse import urljoin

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


SOCIAL_MEDIA_PATTERNS = {
    "twitter_x": re.compile(
        r"(?:twitter\.com|x\.com)/(?!intent|share|search|hashtag)([A-Za-z0-9_]{2,30})"
    ),
    "instagram": re.compile(
        r"instagram\.com/(?!p/|reel/|explore)([A-Za-z0-9_.]{2,30})"
    ),
    "github": re.compile(r"github\.com/(?!orgs/|sponsors)([A-Za-z0-9-]{2,39})"),
    "youtube": re.compile(r"youtube\.com/(?:@|channel/|c/)([A-Za-z0-9_-]{2,30})"),
    "tiktok": re.compile(r"tiktok\.com/@([A-Za-z0-9_.]{2,30})"),
    "linkedin_company": re.compile(r"linkedin\.com/company/([A-Za-z0-9-]{2,60})"),
    "facebook": re.compile(r"facebook\.com/(?!sharer|share)([A-Za-z0-9.]{2,50})"),
}


# Handle noti come boilerplate di piattaforme/librerie, non account reali del sito -
# compaiono spesso nel codice JS/widget di siti costruiti con questi builder (es. Wix
# inserisce riferimenti al proprio account "wix" su GitHub in ogni sito che ospita).
KNOWN_PLATFORM_NOISE = {
    "github": {"wix", "wix-private", "wixplosives", "vercel", "netlify", "squarespace"},
    "twitter_x": {"bolt", "wix", "squarespace", "wordpressdotcom", "shopify"},
}


def extract_social_media_links(text: str) -> dict[str, list[str]]:
    """Estrae gli handle dei profili social ufficiali linkati dal sito (footer/header
    'Seguici su...') - sono dichiarati dal titolare stesso, quindi un punto di partenza
    solido e a bassa ambiguità per un pivot username. Cerca SOLO nell'HTML visibile,
    escludendo gli script (dove i siti costruiti con builder come Wix/Squarespace
    inseriscono riferimenti al proprio codice/librerie, facilmente scambiabili per
    account social del sito)."""
    # rimuove blocchi <script> e <style> prima della ricerca - il codice interno di
    # questi tag non è mai un link cliccabile per l'utente, solo codice/config
    visible_text = html_to_text(text)

    found = {}
    for platform, pattern in SOCIAL_MEDIA_PATTERNS.items():
        matches = sorted(set(pattern.findall(visible_text)))
        noise = KNOWN_PLATFORM_NOISE.get(platform, set())
        matches = [m for m in matches if m.lower() not in noise]
        if matches:
            found[platform] = matches[:3]
    return found


CRYPTO_ADDRESS_PATTERNS = {
    "bitcoin": re.compile(r"\b(bc1[a-z0-9]{25,90}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "ethereum": re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    "tron": re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b"),
}


def extract_crypto_addresses(text: str, max_per_chain: int = 3) -> dict[str, list[str]]:
    """Estrae indirizzi wallet dal testo della pagina (Bitcoin, Ethereum, Tron/USDT-TRC20
    - quest'ultimo comune nelle truffe di investimento in America Latina). Regex mirate
    per evitare falsi positivi da altre stringhe alfanumeriche presenti nell'HTML."""
    found = {}
    for chain, pattern in CRYPTO_ADDRESS_PATTERNS.items():
        matches = sorted(set(pattern.findall(text)))
        if matches:
            found[chain] = matches[:max_per_chain]
    return found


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
            "national_number": parsed.national_number,
            "region": geocoder.description_for_number(parsed, "it"),
            "carrier": carrier.name_for_number(parsed, "it"),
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


def extract_profile_urls(footprint_result: Mapping[str, Any]) -> list[str]:
    """Estrae gli URL dei profili trovati (da sherlock, socialscan o dal fallback)
    per poterli visitare ed estrarne email/nome eventualmente pubblicati in bio."""
    urls = set()

    sherlock = footprint_result.get("sherlock", {})
    for line in sherlock.get("found_on", []):
        m = re.search(r"https?://\S+", line)
        if m:
            urls.add(m.group(0).rstrip(".,)"))

    socialscan = footprint_result.get("socialscan", {})
    for line in socialscan.get("taken_on", []):
        m = re.search(r"https?://\S+", line)
        if m:
            urls.add(m.group(0).rstrip(".,)"))

    platforms = footprint_result.get("platforms", {})  # fallback_basic
    for info in platforms.values():
        if isinstance(info, dict) and info.get("likely_exists"):
            urls.add(info["url"])

    return list(urls)[:8]  # tetto per non allungare troppo la scansione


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
    for chain in ("bitcoin", "ethereum", "tron"):
        values = set(homepage.get("crypto_addresses_found", {}).get(chain, [])) | set(
            pages.get("crypto_found", {}).get(chain, [])
        )
        if values:
            merged_crypto[chain] = sorted(values)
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
