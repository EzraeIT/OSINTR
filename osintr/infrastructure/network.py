"""Analisi di rete e correlazione di indicatori tecnici da dati forniti.

Questo modulo lavora SOLO su dati gia' acquisiti (header HTTP, IP, record
di reputazione, indicatori tecnici) passati dal chiamante: non esegue
richieste di rete, non risolve DNS e non contatta alcun servizio esterno.
Le funzioni di reputazione preparano e normalizzano la richiesta (o
interpretano una risposta fornita); l'esecuzione resta del chiamante, con
le proprie credenziali, mai hardcoded qui. Eccezione: ``greynoise_check``
(in fondo alla sezione reputazione) esegue davvero la chiamata
all'endpoint Community keyless di GreyNoise tramite l'``HttpClient``
iniettato dal chiamante; senza client, senza rete o con IP non valido
restituisce un ``GreyNoiseResult`` con ``error`` in italiano chiaro e
non solleva mai eccezioni.

LIMITI INTERPRETATIVI (validi per tutto il modulo)
--------------------------------------------------
- Hosting condiviso, IP condivisi e certificati condivisi NON sono prove di
  proprieta' comune tra domini o soggetti: sono indicatori deboli.
- Una correlazione tra indicatori tecnici (stesso IP, stesso ASN, stesso
  certificato, stesso nameserver) NON prova che due domini appartengano
  allo stesso soggetto: puo' dipendere da hosting condiviso, CDN, cloud o
  registrar comuni.
- Un punteggio di reputazione e' una misura della fonte consultata in un
  certo momento, non un verdetto di malevolenza: va incrociato con altre
  evidenze e verificato manualmente.
- Tutti i risultati sono indicatori per la revisione manuale, non verdetti.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

__all__ = [
    "LIMITS",
    "HeaderAnalysis",
    "InfrastructureCorrelation",
    "ReputationQuery",
    "ReputationRequest",
    "ReputationResult",
    "SharedIndicatorGroup",
    "TechnicalIndicator",
    "WebsiteFingerprint",
    "analyze_http_headers",
    "correlate_infrastructure",
    "fingerprint_website",
    "greynoise_check",
    "greynoise_community",
    "GreyNoiseResult",
    "normalize_ip",
    "parse_greynoise_response",
    "parse_reputation_response",
    "prepare_reputation_request",
]

LIMITS = (
    "Hosting condiviso, IP condivisi e certificati condivisi NON sono prove di "
    "proprieta' comune. Correlazioni e punteggi di reputazione sono indicatori "
    "per la revisione manuale, non verdetti."
)

REPUTATION_SOURCES = ("abuseipdb", "virustotal", "shodan", "censys", "greynoise")
_INDICATOR_KINDS = (
    "ip",
    "domain",
    "asn",
    "certificate",
    "nameserver",
    "hosting_provider",
)
_SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)
_TECH_SIGNATURES: tuple[tuple[str, dict[str, Any]], ...] = (
    (
        "WordPress",
        {
            "html": [r"wp-content/", r"wp-includes/", r"/wp-json/"],
            "cookies": ["wordpress_", "wp-settings-"],
            "meta_generator": ["wordpress"],
        },
    ),
    (
        "Joomla",
        {
            "html": [r"/media/jui/", r"joomla"],
            "meta_generator": ["joomla"],
        },
    ),
    (
        "Drupal",
        {
            "html": [r"sites/default/files", r"drupal"],
            "headers": [("x-drupal-cache", ""), ("x-generator", "drupal")],
            "meta_generator": ["drupal"],
        },
    ),
    (
        "Next.js",
        {"html": [r"__NEXT_DATA__", r"/_next/static/"]},
    ),
    (
        "Shopify",
        {"html": [r"cdn\.shopify\.com", r"shopify"], "headers": [("x-shopid", "")]},
    ),
    (
        "Wix",
        {"html": [r"wix\.com", r"wix-static"], "headers": [("x-wix-request-id", "")]},
    ),
    (
        "Squarespace",
        {"html": [r"squarespace\.com", r"static1\.squarespace"]},
    ),
    (
        "Cloudflare",
        {"headers": [("cf-ray", ""), ("server", "cloudflare")]},
    ),
    (
        "PHP",
        {"headers": [("x-powered-by", "php")]},
    ),
    (
        "ASP.NET",
        {"headers": [("x-powered-by", "asp.net"), ("x-aspnet-version", "")]},
    ),
    (
        "Express",
        {"headers": [("x-powered-by", "express")]},
    ),
    (
        "Nginx",
        {"headers": [("server", "nginx")]},
    ),
    (
        "Apache",
        {"headers": [("server", "apache")]},
    ),
    (
        "Google Analytics",
        {"html": [r"googletagmanager\.com", r"google-analytics\.com"]},
    ),
    # TECHINT ampliamento (12 dicembre 2026, v0.5.0): stesse firme
    # specifiche di osintr.analysis.content, con evidenza e confidenza.
    ("Nuxt", {"html": [r"__NUXT__", r"/_nuxt/"]}),
    (
        "WooCommerce",
        {"html": [r"woocommerce"], "cookies": ["woocommerce_"]},
    ),
    ("Elementor", {"html": [r"elementor"]}),
    ("Magento", {"html": [r"Mage\.Cookies", r"/skin/frontend/"]}),
    ("PrestaShop", {"html": [r"PrestaShop"], "meta_generator": ["prestashop"]}),
    ("Ghost", {"html": [r"ghost\.io"], "meta_generator": ["ghost"]}),
    (
        "Webflow",
        {"html": [r"data-wf-page"], "headers": [("x-powered-by", "webflow")]},
    ),
    ("BigCommerce", {"html": [r"bigcommerce\.com"]}),
    ("Laravel", {"cookies": ["laravel_session"]}),
    ("Django", {"html": [r"csrfmiddlewaretoken"], "cookies": ["csrftoken"]}),
    ("IIS", {"headers": [("server", "microsoft-iis")]}),
    ("LiteSpeed", {"headers": [("server", "litespeed")]}),
    ("OpenResty", {"headers": [("server", "openresty")]}),
    ("Akamai", {"headers": [("server", "akamaighost")]}),
    ("Fastly", {"headers": [("x-served-by", "cache-")]}),
    ("Sucuri", {"headers": [("x-sucuri-id", ""), ("server", "sucuri")]}),
    ("Vercel", {"headers": [("server", "vercel"), ("x-vercel-id", "")]}),
    ("Netlify", {"headers": [("server", "netlify")]}),
    ("React", {"html": [r"data-reactroot", r"react-dom"]}),
    ("Vue.js", {"html": [r"__vue__", r"vue\.js"]}),
    ("Angular", {"html": [r"ng-version", r"angular\.js"]}),
    ("jQuery", {"html": [r"jquery(?:\.min)?\.js"]}),
    ("Google Tag Manager", {"html": [r"googletagmanager\.com/gtm\.js"]}),
    ("Facebook Pixel", {"html": [r"connect\.facebook\.net.*fbevents\.js"]}),
    ("Hotjar", {"html": [r"static\.hotjar\.com"]}),
    ("reCAPTCHA", {"html": [r"google\.com/recaptcha"]}),
    ("hCaptcha", {"html": [r"hcaptcha\.com/1/api\.js"]}),
    ("Cloudflare Turnstile", {"html": [r"challenges\.cloudflare\.com/turnstile"]}),
    ("HubSpot", {"html": [r"js\.hs-scripts\.com"]}),
    ("Intercom", {"html": [r"widget\.intercom\.io"]}),
    ("Zendesk", {"html": [r"static\.zdassets\.com"]}),
    ("Crisp", {"html": [r"client\.crisp\.chat"]}),
    ("Matomo", {"html": [r"matomo\.js", r"_paq\.push"]}),
    ("Plausible", {"html": [r"plausible\.io/js"]}),
    ("Microsoft Clarity", {"html": [r"clarity\.ms/tag"]}),
    ("TikTok Pixel", {"html": [r"analytics\.tiktok\.com"]}),
    ("Sentry", {"html": [r"browser\.sentry-cdn\.com"]}),
    ("Stripe", {"html": [r"js\.stripe\.com"]}),
    ("PayPal", {"html": [r"paypal\.com/sdk/js", r"paypalobjects\.com"]}),
    ("Klarna", {"html": [r"klarnacdn"]}),
    ("Google Fonts", {"html": [r"fonts\.googleapis\.com"]}),
    ("Bootstrap", {"html": [r"bootstrap(?:\.min)?\.(?:css|js)"]}),
    ("Tailwind CSS", {"html": [r"cdn\.tailwindcss\.com", r"tailwindcss"]}),
)


def _require_str(value: Any, nome: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{nome} non valido: attesa stringa non vuota")
    return value.strip()


def normalize_ip(value: Any) -> str:
    """Normalizza un indirizzo IP e rifiuta quelli non pubblici.

    La reputazione ha senso solo per IP pubblici: indirizzi privati,
    loopback, riservati o multicast sollevano ValueError.
    """
    raw = _require_str(value, "ip")
    try:
        parsed = ipaddress.ip_address(raw)
    except ValueError:
        raise ValueError(f"ip non valido: {raw!r}") from None
    if not parsed.is_global:
        raise ValueError(f"ip non pubblico (reputazione non applicabile): {raw!r}")
    return str(parsed)


# ---------------------------------------------------------------------------
# IP reputation connector (solo preparazione/normalizzazione, nessun network)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReputationQuery:
    """Richiesta di reputazione normalizzata, pronta per l'esecuzione esterna."""

    ip: str
    sources: tuple[str, ...]
    max_age_days: int = 90

    def __post_init__(self) -> None:
        object.__setattr__(self, "ip", normalize_ip(self.ip))
        if not self.sources:
            raise ValueError("sources non valide: attesa almeno una fonte")
        cleaned: list[str] = []
        for source in self.sources:
            name = _require_str(source, "source").lower()
            if name not in REPUTATION_SOURCES:
                raise ValueError(
                    f"fonte di reputazione non supportata: {name!r} "
                    f"(supportate: {', '.join(REPUTATION_SOURCES)})"
                )
            if name not in cleaned:
                cleaned.append(name)
        object.__setattr__(self, "sources", tuple(cleaned))
        if (
            not isinstance(self.max_age_days, int)
            or isinstance(self.max_age_days, bool)
            or not 1 <= self.max_age_days <= 365
        ):
            raise ValueError("max_age_days non valido: atteso intero tra 1 e 365")


@dataclass(frozen=True)
class ReputationRequest:
    """Parametri pronti per interrogare le fonti (senza credenziali)."""

    ip: str
    sources: tuple[str, ...]
    max_age_days: int
    requests: tuple[Mapping[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "sources": list(self.sources),
            "max_age_days": self.max_age_days,
            "requests": [dict(item) for item in self.requests],
        }


_REQUEST_TEMPLATES: Mapping[str, Mapping[str, Any]] = {
    "abuseipdb": {
        "service": "api.abuseipdb.com",
        "endpoint": "/api/v2/check",
        "parameters": {"ipAddress": None, "maxAgeInDays": None},
    },
    "virustotal": {
        "service": "www.virustotal.com",
        "endpoint": "/api/v3/ip_addresses/{ip}",
        "parameters": {},
    },
    "shodan": {
        "service": "api.shodan.io",
        "endpoint": "/shodan/host/{ip}",
        "parameters": {},
    },
    "censys": {
        "service": "search.censys.io",
        "endpoint": "/api/v2/hosts/{ip}",
        "parameters": {},
    },
    "greynoise": {
        "service": "api.greynoise.io",
        "endpoint": "/v3/community/{ip}",
        "parameters": {},
    },
}


def prepare_reputation_request(
    ip: str,
    sources: Sequence[str] = ("abuseipdb",),
    max_age_days: int = 90,
) -> ReputationRequest:
    """Prepara (senza eseguire) una richiesta di reputazione per un IP pubblico.

    Restituisce, per ogni fonte, servizio/endpoint e parametri normalizzati.
    Non vengono incluse credenziali: il chiamante le aggiunge con il proprio
    flusso sicuro al momento dell'esecuzione. Nessuna richiesta di rete qui.
    """
    query = ReputationQuery(ip=ip, sources=tuple(sources), max_age_days=max_age_days)
    prepared: list[dict[str, Any]] = []
    for source in query.sources:
        template = _REQUEST_TEMPLATES[source]
        parameters: dict[str, Any] = {}
        for key, value in template["parameters"].items():
            if key == "ipAddress":
                parameters[key] = query.ip
            elif key == "maxAgeInDays":
                parameters[key] = query.max_age_days
            else:
                parameters[key] = value
        prepared.append(
            {
                "source": source,
                "service": template["service"],
                "endpoint": str(template["endpoint"]).format(ip=query.ip),
                "parameters": parameters,
            }
        )
    return ReputationRequest(
        ip=query.ip,
        sources=query.sources,
        max_age_days=query.max_age_days,
        requests=tuple(prepared),
    )


@dataclass(frozen=True)
class ReputationResult:
    """Esito di reputazione interpretato da una risposta fornita."""

    source: str
    ip: str
    score: int | None
    total_reports: int | None
    verdict: str
    details: Mapping[str, Any] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "ip": self.ip,
            "score": self.score,
            "total_reports": self.total_reports,
            "verdict": self.verdict,
            "details": dict(self.details),
            "warnings": list(self.warnings),
        }


def _verdict_for(score: int | None, reports: int | None) -> str:
    if score is None:
        return "sconosciuto"
    if score >= 75:
        return "malevolo"
    if score >= 25:
        return "sospetto"
    if reports:
        return "sospetto"
    return "pulito"


def parse_reputation_response(
    source: str, ip: str, payload: Mapping[str, Any]
) -> ReputationResult:
    """Interpreta una risposta di reputazione gia' ottenuta dal chiamante.

    Normalizza le forme note di AbuseIPDB e VirusTotal in punteggio 0-100,
    numero di segnalazioni e verdetto indicativo. Il verdetto e' un
    indicatore della fonte in quel momento, non una prova di malevolenza.
    """
    name = _require_str(source, "source").lower()
    if name not in REPUTATION_SOURCES:
        raise ValueError(f"fonte di reputazione non supportata: {name!r}")
    target = normalize_ip(ip)
    if not isinstance(payload, Mapping):
        raise ValueError("payload non valido: attesa mappa")
    score: int | None = None
    reports: int | None = None
    details: dict[str, Any] = {}
    warnings: list[str] = []
    if name == "abuseipdb":
        data = payload.get("data", {})
        if not isinstance(data, Mapping):
            raise ValueError("payload AbuseIPDB non valido: atteso campo 'data'")
        raw_score = data.get("abuseConfidenceScore")
        raw_reports = data.get("totalReports")
        score = int(raw_score) if isinstance(raw_score, int) else None
        reports = int(raw_reports) if isinstance(raw_reports, int) else None
        details = {
            "isp": data.get("isp"),
            "country": data.get("countryCode"),
            "last_reported_at": data.get("lastReportedAt"),
            "is_whitelisted": data.get("isWhitelisted"),
        }
    elif name == "virustotal":
        data = payload.get("data", {})
        attributes = data.get("attributes", {}) if isinstance(data, Mapping) else {}
        stats = attributes.get("last_analysis_stats", {}) if isinstance(attributes, Mapping) else {}
        if not isinstance(stats, Mapping):
            raise ValueError("payload VirusTotal non valido: statistiche assenti")
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        total = malicious + suspicious + harmless + undetected
        reports = malicious + suspicious
        score = round(100 * (malicious + suspicious) / total) if total else None
        details = {"malicious": malicious, "suspicious": suspicious, "total_engines": total}
    else:
        details = {"raw_keys": sorted(str(key) for key in payload)}
        warnings.append(
            f"fonte {name}: forma della risposta non normalizzata, "
            "verdetto non calcolabile dai campi noti"
        )
    if score is not None and not 0 <= score <= 100:
        raise ValueError(f"punteggio di reputazione non valido: {score}")
    warnings.append(
        "Il verdetto e' un indicatore della fonte consultata: va incrociato "
        "con altre evidenze e verificato manualmente."
    )
    return ReputationResult(
        source=name,
        ip=target,
        score=score,
        total_reports=reports,
        verdict=_verdict_for(score, reports),
        details=details,
        warnings=tuple(warnings),
    )


# ---------------------------------------------------------------------------
# GreyNoise Community (esecuzione reale, endpoint keyless)
# ---------------------------------------------------------------------------
# GET https://api.greynoise.io/v3/community/{ip}
# - Senza chiave: 10 ricerche/giorno, anonimo. Verificato su 8.8.8.8
#   (noise:false, riot:true, classification:"benign").
# - Con chiave gratuita GREYNOISE_API_KEY (header ``key``): 50
#   ricerche/settimana con account, stesso endpoint, piu' dettagli.
# "noise" = l'IP sta scansionando Internet in modo indiscriminato
# (rumore di massa: scanner, bot, crawler). Da solo NON prova malevolenza:
# molti scanner sono di ricerca o benigni; "riot" = servizio legittimo
# noto (es. DNS pubblici). Un IP puo' essere noise:false e restare
# malevolo in altri contesti: il risultato va incrociato con altre fonti.


_GREYNOISE_CLASSIFICATION_IT = {
    "benign": "benigno",
    "malicious": "malevolo",
    "unknown": "sconosciuta",
}


@dataclass(frozen=True)
class GreyNoiseResult:
    """Esito GreyNoise Community per un IP pubblico, mai con traceback.

    ``error`` e' ``None`` quando la chiamata e' andata a buon fine (anche
    se l'IP non e' osservato: in quel caso ``seen`` e' False e ``noise``
    e' False). Quando ``error`` e' valorizzato, il messaggio e' in
    italiano chiaro e gli altri campi restano ``None``/``False``.
    """

    ip: str
    noise: bool | None = None
    riot: bool | None = None
    classification: str | None = None
    classification_it: str | None = None
    name: str | None = None
    link: str | None = None
    last_seen: str | None = None
    seen: bool = False
    authenticated: bool = False
    spiegazione: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": "greynoise",
            "ip": self.ip,
            "noise": self.noise,
            "riot": self.riot,
            "classification": self.classification,
            "classification_it": self.classification_it,
            "name": self.name,
            "link": self.link,
            "last_seen": self.last_seen,
            "seen": self.seen,
            "authenticated": self.authenticated,
            "spiegazione": self.spiegazione,
            "error": self.error,
        }


def _greynoise_explanation(
    ip: str, noise: bool | None, riot: bool | None, classification: str | None
) -> str:
    classification_it = _GREYNOISE_CLASSIFICATION_IT.get(
        (classification or "").lower(), "sconosciuta"
    )
    if noise is True:
        base = (
            f"L'IP {ip} è rumore di massa secondo GreyNoise: sta scansionando "
            "Internet in modo indiscriminato (scanner, bot o crawler)."
        )
        if (classification or "").lower() == "malicious":
            return (
                base + " È classificato come «malevolo»: incrocia con altre "
                "fonti (AbuseIPDB, VirusTotal) prima di trarre conclusioni, "
                "ma trattalo come sospetto."
            )
        if (classification or "").lower() == "benign":
            return (
                base + " È classificato come «benigno»: molti scanner sono "
                "di ricerca o di sicurezza, quindi il rumore da solo non "
                "prova malevolenza."
            )
        return (
            base + " La classificazione è «sconosciuta»: il rumore da solo "
            "non prova malevolenza; incrocia con altre fonti."
        )
    if riot is True:
        return (
            f"L'IP {ip} NON è rumore di massa: è un servizio legittimo noto "
            "(RIOT, es. DNS pubblici o servizi cloud) e il suo traffico è "
            f"atteso. Classificazione GreyNoise: «{classification_it}»."
        )
    return (
        f"L'IP {ip} NON è rumore di massa secondo GreyNoise: non sta "
        "scansionando Internet in modo indiscriminato. Questo non è una "
        "prova di innocenza né di malevolenza: va incrociato con altre "
        f"fonti. Classificazione GreyNoise: «{classification_it}»."
    )


def parse_greynoise_response(
    ip: str, payload: Mapping[str, Any], *, authenticated: bool = False
) -> GreyNoiseResult:
    """Interpreta una risposta GreyNoise Community gia' ottenuta.

    Solleva ValueError solo per IP non valido/non pubblico o payload non
    valido: l'esecuzione (``greynoise_check``) lo intercetta e lo
    traduce in ``GreyNoiseResult(error=...)`` in italiano.
    """
    target = normalize_ip(ip)
    if not isinstance(payload, Mapping):
        raise ValueError("payload GreyNoise non valido: attesa mappa")
    noise = payload.get("noise")
    riot = payload.get("riot")
    classification = payload.get("classification")
    if classification is not None and not isinstance(classification, str):
        raise ValueError("payload GreyNoise non valido: 'classification' non testuale")
    classification = (classification or "unknown").lower()
    name = payload.get("name")
    link = payload.get("link")
    last_seen = payload.get("last_seen")
    return GreyNoiseResult(
        ip=target,
        noise=bool(noise) if isinstance(noise, bool) else None,
        riot=bool(riot) if isinstance(riot, bool) else None,
        classification=classification,
        classification_it=_GREYNOISE_CLASSIFICATION_IT.get(classification, "sconosciuta"),
        name=str(name) if isinstance(name, str) and name else None,
        link=str(link) if isinstance(link, str) and link else None,
        last_seen=str(last_seen) if isinstance(last_seen, str) and last_seen else None,
        seen=True,
        authenticated=authenticated,
        spiegazione=_greynoise_explanation(target, noise, riot, classification),
    )


def greynoise_check(ip: Any, http: Any = None, api_key: str | None = None) -> GreyNoiseResult:
    """Esegue la chiamata GreyNoise Community per un IP pubblico.

    ``http`` e' il client HTTP iniettato (stesso port degli altri
    adapter); ``api_key`` e' la chiave gratuita opzionale
    GREYNOISE_API_KEY (header ``key``). Non solleva mai eccezioni:
    IP non valido, client assente, rete assente e errori HTTP
    (401/429/5xx) diventano ``GreyNoiseResult`` con ``error`` in
    italiano chiaro.
    """
    raw_ip = ip if isinstance(ip, str) else ""
    try:
        target = normalize_ip(ip)
    except ValueError:
        return GreyNoiseResult(
            ip=raw_ip,
            spiegazione="",
            error=(
                f"IP non valido: {raw_ip!r}. GreyNoise richiede un indirizzo "
                "IP pubblico (niente IP privati, loopback o nomi di dominio)."
            ),
        )
    if http is None or not hasattr(http, "get"):
        return GreyNoiseResult(
            ip=target,
            error=(
                "Client HTTP non fornito per GreyNoise: il controllo non è "
                "stato eseguito. Riprova dalla scansione completa."
            ),
        )
    key = (api_key or "").strip() if isinstance(api_key, str) else ""
    headers: dict[str, str] = {"User-Agent": "osintr/1.0", "Accept": "application/json"}
    if key:
        headers["key"] = key
    try:
        response = http.get(
            f"https://api.greynoise.io/v3/community/{target}", headers=headers
        )
    except Exception:
        return GreyNoiseResult(
            ip=target,
            error=(
                "GreyNoise non è raggiungibile (rete o timeout): controlla la "
                "connessione e riprova più tardi."
            ),
        )
    status = int(getattr(response, "status", 0) or 0)
    if status == 200:
        try:
            payload = response.json()
        except Exception:
            return GreyNoiseResult(
                ip=target,
                error=(
                    "Risposta GreyNoise non valida (JSON illeggibile): "
                    "riprova più tardi."
                ),
            )
        try:
            return parse_greynoise_response(
                target, payload, authenticated=bool(key)
            )
        except ValueError as exc:
            return GreyNoiseResult(ip=target, error=str(exc))
    if status == 404:
        return GreyNoiseResult(
            ip=target,
            noise=False,
            riot=False,
            classification="unknown",
            classification_it="sconosciuta",
            seen=False,
            authenticated=bool(key),
            spiegazione=(
                f"L'IP {target} non è osservato da GreyNoise: non risulta né "
                "tra gli scanner di massa né tra i servizi noti (RIOT). Non "
                "è una prova di innocenza né di malevolenza."
            ),
        )
    if status == 0:
        return GreyNoiseResult(
            ip=target,
            error=(
                "GreyNoise non è raggiungibile (rete o timeout): controlla la "
                "connessione e riprova più tardi."
            ),
        )
    if status == 401:
        return GreyNoiseResult(
            ip=target,
            error=(
                "Chiave API non valida o scaduta per GreyNoise (401): verifica "
                "la chiave con «osintr --check-keys» e, se serve, "
                "reinseriscila con «osintr --setup»."
            ),
        )
    if status == 403:
        return GreyNoiseResult(
            ip=target,
            error=(
                "Accesso negato da GreyNoise (403): la chiave è stata letta ma "
                "il piano non include questa funzione. Controlla il piano sul "
                "sito del provider."
            ),
        )
    if status == 429:
        return GreyNoiseResult(
            ip=target,
            error=(
                "Limite di richieste GreyNoise raggiunto (429): il piano "
                "Community anonimo consente 10 ricerche al giorno; con "
                "account gratuito (GREYNOISE_API_KEY) sono 50 ricerche a "
                "settimana. Riprova domani oppure inserisci la chiave con "
                "«osintr --setup»."
            ),
        )
    if 500 <= status < 600:
        return GreyNoiseResult(
            ip=target,
            error=(
                f"Errore temporaneo di GreyNoise ({status}): il problema è del "
                "provider, non dei tuoi dati. Riprova tra qualche minuto."
            ),
        )
    return GreyNoiseResult(
        ip=target,
        error=(
            f"Errore imprevisto di GreyNoise (HTTP {status}): riprova più tardi."
        ),
    )


#: Alias leggibile: l'endpoint usato e' quello Community.
greynoise_community = greynoise_check


# ---------------------------------------------------------------------------
# Infrastructure correlation (con limiti interpretativi espliciti)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TechnicalIndicator:
    """Un indicatore tecnico osservato per un dominio/soggetto."""

    kind: str
    value: str
    target: str
    source: str = ""

    def __post_init__(self) -> None:
        kind = _require_str(self.kind, "kind").lower()
        if kind not in _INDICATOR_KINDS:
            raise ValueError(
                f"kind non valido: {kind!r} (attesi: {', '.join(_INDICATOR_KINDS)})"
            )
        object.__setattr__(self, "kind", kind)
        value = _require_str(self.value, "value")
        if kind == "ip":
            value = normalize_ip(value)
        object.__setattr__(self, "value", value)
        object.__setattr__(self, "target", _require_str(self.target, "target"))
        if not isinstance(self.source, str):
            raise ValueError("source non valido: attesa stringa")


@dataclass(frozen=True)
class SharedIndicatorGroup:
    """Un valore tecnico condiviso da piu' target, con forza massima dichiarata."""

    kind: str
    value: str
    targets: tuple[str, ...]
    strength: str
    interpretation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "targets": list(self.targets),
            "strength": self.strength,
            "interpretation": self.interpretation,
        }


@dataclass(frozen=True)
class InfrastructureCorrelation:
    """Correlazioni tra target basate su indicatori tecnici condivisi."""

    target: str
    groups: tuple[SharedIndicatorGroup, ...] = ()
    limitations: tuple[str, ...] = (
        "Hosting condiviso, IP condivisi e certificati condivisi NON sono prove "
        "di proprieta' comune: la condivisione puo' dipendere da hosting "
        "condiviso, CDN, cloud o registrar comuni.",
        "La forza massima di una correlazione su un singolo indicatore tecnico "
        "e' 'debole'; anche piu' indicatori coincidenti non superano 'media' "
        "e non provano mai una proprieta' comune senza riscontri indipendenti.",
        "I risultati sono indicatori per la revisione manuale, non verdetti.",
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "groups": [group.to_dict() for group in self.groups],
            "limitations": list(self.limitations),
        }


def correlate_infrastructure(
    indicators: Iterable[TechnicalIndicator], target: str | None = None
) -> InfrastructureCorrelation:
    """Raggruppa indicatori tecnici condivisi tra target diversi.

    Un singolo indicatore condiviso (IP, ASN, certificato, nameserver,
    provider) produce forza ``debole``; se due target condividono almeno
    due tipi diversi di indicatore, la forza sale a ``media``. Non esiste
    una forza ``forte``: la correlazione tecnica da sola non prova mai una
    proprieta' comune.
    """
    if isinstance(indicators, (str, bytes)) or not isinstance(indicators, Iterable):
        raise ValueError("indicators non valido: attesa sequenza di TechnicalIndicator")
    items = list(indicators)
    if not items:
        raise ValueError("indicators non valido: sequenza vuota")
    for item in items:
        if not isinstance(item, TechnicalIndicator):
            raise ValueError("indicators non valido: attesi TechnicalIndicator")
    grouped: dict[tuple[str, str], set[str]] = defaultdict(set)
    for item in items:
        grouped[(item.kind, item.value)].add(item.target)
    pair_kinds: dict[tuple[str, str], set[str]] = defaultdict(set)
    for (kind, value), targets in grouped.items():
        for first in targets:
            for second in targets:
                if first < second:
                    pair_kinds[(first, second)].add(kind)
    groups: list[SharedIndicatorGroup] = []
    for (kind, value), targets in sorted(grouped.items()):
        if len(targets) < 2:
            continue
        multi = any(
            len(pair_kinds.get((a, b), set())) >= 2
            for a in targets
            for b in targets
            if a < b
        )
        strength = "media" if multi else "debole"
        groups.append(
            SharedIndicatorGroup(
                kind=kind,
                value=value,
                targets=tuple(sorted(targets)),
                strength=strength,
                interpretation=(
                    "Piu' tipi di indicatore condivisi tra gli stessi target: "
                    "spunto di verifica, non prova di proprieta' comune."
                    if multi
                    else (
                        "Singolo indicatore tecnico condiviso (es. IP, ASN, "
                        "certificato): compatibile con hosting condiviso, CDN "
                        "o cloud; NON prova una proprieta' comune."
                    )
                ),
            )
        )
    return InfrastructureCorrelation(
        target=_require_str(target, "target") if target else "n/d",
        groups=tuple(groups),
    )


# ---------------------------------------------------------------------------
# Website fingerprint analyzer e HTTP header analyzer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WebsiteFingerprint:
    """Tecnologie osservabili da header e HTML forniti, con evidenza."""

    technologies: tuple[Mapping[str, Any], ...]
    server: str | None
    powered_by: str | None
    generator: str | None
    notes: tuple[str, ...] = ()

    def names(self) -> tuple[str, ...]:
        return tuple(str(item.get("name")) for item in self.technologies)

    def to_dict(self) -> dict[str, Any]:
        return {
            "technologies": [dict(item) for item in self.technologies],
            "server": self.server,
            "powered_by": self.powered_by,
            "generator": self.generator,
            "notes": list(self.notes),
        }


def _lower_headers(headers: Mapping[str, Any]) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in headers.items()}


def _extract_generator(html: str) -> str | None:
    match = re.search(
        r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)""",
        html,
        re.I,
    )
    return match.group(1).strip() if match else None


def fingerprint_website(
    headers: Mapping[str, Any],
    html: str,
    set_cookies: Iterable[str] = (),
) -> WebsiteFingerprint:
    """Rileva tecnologie osservabili da header e HTML forniti.

    Ogni tecnologia rilevata riporta l'evidenza che l'ha fatta scattare
    (header, cookie o frammento HTML) e una confidenza qualitativa. La
    presenza di una tecnologia non prova nulla sul titolare del sito.
    """
    if not isinstance(headers, Mapping):
        raise ValueError("headers non validi: attesa mappa")
    if not isinstance(html, str):
        raise ValueError("html non valido: attesa stringa")
    cookies = list(set_cookies) if not isinstance(set_cookies, (str, bytes)) else []
    if isinstance(set_cookies, (str, bytes)):
        raise ValueError("set_cookies non valido: attesa sequenza di stringhe")
    for cookie in cookies:
        if not isinstance(cookie, str):
            raise ValueError("set_cookies non valido: attese stringhe")
    lowered = _lower_headers(headers)
    cookies_text = "; ".join(cookies)
    generator = _extract_generator(html)
    found: list[dict[str, Any]] = []
    for name, signature in _TECH_SIGNATURES:
        evidence: list[str] = []
        for header_name, substring in signature.get("headers", []):
            value = lowered.get(header_name.lower())
            if value and (not substring or substring.lower() in value.lower()):
                evidence.append(f"header {header_name}: {value[:80]}")
        for pattern in signature.get("html", []):
            if re.search(pattern, html, re.I):
                evidence.append(f"html: {pattern}")
        for substring in signature.get("cookies", []):
            if substring.lower() in cookies_text.lower():
                evidence.append(f"cookie: {substring}")
        if generator:
            for marker in signature.get("meta_generator", []):
                if marker.lower() in generator.lower():
                    evidence.append(f"meta generator: {generator[:80]}")
        if evidence:
            found.append(
                {
                    "name": name,
                    "evidence": evidence,
                    "confidence": "alta" if len(evidence) >= 2 else "media",
                }
            )
    found.sort(key=lambda item: str(item["name"]))
    return WebsiteFingerprint(
        technologies=tuple(found),
        server=lowered.get("server"),
        powered_by=lowered.get("x-powered-by"),
        generator=generator,
        notes=(
            "Tecnologie osservabili da dati forniti: la rilevazione si basa su "
            "firme note e puo' produrre falsi positivi/negativi; verificarla "
            "manualmente prima di usarla come evidenza.",
        ),
    )


@dataclass(frozen=True)
class HeaderAnalysis:
    """Analisi di header HTTP forniti: sicurezza, esposizioni, CORS, cookie."""

    present_security_headers: tuple[str, ...]
    missing_security_headers: tuple[str, ...]
    server: str | None
    powered_by: str | None
    cookie_issues: tuple[str, ...]
    cors_allow_origin: str | None
    cors_allow_credentials: bool
    cors_risky: bool
    hsts_max_age: int | None
    score: int
    findings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "present_security_headers": list(self.present_security_headers),
            "missing_security_headers": list(self.missing_security_headers),
            "server": self.server,
            "powered_by": self.powered_by,
            "cookie_issues": list(self.cookie_issues),
            "cors_allow_origin": self.cors_allow_origin,
            "cors_allow_credentials": self.cors_allow_credentials,
            "cors_risky": self.cors_risky,
            "hsts_max_age": self.hsts_max_age,
            "score": self.score,
            "findings": list(self.findings),
        }


def analyze_http_headers(
    headers: Mapping[str, Any], set_cookies: Iterable[str] = ()
) -> HeaderAnalysis:
    """Analizza header HTTP forniti: indicatori di sicurezza e configurazione.

    Assegna un punteggio 0-100 (100 = tutti gli header di sicurezza
    presenti, nessun problema evidente) e segnala header mancanti,
    esposizione di versione del server, cookie senza flag di sicurezza e
    configurazioni CORS rischiose. Il punteggio misura la configurazione
    osservata, non la sicurezza complessiva del sito.
    """
    if not isinstance(headers, Mapping):
        raise ValueError("headers non validi: attesa mappa")
    if isinstance(set_cookies, (str, bytes)) or not isinstance(set_cookies, Iterable):
        raise ValueError("set_cookies non valido: attesa sequenza di stringhe")
    cookies = list(set_cookies)
    for cookie in cookies:
        if not isinstance(cookie, str):
            raise ValueError("set_cookies non valido: attese stringhe")
    lowered = _lower_headers(headers)
    present = tuple(name for name in _SECURITY_HEADERS if name in lowered)
    missing = tuple(name for name in _SECURITY_HEADERS if name not in lowered)
    findings: list[str] = []
    score = 100
    for name in missing:
        score -= 10
        findings.append(f"header di sicurezza mancante: {name}")
    server = lowered.get("server")
    powered_by = lowered.get("x-powered-by")
    if server and re.search(r"/\d", server):
        findings.append(f"header Server espone una versione: {server}")
        score -= 5
    if powered_by:
        findings.append(f"header X-Powered-By espone tecnologia: {powered_by}")
        score -= 5
    cookie_issues: list[str] = []
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip()
        low = cookie.lower()
        missing_flags = [
            flag for flag in ("secure", "httponly", "samesite") if flag not in low
        ]
        if missing_flags:
            cookie_issues.append(f"{name} (manca: {', '.join(missing_flags)})")
    if cookie_issues:
        findings.append(f"cookie senza flag di sicurezza: {len(cookie_issues)}")
        score -= 5
    cors_origin = lowered.get("access-control-allow-origin")
    cors_credentials = lowered.get("access-control-allow-credentials", "").lower() == "true"
    cors_risky = cors_origin == "*" and cors_credentials
    if cors_origin == "*":
        findings.append("CORS: Access-Control-Allow-Origin '*'")
        score -= 10 if cors_credentials else 5
    if cors_risky:
        findings.append("CORS rischioso: '*' con credenziali consentite")
    hsts_age: int | None = None
    hsts = lowered.get("strict-transport-security", "")
    match = re.search(r"max-age\s*=\s*(\d+)", hsts)
    if match:
        hsts_age = int(match.group(1))
        if hsts_age < 31536000:
            findings.append(f"HSTS max-age breve: {hsts_age} secondi")
            score -= 5
    return HeaderAnalysis(
        present_security_headers=present,
        missing_security_headers=missing,
        server=server,
        powered_by=powered_by,
        cookie_issues=tuple(cookie_issues),
        cors_allow_origin=cors_origin,
        cors_allow_credentials=cors_credentials,
        cors_risky=cors_risky,
        hsts_max_age=hsts_age,
        score=max(0, score),
        findings=tuple(findings),
    )
