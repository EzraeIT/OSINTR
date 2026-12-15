"""Analisi di indicatori di compromissione (IOC) e threat intelligence documentale.

Modulo puro: lavora solo su indicatori e dati forniti dal chiamante, non fa
rete né filesystem e non formula attribuzioni personali. Un IOC è un
indicatore tecnico (IP, dominio, hash, URL); i punteggi sono euristiche da
confermare manualmente, non verdetti.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional

from ..analysis.addresses import classify_address

IOC_KINDS = ("ip", "domain", "hash", "url")
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "work", "fit", "gq", "ml",
    "tk", "cf", "ga", "buzz", "cam", "rest", "bar", "party",
}
PHISHING_KEYWORDS = (
    "login", "signin", "verify", "verification", "secure", "account",
    "update", "confirm", "password", "wallet", "unlock", "suspended",
)
BRAND_KEYWORDS = ("paypal", "amazon", "google", "apple", "microsoft", "binance")

_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,63}$"
)
_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} deve essere una stringa non vuota")
    return value.strip()


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def detect_ioc_type(value: str) -> str:
    """Rileva il tipo di un indicatore: 'ip', 'domain', 'hash', 'url' o '' se ignoto."""
    value = _require_str(value, "value")
    low = value.lower()
    if low.startswith(("http://", "https://")):
        return "url"
    if _IP_RE.match(value):
        try:
            ipaddress.ip_address(value)
            return "ip"
        except ValueError:
            return ""
    if _HASH_RE.match(value):
        return "hash"
    if _DOMAIN_RE.match(value):
        return "domain"
    return ""


@dataclass(frozen=True)
class IOC:
    """Un indicatore normalizzato, con tipo rilevato e valore canonico."""

    value: str
    kind: str
    normalized: str = ""
    hash_algorithm: str = ""
    is_private_ip: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "kind": self.kind,
            "normalized": self.normalized or self.value,
            "hash_algorithm": self.hash_algorithm,
            "is_private_ip": self.is_private_ip,
        }


def normalize_ioc(value: str, kind: str | None = None) -> IOC:
    """Normalizza un indicatore: minuscole per domini/URL/hash, verifica IP.

    Solleva ValueError se il valore non è un IOC riconoscibile o se ``kind``
    dichiarato non corrisponde al valore.
    """
    raw = _require_str(value, "value")
    detected = detect_ioc_type(raw)
    if kind is not None:
        if kind not in IOC_KINDS:
            raise ValueError(f"kind non valido: {kind!r}")
        if detected and detected != kind:
            raise ValueError(f"valore {raw!r} non è un IOC di tipo {kind!r}")
        kind = kind
    elif not detected:
        raise ValueError(f"indicatore non riconoscibile: {raw!r}")
    else:
        kind = detected
    normalized = raw.lower()
    hash_algo = ""
    private = False
    if kind == "hash":
        hash_algo = HASH_LENGTHS[len(raw)]
    elif kind == "ip":
        try:
            private = ipaddress.ip_address(raw).is_private
        except ValueError:
            raise ValueError(f"IP non valido: {raw!r}")
    elif kind == "url":
        parsed = urllib.parse.urlparse(raw)
        if not parsed.netloc:
            raise ValueError(f"URL non valido: {raw!r}")
        normalized = urllib.parse.urlunparse(
            (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/",
             parsed.params, parsed.query, "")
        )
    elif kind == "domain":
        normalized = raw.lower().removeprefix("www.")
    return IOC(value=raw, kind=kind, normalized=normalized,
               hash_algorithm=hash_algo, is_private_ip=private)


class IOCNormalizer:
    """Normalizza lotti di indicatori, scartando i duplicati."""

    def normalize(self, value: str, kind: str | None = None) -> IOC:
        return normalize_ioc(value, kind)

    def normalize_many(self, values: Iterable[str]) -> list[IOC]:
        seen: set[str] = set()
        out: list[IOC] = []
        for value in values:
            ioc = normalize_ioc(value)
            if ioc.normalized not in seen:
                seen.add(ioc.normalized)
                out.append(ioc)
        return out


def analyze_ioc(value: str, kind: str | None = None,
                context: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Analizza un singolo IOC fornito e restituisce indicatori di rischio.

    Il punteggio (0-100) è euristico: IP privato, TLD sospetto, hash debole
    (MD5), URL con parole di phishing alzano il punteggio. Non è un verdetto.
    """
    ioc = normalize_ioc(value, kind)
    ctx = dict(context or {})
    signals: list[str] = []
    score = 0
    if ioc.kind == "ip" and ioc.is_private_ip:
        signals.append("ip_privato_non_routabile")
        score += 10
    if ioc.kind == "domain":
        tld = ioc.normalized.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            signals.append(f"tld_sospetto:{tld}")
            score += 25
        if any(ch.isdigit() for ch in ioc.normalized):
            signals.append("dominio_con_cifre")
            score += 10
    if ioc.kind == "hash" and ioc.hash_algorithm == "md5":
        signals.append("hash_debole_md5")
        score += 10
    if ioc.kind == "url":
        low = ioc.normalized
        if any(k in low for k in PHISHING_KEYWORDS):
            signals.append("url_con_parole_phishing")
            score += 20
        host = urllib.parse.urlparse(low).netloc
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in SUSPICIOUS_TLDS:
            signals.append(f"tld_sospetto:{tld}")
            score += 25
        if "@" in low:
            signals.append("url_con_chiocciola")
            score += 15
    for extra in ctx.get("signals", []) or []:
        signals.append(str(extra))
    score = min(100, score + int(ctx.get("extra_score", 0) or 0))
    level = "high" if score >= 50 else ("medium" if score >= 20 else "low")
    return {"ioc": ioc.to_dict(), "score": score, "level": level,
            "signals": signals, "context": ctx}


def analyze_iocs(values: Iterable[str]) -> list[dict[str, Any]]:
    """Analizza più IOC; un valore non valido solleva ValueError."""
    return [analyze_ioc(v) for v in values]


class IOCCorrelator:
    """Correla IOC e finding forniti cercando valori condivisi.

    Non attribuisce: raggruppa solo indicatori che condividono lo stesso
    dominio, IP, hash o URL, così l'analista vede i collegamenti documentali.
    """

    def correlate(self, iocs: Iterable[str],
                  findings: Iterable[Mapping[str, Any]] | None = None
                  ) -> dict[str, Any]:
        normalized = IOCNormalizer().normalize_many(list(iocs))
        groups: dict[str, list[str]] = {}
        for ioc in normalized:
            key = ioc.normalized
            if ioc.kind == "url":
                key = urllib.parse.urlparse(ioc.normalized).netloc
            groups.setdefault(key, []).append(ioc.value)
        shared: dict[str, list[str]] = {
            k: v for k, v in groups.items() if len(v) > 1
        }
        by_kind: dict[str, int] = {}
        for ioc in normalized:
            by_kind[ioc.kind] = by_kind.get(ioc.kind, 0) + 1
        linked_findings: list[dict[str, Any]] = []
        for finding in findings or []:
            text = str(finding.get("params", "")) + str(finding.get("detail", ""))
            hits = [i.value for i in normalized if i.value.lower() in text.lower()]
            if hits:
                linked_findings.append({"finding": dict(finding), "iocs": hits})
        return {"total": len(normalized), "by_kind": by_kind,
                "shared_groups": shared, "linked_findings": linked_findings}


@dataclass
class ThreatFeed:
    """Un feed di threat intelligence autorizzato/pubblico, come struttura dati."""

    name: str
    kind: str
    source: str
    enabled: bool = True
    trusted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "kind": self.kind, "source": self.source,
                "enabled": self.enabled, "trusted": self.trusted}


class ThreatFeedManager:
    """Gestisce feed autorizzati/pubblici come strutture dati (nessuna rete)."""

    def __init__(self) -> None:
        self._feeds: dict[str, ThreatFeed] = {}

    def register(self, name: str, kind: str, source: str,
                 trusted: bool = False) -> ThreatFeed:
        name = _require_str(name, "name")
        kind = _require_str(kind, "kind")
        source = _require_str(source, "source")
        if kind not in IOC_KINDS and kind not in ("mixed", "malware", "phishing"):
            raise ValueError(f"kind feed non valido: {kind!r}")
        if name in self._feeds:
            raise ValueError(f"feed già registrato: {name!r}")
        feed = ThreatFeed(name=name, kind=kind, source=source, trusted=trusted)
        self._feeds[name] = feed
        return feed

    def get(self, name: str) -> ThreatFeed:
        feed = self._feeds.get(_require_str(name, "name"))
        if feed is None:
            raise ValueError(f"feed sconosciuto: {name!r}")
        return feed

    def enable(self, name: str) -> None:
        self.get(name).enabled = True

    def disable(self, name: str) -> None:
        self.get(name).enabled = False

    def list_feeds(self, enabled_only: bool = False) -> list[ThreatFeed]:
        return [f for f in self._feeds.values()
                if not enabled_only or f.enabled]

    def lookup(self, value: str) -> list[dict[str, Any]]:
        """Cerca un IOC nei feed registrati: restituisce solo i feed abilitati
        e compatibili col tipo, senza contattare alcuna fonte (il match reale
        va verificato consultando il feed)."""
        ioc = normalize_ioc(value)
        return [{"feed": f.name, "kind": f.kind, "trusted": f.trusted,
                 "ioc": ioc.normalized, "match": "da_verificare_sul_feed"}
                for f in self.list_feeds(enabled_only=True)
                if f.kind in (ioc.kind, "mixed")]


def analyze_phishing(url: str, page_text: str = "",
                     claimed_brand: str = "") -> dict[str, Any]:
    """Analizza indicatori di phishing da URL e testo di pagina forniti."""
    ioc = normalize_ioc(url, "url")
    host = urllib.parse.urlparse(ioc.normalized).netloc
    signals: list[str] = []
    score = 0
    if host.startswith("xn--"):
        signals.append("punycode_idn")
        score += 30
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        signals.append(f"tld_sospetto:{tld}")
        score += 20
    low_host = host.lower()
    for brand in BRAND_KEYWORDS:
        if brand in low_host and not low_host.endswith(f"{brand}.com"):
            signals.append(f"brand_in_host:{brand}")
            score += 25
    if claimed_brand:
        brand = claimed_brand.strip().lower()
        if brand and brand not in low_host:
            signals.append("brand_dichiarato_assente_dal_dominio")
            score += 15
    text = page_text.lower()
    if any(k in text for k in ("verify your account", "password", "login")):
        signals.append("pagina_chiede_credenziali")
        score += 15
    if ioc.normalized.count("-") >= 3:
        signals.append("molti_trattini_nel_dominio")
        score += 10
    score = min(100, score)
    return {"url": ioc.normalized, "host": host, "score": score,
            "level": "high" if score >= 50 else ("medium" if score >= 20 else "low"),
            "signals": signals}


def analyze_scam_website(data: Mapping[str, Any]) -> dict[str, Any]:
    """Analisi tecnica/documentale di un sito sospetto da dati forniti.

    ``data`` può contenere: url, text, has_legal_pages, rates (lista di
    percentuali annue), guarantees, company_names. Nessuna rete.
    """
    if not isinstance(data, Mapping):
        raise ValueError("data deve essere una mapping")
    url = str(data.get("url") or "")
    if not url:
        raise ValueError("data deve contenere 'url'")
    signals: list[str] = []
    score = 0
    if not data.get("has_legal_pages", True):
        signals.append("pagine_legali_assenti")
        score += 20
    if not data.get("company_names"):
        signals.append("nessuna_entita_societaria_dichiarata")
        score += 20
    for rate in data.get("rates", []) or []:
        try:
            annual = float(rate)
        except (TypeError, ValueError):
            raise ValueError(f"rate non numerico: {rate!r}")
        if annual >= 50:
            signals.append(f"rendimento_annuo_elevato:{annual:g}%")
            score += 25
            break
    if data.get("guarantees"):
        signals.append("garanzie_di_guadagno")
        score += 20
    text = str(data.get("text") or "").lower()
    if "risk-free" in text or "senza rischi" in text:
        signals.append("promessa_senza_rischi")
        score += 15
    score = min(100, score)
    return {"url": url, "score": score,
            "level": "high" if score >= 50 else ("medium" if score >= 20 else "low"),
            "signals": signals}


def analyze_brand_abuse(domain: str, brands: Iterable[str]) -> dict[str, Any]:
    """Verifica se un dominio abusa di un marchio (typosquat / sottodominio)."""
    ioc = normalize_ioc(domain, "domain")
    host = ioc.normalized
    hits: list[dict[str, Any]] = []
    for brand in brands:
        brand = _require_str(brand, "brand").lower()
        base = host.split(".")[0]
        distance = _levenshtein(base, brand)
        if brand in host and host != f"{brand}.com":
            hits.append({"brand": brand, "type": "brand_in_domain",
                         "distance": distance})
        elif 0 < distance <= 2 and len(brand) >= 4:
            hits.append({"brand": brand, "type": "typosquat_probabile",
                         "distance": distance})
    return {"domain": host, "abuse_detected": bool(hits), "hits": hits}


def analyze_fraud_indicators(data: Mapping[str, Any]) -> dict[str, Any]:
    """Analizza indicatori di frode da dati forniti (niente attribuzioni)."""
    if not isinstance(data, Mapping):
        raise ValueError("data deve essere una mapping")
    signals: list[str] = []
    score = 0
    checks = (
        ("guaranteed_returns", "rendimenti_garantiti", 25),
        ("pressure_tactics", "tattiche_di_pressione", 15),
        ("no_company_info", "nessuna_info_societaria", 20),
        ("unlicensed_claim", "dichiara_licenza_non_verificata", 20),
        ("fake_testimonials", "testimonianze_sospette", 10),
        ("upfront_payment", "pagamento_anticipato_richiesto", 15),
    )
    for key, label, weight in checks:
        if data.get(key):
            signals.append(label)
            score += weight
    score = min(100, score)
    return {"score": score,
            "level": "high" if score >= 50 else ("medium" if score >= 20 else "low"),
            "signals": signals}


def prepare_url_reputation_request(url: str, provider: str = "") -> dict[str, Any]:
    """Prepara (senza eseguire) una richiesta di reputazione URL.

    Normalizza l'URL, valida il provider dichiarato e restituisce la
    richiesta pronta; nessuna chiamata di rete avviene qui.
    """
    ioc = normalize_ioc(url, "url")
    provider = provider.strip()
    if provider and not re.match(r"^[A-Za-z0-9_-]{2,64}$", provider):
        raise ValueError(f"provider non valido: {provider!r}")
    parsed = urllib.parse.urlparse(ioc.normalized)
    return {"url": ioc.normalized, "host": parsed.netloc,
            "scheme": parsed.scheme, "provider": provider or "non_specificato",
            "status": "prepared_not_sent"}


class URLReputationConnector:
    """Connettore di reputazione URL: solo preparazione/normalizzazione."""

    def __init__(self, provider: str = "") -> None:
        self.provider = provider.strip()

    def prepare(self, url: str) -> dict[str, Any]:
        return prepare_url_reputation_request(url, self.provider)

    def prepare_many(self, urls: Iterable[str]) -> list[dict[str, Any]]:
        return [self.prepare(u) for u in urls]


def validate_wallet_indicator(address: str) -> dict[str, Any]:
    """Validazione tecnica di un indirizzo wallet (formato/checksum).

    Restituisce la famiglia rilevata (evm/btc/ltc/tron/doge/sol) o '' se non
    valida. Non identifica persone né attribuisce proprietà.
    """
    value = _require_str(address, "address")
    family = classify_address(value)
    return {"address": value, "valid": bool(family), "family": family,
            "note": "validazione tecnica del formato; nessuna attribuzione"}


def generate_fraud_report(case_id: str, indicators: Iterable[Mapping[str, Any]],
                          analyst: str = "") -> dict[str, Any]:
    """Genera un report di frode documentale da indicatori forniti."""
    case_id = _require_str(case_id, "case_id")
    items = [dict(i) for i in indicators]
    if not items:
        raise ValueError("indicators non può essere vuoto")
    total = sum(int(i.get("score", 0) or 0) for i in items)
    avg = round(total / len(items), 1)
    signals = sorted({s for i in items for s in i.get("signals", []) or []})
    return {"case_id": case_id, "analyst": analyst, "indicators": items,
            "indicator_count": len(items), "average_score": avg,
            "level": "high" if avg >= 50 else ("medium" if avg >= 20 else "low"),
            "signals": signals,
            "disclaimer": "Indicatori documentali da verificare; non un verdetto."}


@dataclass
class EvidenceItem:
    """Un'evidenza di incidente con hash di integrità e catena di custodia."""

    evidence_id: str
    kind: str
    description: str
    content_hash: str
    collected_by: str = ""
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {"evidence_id": self.evidence_id, "kind": self.kind,
                "description": self.description, "content_hash": self.content_hash,
                "collected_by": self.collected_by, "notes": list(self.notes)}


class IncidentEvidenceManager:
    """Gestisce evidenze di incidente in memoria, con hash di integrità."""

    def __init__(self) -> None:
        self._items: dict[str, EvidenceItem] = {}

    @staticmethod
    def hash_content(content: bytes | str) -> str:
        data = content.encode("utf-8") if isinstance(content, str) else content
        return hashlib.sha256(data).hexdigest()

    def add(self, evidence_id: str, kind: str, description: str,
            content: bytes | str, collected_by: str = "") -> EvidenceItem:
        evidence_id = _require_str(evidence_id, "evidence_id")
        kind = _require_str(kind, "kind")
        if evidence_id in self._items:
            raise ValueError(f"evidenza già presente: {evidence_id!r}")
        item = EvidenceItem(evidence_id=evidence_id, kind=kind,
                            description=_require_str(description, "description"),
                            content_hash=self.hash_content(content),
                            collected_by=collected_by)
        self._items[evidence_id] = item
        return item

    def get(self, evidence_id: str) -> EvidenceItem:
        item = self._items.get(_require_str(evidence_id, "evidence_id"))
        if item is None:
            raise ValueError(f"evidenza sconosciuta: {evidence_id!r}")
        return item

    def verify(self, evidence_id: str, content: bytes | str) -> bool:
        return self.get(evidence_id).content_hash == self.hash_content(content)

    def list_evidence(self) -> list[EvidenceItem]:
        return list(self._items.values())


__all__ = [
    "IOC", "IOC_KINDS", "IOCNormalizer", "IOCCorrelator", "ThreatFeed",
    "ThreatFeedManager", "EvidenceItem", "IncidentEvidenceManager",
    "URLReputationConnector",
    "detect_ioc_type", "normalize_ioc", "analyze_ioc", "analyze_iocs",
    "analyze_phishing", "analyze_scam_website", "analyze_brand_abuse",
    "analyze_fraud_indicators", "prepare_url_reputation_request",
    "validate_wallet_indicator", "generate_fraud_report",
]
