"""Analisi di contenuti social pubblici: brand, organizzazioni, pagine pubbliche.

Limiti obbligatori: questo modulo lavora SOLO su contenuti pubblici
forniti dal chiamante (post, pagine, metadati gia' raccolti). Non
profilazione di privati, non aggregazione di account, contatti, luoghi
o abitudini di una persona. Non esegue richieste di rete ne' accessi a
piattaforme: ogni funzione e' pura e lavora su dati forniti.

Funzioni pure, solo libreria standard. ``ValueError`` su input non validi.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlparse

__all__ = [
    "BrandProfile",
    "PublicPageSnapshot",
    "PublicPost",
    "SocialEvidence",
    "analyze_public_content",
    "analyze_public_organization",
    "analyze_social_links",
    "build_public_content_timeline",
    "check_account_consistency",
    "collect_social_evidence",
    "compare_page_snapshots",
    "detect_brand_impersonation",
    "parse_social_metadata",
    "scam_account_indicators",
]

_URL_RE = re.compile(r"https?://[^\s)\"'<>]+")
_HASHTAG_RE = re.compile(r"#([\wÀ-ÿ]{2,50})")
_MENTION_RE = re.compile(r"@([\w.]{2,50})")
_HANDLE_RE = re.compile(r"^@?[A-Za-z0-9._]{2,50}$")
_STOPWORDS = {
    "il", "lo", "la", "i", "gli", "le", "di", "a", "da", "in", "con", "su",
    "per", "tra", "fra", "che", "e", "o", "ma", "non", "si", "un", "una",
    "uno", "the", "a", "an", "and", "or", "of", "to", "in", "on", "for",
    "is", "are", "this", "that", "with", "de", "el", "la", "en", "y",
}


def _require_mapping(value: Any, nome: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{nome} deve essere un mapping")
    return value


def _require_text(value: Any, nome: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{nome} deve essere una stringa non vuota")
    return value.strip()


def _similarity(a: str, b: str) -> float:
    """Similarita' 0..1 tra due stringhe (rapporto di SequenceMatcher)."""
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()


@dataclass(frozen=True)
class PublicPost:
    """Un contenuto pubblico fornito (post di pagina/brand/organizzazione)."""

    platform: str
    handle: str
    text: str
    url: str = ""
    published_at: str = ""
    likes: int = 0
    shares: int = 0

    def __post_init__(self) -> None:
        if not self.platform.strip():
            raise ValueError("platform non puo' essere vuota")
        if not _HANDLE_RE.match(self.handle.strip()):
            raise ValueError(f"handle non valido: {self.handle!r}")
        if not self.text.strip():
            raise ValueError("text non puo' essere vuoto")
        if self.likes < 0 or self.shares < 0:
            raise ValueError("likes e shares non possono essere negativi")


@dataclass(frozen=True)
class PublicPageSnapshot:
    """Snapshot di una pagina pubblica in un dato momento."""

    url: str
    captured_at: str
    title: str = ""
    description: str = ""
    followers: int | None = None
    links: tuple[str, ...] = ()
    fields: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.url.strip():
            raise ValueError("url non puo' essere vuota")
        if not self.captured_at.strip():
            raise ValueError("captured_at non puo' essere vuota")
        if self.followers is not None and self.followers < 0:
            raise ValueError("followers non puo' essere negativo")


@dataclass(frozen=True)
class BrandProfile:
    """Profilo di riferimento di un brand/organizzazione noto (fornito)."""

    name: str
    official_handles: tuple[str, ...] = ()
    official_domains: tuple[str, ...] = ()
    official_urls: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("name non puo' essere vuoto")


@dataclass(frozen=True)
class SocialEvidence:
    """Riferimento di evidenza: URL, timestamp e contesto di un contenuto."""

    url: str
    captured_at: str
    context: str = ""
    platform: str = ""
    handle: str = ""
    note: str = ""

    def __post_init__(self) -> None:
        if not self.url.strip():
            raise ValueError("url non puo' essere vuota")
        if not self.captured_at.strip():
            raise ValueError("captured_at non puo' essere vuota")


def analyze_public_content(posts: Sequence[PublicPost | Mapping[str, Any]]) -> dict[str, Any]:
    """Statistiche descrittive su contenuti pubblici forniti.

    Restituisce conteggi, hashtag/URL piu' frequenti, parole frequenti
    (stopword escluse) e intervallo temporale. Non attribuisce i contenuti
    a persone: descrive solo il corpus fornito.
    """
    if not posts:
        raise ValueError("posts non puo' essere vuoto")
    norm: list[PublicPost] = []
    for item in posts:
        if isinstance(item, PublicPost):
            norm.append(item)
        elif isinstance(item, Mapping):
            norm.append(PublicPost(
                platform=str(item.get("platform", "")),
                handle=str(item.get("handle", "")),
                text=str(item.get("text", "")),
                url=str(item.get("url", "") or ""),
                published_at=str(item.get("published_at", "") or ""),
                likes=int(item.get("likes", 0) or 0),
                shares=int(item.get("shares", 0) or 0),
            ))
        else:
            raise ValueError("ogni post deve essere PublicPost o mapping")
    hashtags: Counter[str] = Counter()
    urls: Counter[str] = Counter()
    words: Counter[str] = Counter()
    platforms: Counter[str] = Counter()
    for post in norm:
        platforms[post.platform] += 1
        hashtags.update(h.lower() for h in _HASHTAG_RE.findall(post.text))
        urls.update(_URL_RE.findall(post.text))
        for word in re.findall(r"[A-Za-zÀ-ÿ]{3,}", post.text.lower()):
            if word not in _STOPWORDS:
                words[word] += 1
    dates = sorted(p for p in (p.published_at for p in norm) if p)
    return {
        "total_posts": len(norm),
        "by_platform": dict(platforms),
        "total_likes": sum(p.likes for p in norm),
        "total_shares": sum(p.shares for p in norm),
        "top_hashtags": hashtags.most_common(10),
        "top_urls": urls.most_common(10),
        "top_words": words.most_common(10),
        "first_published_at": dates[0] if dates else None,
        "last_published_at": dates[-1] if dates else None,
    }


def parse_social_metadata(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Normalizza i metadati di un contenuto pubblico fornito.

    Valida URL e handle; campi assenti diventano ``None``/liste vuote.
    Non arricchisce i dati con altre fonti.
    """
    raw = _require_mapping(raw, "raw")
    platform = _require_text(raw.get("platform"), "platform")
    handle = _require_text(raw.get("handle"), "handle")
    if not _HANDLE_RE.match(handle):
        raise ValueError(f"handle non valido: {handle!r}")
    url = str(raw.get("url") or "").strip()
    if url:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"url non valido: {url!r}")
    text = str(raw.get("text") or "")
    return {
        "platform": platform,
        "handle": handle.lstrip("@"),
        "url": url or None,
        "text": text,
        "hashtags": sorted({h.lower() for h in _HASHTAG_RE.findall(text)}),
        "mentions": sorted({m.lower() for m in _MENTION_RE.findall(text)}),
        "urls": sorted(set(_URL_RE.findall(text))),
        "published_at": str(raw.get("published_at") or "") or None,
        "author_type": str(raw.get("author_type") or "") or None,
        "is_verified": bool(raw.get("is_verified", False)),
        "followers": raw.get("followers"),
        "raw_keys": sorted(raw.keys()),
    }


def compare_page_snapshots(
    old: PublicPageSnapshot, new: PublicPageSnapshot
) -> dict[str, Any]:
    """Confronta due snapshot della stessa pagina pubblica.

    Restituisce campi cambiati, link aggiunti/rimossi e variazione di
    follower. Le due snapshot devono riferirsi allo stesso URL.
    """
    if not isinstance(old, PublicPageSnapshot) or not isinstance(new, PublicPageSnapshot):
        raise ValueError("old e new devono essere PublicPageSnapshot")
    if urlparse(old.url).netloc != urlparse(new.url).netloc or old.url != new.url:
        raise ValueError("gli snapshot devono riferirsi allo stesso URL")
    changed: dict[str, dict[str, Any]] = {}
    for key in ("title", "description"):
        if getattr(old, key) != getattr(new, key):
            changed[key] = {"before": getattr(old, key), "after": getattr(new, key)}
    for key in set(old.fields) | set(new.fields):
        if old.fields.get(key) != new.fields.get(key):
            changed[key] = {"before": old.fields.get(key), "after": new.fields.get(key)}
    old_links, new_links = set(old.links), set(new.links)
    follower_delta = None
    if old.followers is not None and new.followers is not None:
        follower_delta = new.followers - old.followers
    return {
        "url": old.url,
        "from": old.captured_at,
        "to": new.captured_at,
        "changed_fields": changed,
        "links_added": sorted(new_links - old_links),
        "links_removed": sorted(old_links - new_links),
        "follower_delta": follower_delta,
        "has_changes": bool(changed or old_links != new_links or follower_delta),
    }


def detect_brand_impersonation(
    candidate: Mapping[str, Any], brand: BrandProfile
) -> dict[str, Any]:
    """Confronta un profilo pubblico candidato con un brand noto fornito.

    Handle ufficiale esatto non e' impersonificazione per il solo fatto
    di essere identico: senza dominio/claim in conflitto il rischio e'
    basso. Varianti separator/visualmente simili restano da verificare.
    Il risultato e' un indicatore, non una prova.
    """
    from ..analysis.social_match import compare_handles, normalize_handle

    candidate = _require_mapping(candidate, "candidate")
    if not isinstance(brand, BrandProfile):
        raise ValueError("brand deve essere un BrandProfile")
    name = _require_text(candidate.get("display_name") or candidate.get("name"), "display_name")
    handle = _require_text(candidate.get("handle"), "handle")
    name_sim = _similarity(name, brand.name)
    comparisons = [
        compare_handles(official, handle) for official in brand.official_handles
    ]
    best = max(comparisons, key=lambda item: item["similarity"], default=None)
    handle_sim = float(best["similarity"]) if best else 0.0
    relation = str(best["relation"]) if best else "non_confrontabile"
    exact_official = relation == "esatto"

    # ``url`` puo' essere URL del profilo social: il suo host e' la
    # piattaforma, non il sito collegato. Solo website/linked_url o un
    # url fuori dalle piattaforme note conta come dominio collegato.
    raw_url = str(
        candidate.get("website") or candidate.get("linked_url")
        or candidate.get("external_url") or candidate.get("url") or ""
    )
    parsed = urlparse(raw_url) if raw_url else None
    domain = (parsed.hostname or "").lower().removeprefix("www.") if parsed else ""
    platform_hosts = {
        "facebook.com", "github.com", "instagram.com", "linkedin.com",
        "reddit.com", "t.me", "tiktok.com", "twitter.com", "x.com",
        "youtube.com",
    }
    if domain in platform_hosts or any(domain.endswith("." + host) for host in platform_hosts):
        domain = ""
    official_domains = {
        str(value).strip().lower().removeprefix("www.").split("/", 1)[0].split(":", 1)[0]
        for value in brand.official_domains if str(value).strip()
    }
    domain_official = bool(domain) and any(
        domain == official or domain.endswith("." + official)
        for official in official_domains
    )
    claims_official = bool(candidate.get("claims_official"))

    signals: list[str] = []
    if exact_official:
        signals.append("handle ufficiale esatto")
    elif relation in {"variante_separatori", "somiglianza_visiva", "simile"}:
        signals.append("handle simile ma non ufficiale")
    if name_sim >= 0.85 and not exact_official:
        signals.append("nome molto simile al brand")
    if domain and not domain_official:
        signals.append("dominio collegato non ufficiale")
    if claims_official and not exact_official:
        signals.append("dichiara di essere ufficiale senza riscontro")
    elif claims_official and exact_official and domain and not domain_official:
        signals.append("dichiara ufficialita' ma collega un dominio non ufficiale")

    if exact_official and not (domain and not domain_official):
        score = 0.05
        risk = "basso"
        verdict = "coerente con handle ufficiale fornito; identita' non attribuita automaticamente"
    elif exact_official:
        score = 0.82 if claims_official else 0.58
        risk = "alto" if claims_official else "medio"
        verdict = "da verificare: handle ufficiale ma dominio collegato in conflitto"
    else:
        score = round(min(
            1.0,
            0.42 * name_sim + 0.48 * handle_sim
            + (0.18 if domain and not domain_official else 0.0)
            + (0.12 if claims_official else 0.0),
        ), 3)
        risk = "alto" if score >= 0.8 and signals else "medio" if score >= 0.55 else "basso"
        verdict = (
            "da verificare: possibile impersonificazione"
            if risk == "alto" else "nessun segnale forte"
        )
    return {
        "candidate_handle": handle,
        "normalized_handle": normalize_handle(handle),
        "brand": brand.name,
        "name_similarity": round(name_sim, 3),
        "handle_similarity": round(handle_sim, 3),
        "handle_relation": relation,
        "exact_official_handle": exact_official,
        "domain": domain or None,
        "domain_official": domain_official,
        "signals": signals,
        "score": round(float(score), 3),
        "risk": risk,
        "verdict": verdict,
        "identity_assertion": False,
    }


def scam_account_indicators(profile: Mapping[str, Any]) -> dict[str, Any]:
    """Segnali di account potenzialmente fraudolento da contenuti forniti.

    Elenca indicatori tecnici/linguistici (promesse di guadagno,
    urgenza, link esterni sospetti, incongruenze). E' un punteggio di
    rischio, non una condanna: ogni segnale va verificato.
    """
    profile = _require_mapping(profile, "profile")
    text = " ".join(str(profile.get(k) or "") for k in ("bio", "description", "text", "name"))
    signals: list[str] = []
    lowered = text.lower()
    for pattern, label in (
        (r"guadagn[oa] (facile|rapido|garantito|sicuro)", "promessa di guadagno garantito"),
        (r"(raddoppi|moltiplic)a (il tuo|i tuoi) (soldi|bitcoin|investimento)", "promessa di raddoppio fondi"),
        (r"(offerta|promo).{0,20}(scade|ultim[ei]|solo oggi)", "urgenza artificiale"),
        (r"(investi|invia).{0,30}(bitcoin|btc|usdt|crypto)", "richiesta di invio crypto"),
        (r"(supporto|assistenza).{0,20}(whatsapp|telegram)", "contatto solo via chat privata"),
        (r"giveaway|airdrop gratis", "giveaway/airdrop sospetto"),
    ):
        if re.search(pattern, lowered):
            signals.append(label)
    followers = profile.get("followers")
    following = profile.get("following")
    if isinstance(followers, (int, float)) and isinstance(following, (int, float)):
        if following > 0 and followers / following < 0.05 and following > 500:
            signals.append("rapporto follower/following molto squilibrato")
    created = str(profile.get("created_at") or "")
    if created and str(profile.get("claims_established") or "").lower() in ("true", "1", "si"):
        signals.append("dichiara anzianita' non coerente con data di creazione fornita")
    if profile.get("is_verified") is False and profile.get("claims_official"):
        signals.append("dichiara ufficialita' senza verifica")
    score = min(1.0, len(signals) * 0.25)
    return {
        "signals": signals,
        "signal_count": len(signals),
        "score": round(score, 3),
        "risk": "alto" if score >= 0.75 else "medio" if score >= 0.5 else "basso",
    }


def build_public_content_timeline(
    posts: Sequence[PublicPost | Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Ordina contenuti pubblici per data (quelli senza data vanno in coda)."""
    if not posts:
        raise ValueError("posts non puo' essere vuoto")
    items: list[dict[str, Any]] = []
    for item in posts:
        if isinstance(item, PublicPost):
            data = {"platform": item.platform, "handle": item.handle,
                    "text": item.text, "url": item.url, "published_at": item.published_at}
        elif isinstance(item, Mapping):
            data = {"platform": str(item.get("platform", "")),
                    "handle": str(item.get("handle", "")),
                    "text": str(item.get("text", "")),
                    "url": str(item.get("url", "") or ""),
                    "published_at": str(item.get("published_at", "") or "")}
            if not data["text"]:
                raise ValueError("ogni post deve avere text non vuoto")
        else:
            raise ValueError("ogni post deve essere PublicPost o mapping")
        items.append(data)
    dated = [i for i in items if i["published_at"]]
    undated = [i for i in items if not i["published_at"]]
    dated.sort(key=lambda i: i["published_at"])
    return dated + undated


def analyze_social_links(links: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Analizza collegamenti dichiarati tra pagine/siti/organizzazioni.

    Raggruppa per dominio e piattaforma, segnala domini che compaiono
    come "ufficiali" in piu' contesti diversi. I link sono quelli
    dichiarati pubblicamente, non inferenze.
    """
    links = list(links)
    if not links:
        raise ValueError("links non puo' essere vuoto")
    domains: Counter[str] = Counter()
    platforms: Counter[str] = Counter()
    by_domain: dict[str, list[str]] = {}
    for link in links:
        link = _require_mapping(link, "link")
        url = _require_text(link.get("url"), "url")
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"url non valido: {url!r}")
        domain = parsed.netloc.lower()
        domains[domain] += 1
        platform = str(link.get("platform") or link.get("source") or "sconosciuta")
        platforms[platform] += 1
        by_domain.setdefault(domain, []).append(platform)
    shared = {d: sorted(set(p)) for d, p in by_domain.items() if len(set(p)) > 1}
    return {
        "total_links": len(links),
        "unique_domains": len(domains),
        "by_domain": dict(domains),
        "by_platform": dict(platforms),
        "domains_shared_across_platforms": shared,
        "note": "I link sono dichiarati pubblicamente; la condivisione di un dominio non prova un legame organizzativo.",
    }


def analyze_public_organization(org: Mapping[str, Any]) -> dict[str, Any]:
    """Valuta la presenza digitale dichiarata di un'organizzazione.

    Canali forniti (sito, social, registri) -> punteggio di completezza
    e lacune. Non verifica l'esistenza legale dell'organizzazione.
    """
    org = _require_mapping(org, "org")
    name = _require_text(org.get("name"), "name")
    channels = org.get("channels") or {}
    if not isinstance(channels, Mapping):
        raise ValueError("channels deve essere un mapping")
    present = [k for k, v in channels.items() if v]
    expected = ("website", "linkedin", "x", "facebook", "instagram", "youtube")
    missing = [c for c in expected if c not in present]
    score = round(len(present) / len(expected), 3) if expected else 0.0
    return {
        "name": name,
        "channels_present": sorted(present),
        "channels_missing": missing,
        "presence_score": score,
        "has_website": bool(channels.get("website")),
        "registration_id": org.get("registration_id"),
        "gaps": [f"canale assente: {c}" for c in missing],
        "note": "Punteggio di completezza dei canali dichiarati, non di affidabilita'.",
    }


def check_account_consistency(
    statements: Sequence[Mapping[str, Any]], posts: Sequence[PublicPost | Mapping[str, Any]]
) -> dict[str, Any]:
    """Confronta dichiarazioni (bio/sito) con i contenuti pubblicati.

    Segnala incongruenze testuali: es. dichiara una sede ma i post ne
    indicano un'altra, dichiara un sito ma i link puntano altrove.
    """
    statements = list(statements)
    if not statements:
        raise ValueError("statements non puo' essere vuoto")
    inconsistencies: list[str] = []
    declared_sites: set[str] = set()
    declared_locations: set[str] = set()
    for stmt in statements:
        stmt = _require_mapping(stmt, "statement")
        if stmt.get("website"):
            declared_sites.add(urlparse(str(stmt["website"])).netloc.lower())
        if stmt.get("location"):
            declared_locations.add(str(stmt["location"]).strip().lower())
    post_domains: set[str] = set()
    post_text = ""
    for post in posts:
        text = post.text if isinstance(post, PublicPost) else str(post.get("text", ""))
        post_text += " " + text
        for url in _URL_RE.findall(text):
            post_domains.add(urlparse(url).netloc.lower())
    if declared_sites and post_domains and not (declared_sites & post_domains):
        inconsistencies.append("i link nei post non includono il sito dichiarato")
    for loc in declared_locations:
        if loc and loc not in post_text.lower() and len(post_text.strip()) > 50:
            inconsistencies.append(f"sede dichiarata ({loc}) mai menzionata nei contenuti forniti")
    return {"inconsistencies": inconsistencies, "count": len(inconsistencies),
            "consistent": not inconsistencies}


def collect_social_evidence(items: Iterable[Mapping[str, Any]]) -> list[SocialEvidence]:
    """Raccoglie riferimenti di evidenza (URL/timestamp/contesto) validati."""
    evidence: list[SocialEvidence] = []
    for item in items:
        item = _require_mapping(item, "item")
        url = _require_text(item.get("url"), "url")
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"url non valido: {url!r}")
        evidence.append(SocialEvidence(
            url=url,
            captured_at=_require_text(item.get("captured_at"), "captured_at"),
            context=str(item.get("context") or ""),
            platform=str(item.get("platform") or ""),
            handle=str(item.get("handle") or ""),
            note=str(item.get("note") or ""),
        ))
    if not evidence:
        raise ValueError("items non puo' essere vuoto")
    return evidence
