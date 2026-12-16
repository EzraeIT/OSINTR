"""Matching prudente username/profili social, anti-omonimia.

Un handle identico su piu' piattaforme prova solo che lo stesso nome
utente esiste in piu' posti: puo' essere la stessa persona, un omonimo,
un marchio o un account difensivo. Questo modulo separa quindi:

- esistenza del profilo (found/not_found/inconclusive);
- somiglianza dell'handle (esatto, variante, simile, diverso);
- corroborazioni indipendenti (link ufficiale/reciproco, stesso sito,
  stessa email/telefono/identificativo societario pubblico);
- conflitti tra identificatori forti.

``identity_assertion`` resta sempre ``False``: anche un collegamento
corroborato non attribuisce automaticamente l'identita'.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from difflib import SequenceMatcher
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

__all__ = [
    "assess_social_profiles",
    "compare_handles",
    "handle_specificity",
    "normalize_handle",
    "normalize_platform_name",
]

_GENERIC_HANDLES = frozenset({
    "about", "account", "admin", "administrator", "app", "beta", "blog",
    "business", "channel", "community", "company", "contact", "customer",
    "customerservice", "dev", "developer", "digital", "example", "fan",
    "fans", "global", "group", "hello", "help", "home", "info", "italia",
    "italy", "jobs", "live", "marketing", "media", "news", "official",
    "officialpage", "online", "page", "press", "private", "profile",
    "public", "real", "sales", "service", "services", "shop", "social",
    "store", "studio", "support", "team", "test", "the", "tv", "user",
    "username", "video", "videos", "web", "world",
})
_GENERIC_TOKENS = frozenset({
    "admin", "app", "blog", "business", "channel", "community", "company",
    "contact", "customer", "dev", "digital", "fan", "fans", "global",
    "group", "hello", "help", "info", "italia", "italy", "live", "media",
    "news", "official", "online", "page", "press", "real", "sales",
    "service", "services", "shop", "social", "store", "studio", "support",
    "team", "the", "tv", "user", "video", "videos", "web", "world",
})
_PLATFORM_ALIASES = {
    "twitter": "x",
    "twitter_x": "x",
    "x_twitter": "x",
    "x (twitter)": "x",
    "linkedin_company": "linkedin",
    "youtube_channel": "youtube",
}
_EXISTENCE_SOURCES = frozenset({
    "sherlock", "maigret", "socialscan", "basic_username_check",
    "fallback_basic", "username_footprint",
})
_PLATFORM_HOSTS = frozenset({
    "facebook.com", "github.com", "gitlab.com", "instagram.com",
    "linkedin.com", "reddit.com", "t.me", "telegram.me", "tiktok.com",
    "twitter.com", "x.com", "youtube.com",
})
_HANDLE_CHARS_RE = re.compile(r"[^\w.-]+", re.UNICODE)
_SEPARATOR_RE = re.compile(r"[._-]+")
_YEAR_SUFFIX_RE = re.compile(r"(?:19|20)\d{2}$")


def normalize_handle(value: Any) -> str:
    """Handle confrontabile: NFKC, senza @, casefold, niente spazi."""
    text = unicodedata.normalize("NFKC", str(value or "")).strip()
    text = text.strip(" \t\r\n.,;:()[]{}<>\"'")
    if text.startswith("@"):
        text = text[1:]
    text = re.sub(r"\s+", "", text)
    return text.casefold()


def normalize_platform_name(value: Any) -> str:
    text = unicodedata.normalize("NFKC", str(value or "")).strip().casefold()
    text = re.sub(r"^https?://", "", text)
    text = text.removeprefix("www.").strip(" .:;/")
    if "/" in text:
        text = text.split("/", 1)[0]
    if "." in text:
        parts = [part for part in text.split(".") if part]
        if len(parts) >= 2:
            text = parts[-2]
    text = re.sub(r"[\s-]+", "_", text)
    return _PLATFORM_ALIASES.get(text, text)


def _compact_handle(value: str) -> str:
    return _SEPARATOR_RE.sub("", value)


def _handle_tokens(value: str) -> list[str]:
    tokens = [token for token in _SEPARATOR_RE.split(value) if token]
    if len(tokens) == 1:
        # Spezza anche transizioni lettera/cifra per riconoscere
        # combinazioni generiche tipo support2024 o newsitalia.
        tokens = re.findall(r"[a-zà-ÿ]+|\d+", value, flags=re.IGNORECASE)
    return tokens


def handle_specificity(value: Any) -> dict[str, Any]:
    """Quanto un handle e' distintivo, da 0 (generico) a 1 (specifico).

    Non e' una probabilita' di identita': serve solo a impedire che
    handle corti/generici accumulino confidenza come identificatori
    forti per il solo fatto di esistere su molte piattaforme.
    """
    handle = normalize_handle(value)
    reasons: list[str] = []
    if not handle or _HANDLE_CHARS_RE.search(handle):
        return {
            "handle": handle or None,
            "score": 0.0,
            "label": "non_valido",
            "generic": True,
            "reasons": ["handle vuoto o con caratteri non validi"],
        }
    compact = _compact_handle(handle)
    tokens = _handle_tokens(handle)
    generic = compact in _GENERIC_HANDLES or (
        bool(tokens) and all(token in _GENERIC_TOKENS or token.isdigit()
                             for token in tokens)
    )
    score = 0.28 + min(0.42, max(0, len(compact) - 4) * 0.045)
    if any(sep in handle for sep in "._-"):
        score += 0.05
        reasons.append("separatore interno")
    classes = sum((
        any(ch.isalpha() for ch in handle),
        any(ch.isdigit() for ch in handle),
        any(ch in "._-" for ch in handle),
    ))
    if classes >= 3:
        score += 0.06
        reasons.append("combinazione lettere/cifre/separatore")
    if len(compact) <= 4:
        score = min(score, 0.30)
        reasons.append("handle molto corto: collisioni frequenti")
    elif len(compact) <= 6:
        score = min(score, 0.52)
        reasons.append("handle corto")
    if generic:
        score = min(score, 0.24)
        reasons.append("handle generico/di ruolo")
    elif tokens and any(token in _GENERIC_TOKENS for token in tokens):
        score -= 0.10
        reasons.append("contiene un token generico")
    if compact.isdigit():
        score = min(score, 0.18)
        reasons.append("solo cifre")
    if _YEAR_SUFFIX_RE.search(compact):
        score -= 0.05
        reasons.append("suffisso anno comune")
    if len(set(compact)) <= 3 and len(compact) >= 6:
        score -= 0.12
        reasons.append("pochi caratteri distinti/ripetizioni")
    if not reasons:
        reasons.append("handle sufficientemente distintivo")
    score = round(max(0.05, min(0.96, score)), 3)
    label = "alta" if score >= 0.72 else "media" if score >= 0.48 else "bassa"
    return {
        "handle": handle,
        "score": score,
        "label": label,
        "generic": bool(generic),
        "reasons": reasons,
    }


def compare_handles(seed: Any, candidate: Any) -> dict[str, Any]:
    """Relazione tra due handle, senza attribuire identita'."""
    left = normalize_handle(seed)
    right = normalize_handle(candidate)
    if not left or not right:
        relation = "non_confrontabile"
        similarity = 0.0
    elif left == right:
        relation = "esatto"
        similarity = 1.0
    elif _compact_handle(left) == _compact_handle(right):
        relation = "variante_separatori"
        similarity = 0.96
    else:
        similarity = SequenceMatcher(None, left, right).ratio()
        # Sostituzioni visive comuni sono somiglianza, non equivalenza:
        # possono indicare impersonificazione quanto un omonimo.
        visual_left = left.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"}))
        visual_right = right.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"}))
        if visual_left == visual_right:
            relation = "somiglianza_visiva"
            similarity = max(similarity, 0.92)
        elif similarity >= 0.86 and min(len(left), len(right)) >= 5:
            relation = "simile"
        else:
            relation = "diverso"
    return {
        "seed_handle": left or None,
        "candidate_handle": right or None,
        "relation": relation,
        "similarity": round(float(similarity), 3),
        "specificity": handle_specificity(right or left),
        "identity_assertion": False,
    }


def _clean(value: Any, limit: int = 300) -> str:
    text = unicodedata.normalize("NFKC", str(value or ""))
    text = "".join(ch for ch in text if ch.isprintable() or ch in " \t")
    return re.sub(r"\s+", " ", text).strip()[:limit]


def _domain(value: Any) -> str:
    text = _clean(value, 400).casefold()
    if not text:
        return ""
    if "@" in text and "://" not in text:
        text = text.rsplit("@", 1)[-1]
    if "://" in text:
        try:
            text = urlsplit(text).hostname or ""
        except ValueError:
            return ""
    else:
        text = text.split("/", 1)[0].split(":", 1)[0]
    text = text.removeprefix("www.").rstrip(".")
    if text in _PLATFORM_HOSTS or any(
        text.endswith("." + host) for host in _PLATFORM_HOSTS
    ):
        return ""
    return text if "." in text else ""


def _normalized_name(value: Any) -> str:
    text = unicodedata.normalize("NFKD", _clean(value, 160)).casefold()
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return re.sub(r"[^a-z0-9]+", " ", text).strip()


def _values(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _first_text(profile: Mapping[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        value = profile.get(key)
        if isinstance(value, (list, tuple, set)):
            value = next(iter(value), "")
        text = _clean(value)
        if text:
            return text
    return ""


def _identifier_set(profile: Mapping[str, Any], keys: Iterable[str],
                    *, domain: bool = False) -> set[str]:
    values: set[str] = set()
    for key in keys:
        for value in _values(profile.get(key)):
            text = _domain(value) if domain else _clean(value, 200).casefold()
            if key in {"phone", "telefono", "telephone"}:
                text = re.sub(r"\D", "", text)
                if len(text) < 7:
                    text = ""
            if text:
                values.add(text)
    return values


def _status(profile: Mapping[str, Any]) -> str:
    raw = _clean(profile.get("status") or profile.get("state") or "").casefold()
    raw = raw.replace("-", "_").replace(" ", "_")
    if raw in {"found", "exists", "taken", "present", "confirmed"}:
        return "found"
    if raw in {"not_found", "absent", "available", "missing"}:
        return "not_found"
    if raw in {"rate_limit", "rate_limited", "429"}:
        return "rate_limit"
    if raw in {"unavailable", "blocked", "error", "unknown", "inconclusive"}:
        return "unavailable"
    if profile.get("likely_exists") is True:
        return "found"
    if profile.get("likely_exists") is False:
        return "not_found"
    return "found" if profile.get("url") or profile.get("handle") else "unavailable"


def _source_family(source: str) -> str:
    source = normalize_platform_name(source)
    if source in _EXISTENCE_SOURCES:
        return "controllo_esistenza"
    if source in {"official_link", "site_link", "website"}:
        return "link_ufficiale"
    if source in {"contact_discovery", "profile_contacts", "profile_metadata"}:
        return "metadati_profilo"
    return source or "fonte_non_dichiarata"


def assess_social_profiles(
    seed: Any,
    profiles: Iterable[Mapping[str, Any]],
    *,
    context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Classifica profili candidati rispetto a un handle seed.

    ``context`` puo' contenere ``display_name``, ``website``/``domain``,
    ``email``, ``phone``, ``company_id`` e ``official_platforms``.
    Un profilo puo' dichiarare ``official_link`` o ``reciprocal_link``
    solo quando il collegamento e' stato osservato, non inferito.
    """
    seed_handle = normalize_handle(seed)
    context = context or {}
    seed_specificity = handle_specificity(seed_handle)
    context_domains = _identifier_set(
        context, ("website", "domain", "official_domain", "url"), domain=True
    )
    context_emails = _identifier_set(context, ("email", "emails"))
    context_phones = _identifier_set(context, ("phone", "telefono", "telephone"))
    context_company_ids = _identifier_set(
        context, ("company_id", "cnpj", "piva", "vat", "registration_id")
    )
    context_name = _normalized_name(
        context.get("display_name") or context.get("name") or ""
    )
    official_platforms = {
        normalize_platform_name(value)
        for value in _values(context.get("official_platforms"))
        if _clean(value)
    }

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for raw_profile in profiles or []:
        if not isinstance(raw_profile, Mapping):
            continue
        platform = normalize_platform_name(
            raw_profile.get("platform") or raw_profile.get("site")
            or raw_profile.get("service") or ""
        )
        url = _clean(raw_profile.get("url") or raw_profile.get("profile_url"), 500)
        if not platform and url:
            try:
                platform = normalize_platform_name(urlsplit(url).hostname or "")
            except ValueError:
                platform = ""
        handle = normalize_handle(
            raw_profile.get("handle") or raw_profile.get("username")
            or raw_profile.get("account") or ""
        )
        if not handle and url:
            segments = [segment.lstrip("@") for segment in urlsplit(url).path.split("/") if segment]
            # Salta contenitori noti; l'ultimo segmento utile e' spesso
            # l'handle, ma non inventarlo da pagine di servizio.
            containers = {"user", "users", "profile", "profiles", "channel", "in", "u"}
            useful = [segment for segment in segments if segment.casefold() not in containers]
            if useful and useful[-1].casefold() not in {
                "about", "login", "search", "settings", "share", "watch",
            }:
                handle = normalize_handle(useful[-1])
        if not platform and not handle and not url:
            continue
        key = (platform, handle or url.casefold())
        entry = merged.setdefault(key, {
            "platform": platform or None,
            "handle": handle or None,
            "urls": [],
            "sources": [],
            "source_families": [],
            "statuses": [],
            "display_names": [],
            "domains": set(),
            "emails": set(),
            "phones": set(),
            "company_ids": set(),
            "official_link": False,
            "reciprocal_link": False,
        })
        if url and url not in entry["urls"]:
            entry["urls"].append(url)
        source = _clean(raw_profile.get("source") or raw_profile.get("tool") or "")
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        family = _source_family(source)
        if family not in entry["source_families"]:
            entry["source_families"].append(family)
        status = _status(raw_profile)
        if status not in entry["statuses"]:
            entry["statuses"].append(status)
        display_name = _first_text(
            raw_profile, ("display_name", "possible_display_name", "name", "title")
        )
        if display_name and display_name not in entry["display_names"]:
            entry["display_names"].append(display_name)
        entry["domains"].update(_identifier_set(
            raw_profile, ("website", "domain", "external_url", "link"), domain=True
        ))
        entry["emails"].update(_identifier_set(
            raw_profile, ("email", "emails", "emails_found")
        ))
        entry["phones"].update(_identifier_set(
            raw_profile, ("phone", "telefono", "telephone", "phones_found")
        ))
        entry["company_ids"].update(_identifier_set(
            raw_profile, ("company_id", "cnpj", "piva", "vat", "registration_id")
        ))
        entry["official_link"] = bool(
            entry["official_link"] or raw_profile.get("official_link")
            or platform in official_platforms
        )
        entry["reciprocal_link"] = bool(
            entry["reciprocal_link"] or raw_profile.get("reciprocal_link")
        )

    assessed: list[dict[str, Any]] = []
    for entry in merged.values():
        comparison = compare_handles(seed_handle, entry["handle"] or "")
        relation = comparison["relation"]
        specificity = comparison["specificity"]
        statuses = set(entry["statuses"])
        corroborators: list[str] = []
        conflicts: list[str] = []
        weak_signals: list[str] = []

        if entry["official_link"]:
            corroborators.append("profilo linkato da una fonte ufficiale del contesto")
        if entry["reciprocal_link"]:
            corroborators.append("link reciproco osservato tra contesto e profilo")
        if context_domains & entry["domains"]:
            corroborators.append("stesso dominio sito pubblico")
        elif context_domains and entry["domains"]:
            conflicts.append("dominio sito pubblico diverso dal contesto")
        if context_emails & entry["emails"]:
            corroborators.append("stessa email pubblica")
        elif context_emails and entry["emails"]:
            conflicts.append("email pubblica diversa dal contesto")
        if context_phones & entry["phones"]:
            corroborators.append("stesso telefono pubblico")
        elif context_phones and entry["phones"]:
            conflicts.append("telefono pubblico diverso dal contesto")
        if context_company_ids & entry["company_ids"]:
            corroborators.append("stesso identificativo societario pubblico")
        elif context_company_ids and entry["company_ids"]:
            conflicts.append("identificativo societario diverso dal contesto")
        display_names = {
            _normalized_name(name) for name in entry["display_names"] if _normalized_name(name)
        }
        if context_name and context_name in display_names:
            weak_signals.append("stesso nome visualizzato (omonimia possibile)")
        elif context_name and display_names:
            weak_signals.append("nome visualizzato diverso (segnale debole, non smentita)")

        if "found" in statuses and statuses & {"not_found", "unavailable", "rate_limit"}:
            conflicts.append("fonti in disaccordo sull'esistenza del profilo")

        if "found" not in statuses:
            if "not_found" in statuses and not statuses & {"unavailable", "rate_limit"}:
                match_status = "non_trovato"
                confidence = 0.0
            else:
                match_status = "inconcludente"
                confidence = 0.0
        elif conflicts and not (entry["official_link"] or entry["reciprocal_link"]):
            match_status = "conflitto_da_verificare"
            confidence = 0.28 if relation == "esatto" else 0.18
        elif relation == "esatto" and corroborators:
            match_status = "collegamento_corroborato"
            confidence = min(0.92, 0.68 + 0.08 * len(corroborators)
                             + 0.12 * float(specificity["score"]))
        elif relation == "esatto":
            match_status = "possibile_omonimia"
            confidence = min(
                0.62,
                0.30 + 0.34 * float(specificity["score"])
                + (0.05 if weak_signals and "stesso nome" in weak_signals[0] else 0.0),
            )
        elif relation == "variante_separatori" and corroborators:
            match_status = "variante_corroborata"
            confidence = min(0.84, 0.58 + 0.07 * len(corroborators)
                             + 0.10 * float(specificity["score"]))
        elif relation == "variante_separatori":
            match_status = "variante_da_verificare"
            confidence = min(0.50, 0.24 + 0.28 * float(specificity["score"]))
        elif relation in {"simile", "somiglianza_visiva"}:
            match_status = "somiglianza_da_verificare"
            confidence = min(0.42, 0.16 + 0.26 * float(comparison["similarity"]))
            if corroborators:
                confidence = min(0.58, confidence + 0.16)
        elif relation == "diverso" and corroborators:
            match_status = "alias_corroborato"
            confidence = min(0.80, 0.52 + 0.08 * len(corroborators))
        else:
            match_status = "non_correlato"
            confidence = 0.05

        if not math.isfinite(confidence):
            confidence = 0.0
        confirm_if = [
            "link ufficiale o reciproco osservato",
            "stesso dominio, email, telefono o identificativo pubblico",
        ]
        refute_if = [
            "identificatori pubblici forti diversi",
            "dichiarazione ufficiale che il profilo non appartiene al contesto",
            "piu' profili distinti con lo stesso handle e dati incompatibili",
        ]
        assessed.append({
            "platform": entry["platform"],
            "handle": entry["handle"],
            "urls": entry["urls"],
            "existence_status": (
                "found" if "found" in statuses
                else "not_found" if statuses == {"not_found"}
                else "inconclusive"
            ),
            "source_statuses": sorted(statuses),
            "sources": entry["sources"],
            "source_families": entry["source_families"],
            "independent_source_families": len(entry["source_families"]),
            "handle_relation": relation,
            "handle_similarity": comparison["similarity"],
            "specificity": specificity,
            "match_status": match_status,
            "confidence": round(max(0.0, min(0.95, confidence)), 3),
            "corroborators": corroborators,
            "weak_signals": weak_signals,
            "conflicts": conflicts,
            "confirm_if": confirm_if,
            "refute_if": refute_if,
            "identity_assertion": False,
        })

    assessed.sort(key=lambda item: (
        -float(item["confidence"]), str(item["platform"] or ""),
        str(item["handle"] or ""),
    ))
    counts = Counter(item["match_status"] for item in assessed)
    warnings: list[str] = []
    if seed_specificity["generic"] or float(seed_specificity["score"]) < 0.48:
        warnings.append(
            "Handle seed corto/generico: le collisioni tra omonimi sono "
            "probabili e la sola esistenza su molte piattaforme non corrobora l'identita'."
        )
    if counts.get("possibile_omonimia"):
        warnings.append(
            "Profili con handle esatto ma senza corroborazioni indipendenti: "
            "possibile omonimia, nessuna attribuzione automatica."
        )
    if counts.get("conflitto_da_verificare"):
        warnings.append(
            "Almeno un profilo presenta identificatori in conflitto: "
            "verificare prima di usarlo come pivot."
        )
    if counts.get("inconcludente"):
        warnings.append(
            "Alcuni esiti sono inconcludenti (blocco/rate-limit/errore): "
            "non provano assenza del profilo."
        )
    return {
        "seed_handle": seed_handle or None,
        "seed_specificity": seed_specificity,
        "summary": {
            "profiles": len(assessed),
            "by_match_status": dict(sorted(counts.items())),
            "corroborated": counts.get("collegamento_corroborato", 0)
            + counts.get("variante_corroborata", 0)
            + counts.get("alias_corroborato", 0),
            "possible_homonyms": counts.get("possibile_omonimia", 0),
            "conflicts": counts.get("conflitto_da_verificare", 0),
            "inconclusive": counts.get("inconcludente", 0),
        },
        "profiles": assessed,
        "warnings": warnings,
        "identity_assertion": False,
        "method": (
            "Handle esatto da solo = possibile omonimia. Servono link "
            "ufficiale/reciproco o identificatori pubblici condivisi per "
            "un collegamento corroborato; l'identita' non viene attribuita."
        ),
    }
