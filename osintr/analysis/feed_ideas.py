"""Idee dal Feed, reimplementate come logica originale e offline-testabile.

Questo modulo raccoglie quattro concetti generici segnalati nel Feed e li
trasforma in funzioni pure di osintr:

1. revisione dei pivot da risultati username/email (idea attribuita a
   "Sherlock pivot review"): normalizza esiti eterogenei, distingue
   ``found`` / ``not_found`` / ``unavailable`` / ``rate_limit`` ed estrae
   handle ed email candidati al pivot con provenienza e confidenza;
2. doppia sonda DNS per il wildcard (idea attribuita a "SubX"): due sole
   label casuali ma deterministiche da un seed, resolver iniettabile,
   confronto delle risposte, nessuna enumerazione/brute force;
3. controllo con identita' fantasma (idea attribuita a "thousand-eyes
   ghost identity"): un'identita' deterministica e praticamente impossibile
   fa da controllo negativo; se risulta "found" su una piattaforma, i
   riscontri reali su quella piattaforma vengono sottratti o declassati;
4. provider autonomi senza chiavi selezionabili (idea attribuita a
   "OSINT Terminal"): catalogo dei provider gia' presenti in osintr che
   funzionano senza chiave, selezione per tipo di target o preset, con
   limiti dichiarati. La selezione non esegue nulla e non usa la rete.

Nomi, licenze e attribuzione
----------------------------
I nomi citati sopra servono solo ad attribuire l'*idea* letta nel Feed:
nessun codice, elenco di siti, asset o testo di quei progetti e' stato
copiato o incluso, e non c'e' alcuna affiliazione. I concetti implementati
(revisione di esiti di enumerazione username, sonda wildcard DNS, controllo
negativo con identita' impossibile, selezione di fonti senza chiave) sono
metodi generici e diffusi; le funzioni hanno quindi nomi descrittivi propri
invece dei nomi dei progetti. Le licenze upstream non sono state verificate
in questo modulo proprio perche' nessun codice upstream viene usato: prima
di vendorizzare o integrare codice di terzi andranno verificate licenza e
marchi del progetto specifico.

Tutte le funzioni sono deterministiche, senza rete e senza dipendenze
esterne. L'unico punto che puo' toccare la rete e' il resolver DNS passato
dal chiamante a :func:`probe_dns_wildcard`.
"""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
import re
import threading
import time
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass

from .social_match import handle_specificity
from typing import Any, Callable, Iterable, Mapping, Sequence

__all__ = [
    "FEED_IDEA_ATTRIBUTION",
    "KEYLESS_PROVIDERS",
    "STATUS_FOUND",
    "STATUS_NOT_FOUND",
    "STATUS_RATE_LIMIT",
    "STATUS_UNAVAILABLE",
    "STATUS_UNKNOWN",
    "apply_ghost_control",
    "classify_host_against_wildcard",
    "classify_identity_status",
    "deterministic_wildcard_labels",
    "ghost_identity",
    "keyless_provider_catalog",
    "probe_dns_wildcard",
    "review_identity_pivots",
    "select_keyless_providers",
]

STATUS_FOUND = "found"
STATUS_NOT_FOUND = "not_found"
STATUS_UNAVAILABLE = "unavailable"
STATUS_RATE_LIMIT = "rate_limit"
STATUS_UNKNOWN = "unknown"

#: Attribuzione delle idee: solo il concetto, mai codice o dati altrui.
FEED_IDEA_ATTRIBUTION: tuple[dict[str, str], ...] = (
    {
        "idea": "Sherlock pivot review",
        "generic_concept": (
            "revisione degli esiti di enumerazione username/email per "
            "estrarre pivot con provenienza, separando assenza, "
            "indisponibilita' e rate-limit"
        ),
        "implementation": "review_identity_pivots (codice originale)",
    },
    {
        "idea": "SubX doppia sonda DNS wildcard",
        "generic_concept": (
            "due label inesistenti di controllo per riconoscere un "
            "wildcard DNS prima di fidarsi dei sottodomini risolti"
        ),
        "implementation": "probe_dns_wildcard (codice originale)",
    },
    {
        "idea": "thousand-eyes ghost identity control",
        "generic_concept": (
            "controllo negativo con un'identita' impossibile per stimare "
            "e sottrarre i falsi positivi piattaforma per piattaforma"
        ),
        "implementation": "ghost_identity + apply_ghost_control (codice originale)",
    },
    {
        "idea": "OSINT Terminal provider autonomi senza chiavi",
        "generic_concept": (
            "selezione dichiarata delle fonti gia' disponibili che non "
            "richiedono chiave, per target o preset, con limiti espliciti"
        ),
        "implementation": "select_keyless_providers (codice originale)",
    },
)

_ATTRIBUTION_NOTE = (
    "Idee attribuite al Feed (vedi FEED_IDEA_ATTRIBUTION); implementazione "
    "originale, nessun codice/elenco siti di terzi, nessuna affiliazione."
)

# ---------------------------------------------------------------------------
# 1. Revisione pivot da risultati username/email
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_MENTION_RE = re.compile(r"(?<![A-Za-z0-9._%+-])@([A-Za-z0-9][A-Za-z0-9._-]{1,63})")
_URL_RE = re.compile(r"https?://[^\s\"'<>\])]+")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Segmenti URL che non sono handle: pagine di servizio o contenitori.
_GENERIC_PATH_SEGMENTS = frozenset({
    "about", "account", "accounts", "admin", "api", "app", "blog",
    "channel", "channels", "community", "company", "discover", "explore",
    "feed", "help", "home", "in", "index", "login", "logout", "me",
    "people", "person", "profile", "profiles", "register", "search",
    "settings", "share", "signup", "site", "support", "tag", "tags",
    "u", "user", "users", "video", "videos", "watch",
})
# Segmenti-contenitore dopo i quali l'handle e' il segmento successivo.
_CONTAINER_SEGMENTS = frozenset({
    "channel", "in", "people", "person", "profile", "profiles", "u",
    "user", "users",
})
_ROLE_LOCALPARTS = frozenset({
    "abuse", "admin", "contact", "hello", "info", "noreply", "no-reply",
    "postmaster", "privacy", "sales", "support", "webmaster",
})

# Affidabilita' di base per fonte: quanto un suo "found" vale da solo.
_SOURCE_BASE_CONFIDENCE = {
    "contact_discovery": 0.88,
    "profile_contacts": 0.88,
    "holehe": 0.78,
    "sherlock": 0.72,
    "maigret": 0.72,
    "socialscan": 0.62,
    "arcticshift": 0.66,
    "hudsonrock": 0.66,
    "basic_username_check": 0.50,
    "fallback_basic": 0.50,
}
_DEFAULT_BASE_CONFIDENCE = 0.55

_KNOWN_SOURCES = frozenset(_SOURCE_BASE_CONFIDENCE) | {
    "gravatar", "leakcheck", "xposedornot", "github_email", "telegram",
}


def classify_identity_status(
    status: Any = None,
    detail: Any = "",
    status_code: Any = None,
) -> str:
    """Classifica un esito grezzo in found/not_found/unavailable/rate_limit.

    La distinzione chiave: ``not_found`` e' una risposta decisiva della
    piattaforma ("questo account non c'e'"), ``unavailable`` e
    ``rate_limit`` sono non-risposte e non provano assenza. Un 403/captcha
    e' ``unavailable``, mai ``not_found``; "username not available" in un
    controllo di disponibilita' significa invece account esistente.
    """
    code: int | None = None
    if status_code is not None:
        try:
            code = int(status_code)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            code = None
    if code == 429:
        return STATUS_RATE_LIMIT
    if code in (404, 410):
        return STATUS_NOT_FOUND
    if code is not None and (code in (401, 403) or code >= 500):
        return STATUS_UNAVAILABLE

    exact = str(status or "").strip().lower().replace("-", "_").replace(" ", "_")
    if exact in (
        STATUS_FOUND, STATUS_NOT_FOUND, STATUS_UNAVAILABLE, STATUS_RATE_LIMIT,
    ):
        return exact
    text = f"{status or ''} {detail or ''}".strip().lower()
    text = _ANSI_RE.sub("", text)
    if not text:
        return STATUS_FOUND if code is not None and 200 <= code < 300 else STATUS_UNKNOWN

    if any(marker in text for marker in (
        "rate limit", "rate-limit", "rate_limit", "too many requests",
        "429", "quota exceeded", "quota esaurita", "throttl",
        "slow down", "retry after", "retry-after",
    )):
        return STATUS_RATE_LIMIT
    # In un controllo di disponibilita' "non disponibile" = gia' preso.
    if any(marker in text for marker in (
        "username not available", "username unavailable", "not available",
        "already taken", "gia' preso", "già preso",
    )):
        return STATUS_FOUND
    if any(marker in text for marker in (
        "not found", "not_found", "no account", "no such user",
        "does not exist", "doesn't exist", "non esiste", "non trovato",
        "not taken", "absent", "assente", "[-]",
    )) or re.search(r"(?<![a-z])available(?![a-z])", text):
        return STATUS_NOT_FOUND
    if any(marker in text for marker in (
        "unavailable", "timeout", "timed out", "connection", "connessione",
        "dns", "offline", "broken", "rotto", "skipped", "saltato",
        "not installed", "non installato", "blocked", "bloccato",
        "captcha", "forbidden", "unauthorized", "error", "errore",
        "failed", "fallito", "service unavailable", "[x]",
    )):
        return STATUS_UNAVAILABLE
    if any(marker in text for marker in (
        "found", "taken", "exists", "esiste", "registered", "registrato",
        "confirmed", "confermato", "present", "presente", "[+]",
    )):
        return STATUS_FOUND
    if code is not None and 200 <= code < 300:
        return STATUS_FOUND
    return STATUS_UNKNOWN


@dataclass(frozen=True)
class _Observation:
    source: str
    platform: str
    status: str
    url: str = ""
    handle: str = ""
    email: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "platform": self.platform,
            "status": self.status,
            "url": self.url or None,
            "handle": self.handle or None,
            "email": self.email or None,
            "detail": self.detail[:300] or None,
        }


def _clean_text(value: Any, limit: int = 500) -> str:
    return _ANSI_RE.sub("", str(value or "")).strip()[:limit]


def _slug(value: Any) -> str:
    text = _clean_text(value, 120).lower()
    text = re.sub(r"^https?://", "", text)
    text = text.removeprefix("www.").strip(" .:;/")
    return text


def _normalize_platform(value: Any) -> str:
    """Nome piattaforma confrontabile: ``GitHub`` e ``github.com`` coincidono.

    Senza questa normalizzazione lo stesso riscontro visto come nome e
    come host non si unirebbe, e il controllo fantasma non sottrarrebbe
    i falsi positivi della piattaforma giusta.
    """
    text = _slug(value).replace(" ", "")
    if "." in text:
        parts = [part for part in text.split(".") if part]
        if len(parts) >= 3 and ".".join(parts[-2:]) in {
            "co.uk", "org.uk", "com.br", "com.au", "co.jp",
        }:
            text = parts[-3]
        elif len(parts) >= 2:
            text = parts[-2]
    return text


def _platform_from_url(url: str) -> str:
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    return _normalize_platform(host)


def _handle_from_url(url: str) -> str:
    """Handle plausibile dal percorso URL, o stringa vuota.

    Prende il primo segmento significativo (saltando i contenitori tipo
    ``/user/<handle>``); segmenti di servizio e nomi di file sono scartati.
    """
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    segments = [urllib.parse.unquote(s) for s in parts.path.split("/") if s]
    for index, segment in enumerate(segments):
        candidate = segment.lstrip("@").strip()
        lowered = candidate.lower()
        if lowered in _CONTAINER_SEGMENTS:
            continue
        if lowered in _GENERIC_PATH_SEGMENTS:
            return ""
        if "." in candidate and lowered.rsplit(".", 1)[-1] in {
            "html", "htm", "php", "json", "xml", "png", "jpg", "gif",
        }:
            return ""
        if _HANDLE_RE.match(candidate):
            return candidate
        return ""
    return ""


def _valid_handle(value: Any) -> str:
    candidate = _clean_text(value, 80).lstrip("@").strip(" .,;:)")
    if not _HANDLE_RE.match(candidate):
        return ""
    if candidate.lower() in _GENERIC_PATH_SEGMENTS:
        return ""
    if ".." in candidate or candidate.endswith((".", "-", "_")):
        return ""
    return candidate


def _valid_email(value: Any) -> str:
    candidate = _clean_text(value, 160).strip(" .,;:)<>\"'").lower()
    if "*" in candidate or not _EMAIL_RE.fullmatch(candidate):
        return ""
    local, _, domain = candidate.partition("@")
    if domain.endswith((".invalid", ".example", ".test", ".localhost")):
        return ""
    if domain in {"example.com", "example.org", "example.net"}:
        return ""
    if local in _ROLE_LOCALPARTS:
        return ""
    return candidate


def _observation_from_entry(
    entry: Any,
    *,
    source: str,
    forced_status: str | None = None,
    platform_hint: str = "",
) -> _Observation | None:
    """Una singola voce (dict, stringa o riga di output) -> osservazione."""
    if isinstance(entry, Mapping):
        url = _clean_text(
            entry.get("url") or entry.get("link") or entry.get("profile_url"), 400
        )
        detail = _clean_text(
            entry.get("detail") or entry.get("error") or entry.get("message")
            or entry.get("bio") or entry.get("description")
            or entry.get("evidence") or ""
        )
        platform = _normalize_platform(
            entry.get("platform") or entry.get("site") or entry.get("service")
            or entry.get("name") or platform_hint
        )
        if not platform and url:
            platform = _platform_from_url(url)
        handle = _valid_handle(
            entry.get("handle") or entry.get("username")
            or entry.get("alias") or entry.get("account") or ""
        )
        email = _valid_email(entry.get("email") or "")
        if forced_status:
            status = forced_status
        elif entry.get("status") or entry.get("state") or entry.get("result"):
            # Lo stato esplicito vince: likely_exists=False puo' voler
            # dire inconcludente (login-wall/429), non assenza provata.
            status = classify_identity_status(
                entry.get("status") or entry.get("state") or entry.get("result"),
                detail,
                entry.get("status_code") or entry.get("http_status") or entry.get("code"),
            )
        elif "likely_exists" in entry:
            status = STATUS_FOUND if entry.get("likely_exists") else STATUS_NOT_FOUND
            if entry.get("error"):
                status = classify_identity_status(None, entry.get("error"))
        else:
            status = classify_identity_status(
                entry.get("status") or entry.get("state")
                or entry.get("result") or entry.get("outcome"),
                detail,
                entry.get("status_code") or entry.get("http_status")
                or entry.get("code"),
            )
        entry_source = _slug(
            entry.get("source") or entry.get("provider") or entry.get("tool")
            or source
        ) or source
        if status == STATUS_UNKNOWN and not (url or handle or email):
            return None
        return _Observation(entry_source, platform, status, url, handle, email, detail)

    text = _clean_text(entry, 600)
    if not text:
        return None
    url_match = _URL_RE.search(text)
    url = url_match.group(0).rstrip(".,)") if url_match else ""
    platform = _normalize_platform(platform_hint)
    if not platform and url:
        platform = _platform_from_url(url)
    if not platform:
        # Forme comuni: "GitHub: https://...", "GitHub taken", "[+] GitHub: ..."
        head = re.sub(r"^\[[+\-x]\]\s*", "", text)
        head = head.split(":", 1)[0] if ":" in head else head.split()[0]
        if head and "http" not in head.lower() and len(head) <= 60:
            platform = _normalize_platform(head)
    status = forced_status or classify_identity_status(None, text)
    if status == STATUS_UNKNOWN and url:
        status = STATUS_FOUND
    email_match = _EMAIL_RE.search(text)
    return _Observation(
        source, platform, status, url,
        _handle_from_url(url) if url else "",
        _valid_email(email_match.group(0)) if email_match else "",
        text,
    )


def _extract_observations(results: Any, depth: int = 0) -> list[_Observation]:
    """Normalizza le forme prodotte dagli scanner username/email di osintr.

    Accetta il report completo (``username_footprint``/``holehe``/
    ``contact_discovery``/``source_status``), il payload di una singola
    fonte, una lista di record o righe grezze. Profondita' limitata e
    ``raw_output`` usato solo se non ci sono gia' le liste strutturate,
    per non contare due volte lo stesso riscontro.
    """
    observations: list[_Observation] = []
    if results is None or depth > 5:
        return observations
    if isinstance(results, (list, tuple)):
        for item in results:
            obs = _observation_from_entry(item, source="unknown")
            if obs is not None:
                observations.append(obs)
        return observations
    if isinstance(results, str):
        obs = _observation_from_entry(results, source="unknown")
        return [obs] if obs else []
    if not isinstance(results, Mapping):
        return observations

    def walk(node: Mapping[str, Any], source: str, level: int) -> None:
        if level > 5:
            return
        has_structured = any(
            key in node for key in ("found_on", "taken_on", "available_on")
        )
        for key, value in node.items():
            key_slug = _slug(key)
            child_source = key_slug if key_slug in _KNOWN_SOURCES else source
            if key in ("found_on", "taken_on") and isinstance(value, (list, tuple)):
                for entry in value:
                    obs = _observation_from_entry(
                        entry, source=source, forced_status=STATUS_FOUND
                    )
                    if obs:
                        observations.append(obs)
            elif key in ("not_found_on", "available_on") and isinstance(
                value, (list, tuple)
            ):
                for entry in value:
                    obs = _observation_from_entry(
                        entry, source=source, forced_status=STATUS_NOT_FOUND
                    )
                    if obs:
                        observations.append(obs)
            elif key in (
                "broken_or_offline_modules", "unclear_or_errors", "errors",
            ) and isinstance(value, (list, tuple)):
                for entry in value:
                    obs = _observation_from_entry(entry, source=source)
                    if obs:
                        if obs.status in (STATUS_UNKNOWN, STATUS_FOUND):
                            obs = _Observation(
                                obs.source, obs.platform, STATUS_UNAVAILABLE,
                                obs.url, obs.handle, obs.email, obs.detail,
                            )
                        observations.append(obs)
            elif key == "aliases" and isinstance(value, (list, tuple)):
                for entry in value:
                    handle = _valid_handle(entry)
                    if handle:
                        observations.append(_Observation(
                            source, "", STATUS_FOUND, "", handle, "",
                            "alias dichiarato dalla fonte",
                        ))
            elif key == "contacts_found" and isinstance(value, (list, tuple)):
                for entry in value:
                    obs = _observation_from_entry(
                        entry, source="contact_discovery",
                        forced_status=STATUS_FOUND,
                    )
                    if obs:
                        observations.append(obs)
            elif key == "platforms" and isinstance(value, Mapping):
                for platform, info in value.items():
                    if isinstance(info, Mapping):
                        obs = _observation_from_entry(
                            info, source=source, platform_hint=str(platform)
                        )
                        if obs:
                            observations.append(obs)
            elif key == "raw_output" and isinstance(value, str) and not has_structured:
                for line in value.splitlines():
                    stripped = line.strip()
                    if stripped.startswith(("[+]", "[-]", "[x]")):
                        obs = _observation_from_entry(stripped, source=source)
                        if obs:
                            observations.append(obs)
            elif key == "source_status" and isinstance(value, Mapping):
                for name, info in value.items():
                    if not isinstance(info, Mapping):
                        continue
                    status = classify_identity_status(
                        info.get("status"), info.get("error") or ""
                    )
                    if status in (STATUS_UNAVAILABLE, STATUS_RATE_LIMIT):
                        observations.append(_Observation(
                            _slug(name), "", status, "", "", "",
                            _clean_text(info.get("error") or info.get("status")),
                        ))
            elif key in ("results", "observations", "items") and isinstance(
                value, (list, tuple)
            ):
                for entry in value:
                    obs = _observation_from_entry(entry, source=source)
                    if obs:
                        observations.append(obs)
            elif isinstance(value, Mapping):
                if any(field in value for field in (
                    "status", "platform", "url", "handle", "email",
                    "likely_exists",
                )) and not any(field in value for field in (
                    "found_on", "taken_on", "raw_output", "platforms",
                )):
                    obs = _observation_from_entry(
                        value, source=child_source,
                        platform_hint=str(key) if key_slug not in _KNOWN_SOURCES else "",
                    )
                    if obs:
                        observations.append(obs)
                else:
                    walk(value, child_source, level + 1)

    # Un singolo record dict, non un report annidato.
    if any(field in results for field in ("status", "platform", "handle", "email")) \
            and not any(field in results for field in (
                "username_footprint", "found_on", "taken_on", "holehe",
                "sherlock", "maigret", "socialscan", "contact_discovery",
            )):
        obs = _observation_from_entry(results, source="unknown")
        return [obs] if obs else []
    walk(results, "unknown", depth)
    return observations[:1000]


def _confidence_label(value: float) -> str:
    if value >= 0.80:
        return "alta"
    if value >= 0.60:
        return "media"
    return "bassa"


def _build_candidates(
    observations: Sequence[_Observation],
    *,
    seed: str = "",
    platform_factor: Mapping[str, float] | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Candidati pivot dai soli esiti ``found``, con provenienza unita.

    Lo stesso handle/email visto da piu' fonti indipendenti sale di
    confidenza (combinazione ``1 - prod(1 - c)`` sulle piattaforme
    distinte, tetto 0.97): due tool che leggono lo stesso profilo
    sulla stessa piattaforma non sono corroborazioni indipendenti.
    Il seed stesso non e' un
    pivot: e' una conferma, non un nuovo bersaglio.
    """
    seed_lower = seed.strip().lower().lstrip("@")
    merged: dict[tuple[str, str], dict[str, Any]] = {}

    def add(
        kind: str, value: str, obs: _Observation,
        confidence: float, reason: str,
    ) -> None:
        if not value or value.lower() == seed_lower:
            return
        factor = 1.0
        if platform_factor is not None:
            factor = platform_factor.get(obs.platform, platform_factor.get("", 1.0))
        confidence = max(0.05, min(0.95, confidence * factor))
        key = (kind, value.lower())
        entry = merged.setdefault(key, {
            "kind": kind, "value": value, "_confidences": {},
            "provenance": [], "_prov_keys": set(), "reasons": [],
            "_min_factor": 1.0,
        })
        entry["_min_factor"] = min(entry["_min_factor"], factor)
        pair = obs.platform.strip().lower() or obs.source.strip().lower()
        entry["_confidences"][pair] = max(
            confidence, entry["_confidences"].get(pair, 0.0)
        )
        prov_key = (obs.source, obs.platform, obs.url)
        if prov_key not in entry["_prov_keys"]:
            entry["_prov_keys"].add(prov_key)
            entry["provenance"].append({
                "source": obs.source,
                "platform": obs.platform or None,
                "url": obs.url or None,
                "status": obs.status,
                "evidence": obs.detail[:200] or None,
            })
        if reason not in entry["reasons"]:
            entry["reasons"].append(reason)

    for obs in observations:
        if obs.status != STATUS_FOUND:
            continue
        base = _SOURCE_BASE_CONFIDENCE.get(obs.source, _DEFAULT_BASE_CONFIDENCE)
        if obs.handle:
            add("username", obs.handle, obs, base + 0.05,
                "handle dichiarato dalla fonte")
        url_handle = _handle_from_url(obs.url) if obs.url else ""
        if url_handle and url_handle.lower() != obs.handle.lower():
            add("username", url_handle, obs, base,
                "handle estratto dall'URL del profilo trovato")
        if obs.email:
            add("email", obs.email, obs, base + 0.05,
                "email dichiarata dalla fonte")
        for match in _EMAIL_RE.findall(obs.detail):
            email = _valid_email(match)
            if email and email != obs.email:
                add("email", email, obs, base - 0.03,
                    "email pubblicata nel testo/bio del profilo")
        for match in _MENTION_RE.findall(obs.detail):
            handle = _valid_handle(match)
            if handle and handle.lower() not in {
                obs.handle.lower(), url_handle.lower(),
            }:
                add("username", handle, obs, base - 0.08,
                    "menzione @handle nel testo/bio (prova piu' debole)")

    candidates: list[dict[str, Any]] = []
    for entry in merged.values():
        combined = 1.0
        for confidence in entry["_confidences"].values():
            combined *= 1.0 - confidence
        combined = min(0.97, 1.0 - combined)
        specificity = (
            handle_specificity(entry["value"])
            if entry["kind"] == "username" else None
        )
        if specificity is not None:
            # Molte piattaforme con lo stesso handle generico/corto
            # sono collisioni attese, non corroborazioni indipendenti
            # di identita': tetto legato alla distintivita' dell'handle.
            cap = 0.50 + 0.45 * float(specificity["score"])
            combined = min(combined, cap)
        if entry["_min_factor"] < 1.0:
            # Dopo il tetto: una piattaforma non verificata dal
            # controllo fantasma deve restare visibile anche se il
            # tetto anti-omonimia era gia' il vincolo attivo.
            combined *= 1.0 - (1.0 - entry["_min_factor"]) * 0.5
        candidates.append({
            "kind": entry["kind"],
            "value": entry["value"],
            "confidence": round(combined, 3),
            "confidence_label": _confidence_label(combined),
            "independent_sources": len(entry["_confidences"]),
            "specificity": specificity,
            "match_status": (
                "possibile_omonimia" if entry["kind"] == "username"
                else "da_corroborare"
            ),
            "identity_assertion": False,
            "provenance": entry["provenance"],
            "reasons": entry["reasons"],
            "caution": (
                "Stesso handle/email non prova stessa persona (omonimia): "
                "serve una correlazione indipendente prima del pivot."
            ),
        })
    candidates.sort(key=lambda c: (-c["confidence"], c["kind"], c["value"].lower()))
    return candidates[: max(0, limit)]


def review_identity_pivots(
    results: Any,
    *,
    seed: str | None = None,
    seed_kind: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Revisione pivot da risultati username/email gia' raccolti.

    ``results`` puo' essere il report di uno scanner username/email, il
    payload di una singola fonte (sherlock/maigret/socialscan/holehe/
    fallback), una lista di record ``{source, platform, status, url,
    handle, email, detail}`` o righe grezze. Nessuna rete viene usata.

    Restituisce conteggi per stato (``found``/``not_found`` decisivi,
    ``unavailable``/``rate_limit`` inconcludenti), osservazioni normalizzate
    e candidati pivot (handle/email diversi dal seed) con provenienza e
    confidenza. Un esito ``unavailable`` o ``rate_limit`` non viene mai
    contato come assenza.
    """
    seed_value = (seed or "").strip()
    if seed_kind is None and seed_value:
        seed_kind = "email" if "@" in seed_value else "username"
    observations = _extract_observations(results)
    counts = Counter(obs.status for obs in observations)
    decisive = counts[STATUS_FOUND] + counts[STATUS_NOT_FOUND]
    inconclusive = (
        counts[STATUS_UNAVAILABLE] + counts[STATUS_RATE_LIMIT]
        + counts[STATUS_UNKNOWN]
    )
    platforms_by_status: dict[str, list[str]] = defaultdict(list)
    for obs in observations:
        if obs.platform and obs.platform not in platforms_by_status[obs.status]:
            platforms_by_status[obs.status].append(obs.platform)
    candidates = _build_candidates(observations, seed=seed_value, limit=limit)

    warnings: list[str] = []
    if counts[STATUS_RATE_LIMIT]:
        warnings.append(
            "Alcune piattaforme hanno risposto rate-limit (429/quota): "
            "l'esito e' inconcludente, non un'assenza; riprovare piu' tardi."
        )
    if counts[STATUS_UNAVAILABLE]:
        warnings.append(
            "Alcune piattaforme erano indisponibili o bloccate: "
            "l'esito e' inconcludente, non un'assenza."
        )
    if decisive == 0 and observations:
        warnings.append(
            "Nessun esito decisivo: dai dati raccolti non si puo' dire "
            "ne' che l'identita' esiste ne' che non esiste."
        )
    if candidates:
        warnings.append(
            "I candidati pivot sono ipotesi da correlare: omonimia "
            "possibile, mai attribuzione automatica alla stessa persona."
        )

    return {
        "seed": seed_value or None,
        "seed_kind": seed_kind,
        "summary": {
            "total": len(observations),
            "found": counts[STATUS_FOUND],
            "not_found": counts[STATUS_NOT_FOUND],
            "unavailable": counts[STATUS_UNAVAILABLE],
            "rate_limit": counts[STATUS_RATE_LIMIT],
            "unknown": counts[STATUS_UNKNOWN],
            "decisive": decisive,
            "inconclusive": inconclusive,
            "coverage_ratio": (
                round(decisive / len(observations), 3) if observations else 0.0
            ),
            "pivot_candidates": len(candidates),
        },
        "platforms_by_status": {
            status: sorted(platforms)
            for status, platforms in sorted(platforms_by_status.items())
        },
        "observations": [obs.to_dict() for obs in observations],
        "pivot_candidates": candidates,
        "warnings": warnings,
        "method": (
            "Normalizzazione offline di esiti gia' raccolti; candidati "
            "solo da esiti found; unavailable/rate_limit mai contati "
            "come assenza. " + _ATTRIBUTION_NOTE
        ),
    }


# ---------------------------------------------------------------------------
# 2. Doppia sonda DNS wildcard (resolver iniettabile, niente brute force)
# ---------------------------------------------------------------------------

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_ALLOWED_RECORD_TYPES = ("A", "AAAA", "CNAME")

#: Contratto del resolver: (host, tipo record, timeout) -> risposte.
DnsResolver = Callable[..., Any]


def _normalize_domain(domain: Any) -> str:
    text = str(domain or "").strip().lower().rstrip(".")
    if "://" in text:
        try:
            text = urllib.parse.urlsplit(text).hostname or ""
        except ValueError:
            raise ValueError(f"Dominio non valido: {domain!r}") from None
    text = text.removeprefix("*.").split("/")[0].split(":")[0].rstrip(".")
    try:
        text = text.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise ValueError(f"Dominio non valido: {domain!r}") from None
    if not _DOMAIN_RE.match(text):
        raise ValueError(f"Dominio non valido: {domain!r}")
    return text


def deterministic_wildcard_labels(
    domain: str, *, seed: str = "osintr"
) -> tuple[str, str]:
    """Due label di controllo deterministiche per ``domain``.

    Stesso dominio+seed -> stesse label (riproducibile nei test e nei
    report); seed diverso -> label diverse. Le label sono lunghe e
    casuali in apparenza: un sottodominio reale con quel nome e'
    praticamente impossibile, quindi se risolvono e' il wildcard.
    """
    normalized = _normalize_domain(domain)
    labels: list[str] = []
    for index in (1, 2):
        digest = hashlib.sha256(
            f"osintr-wildcard-v1\0{seed}\0{normalized}\0{index}".encode()
        ).hexdigest()
        labels.append(f"osintr-wc-{digest[:16]}")
    return labels[0], labels[1]


def _call_resolver(
    resolver: DnsResolver, host: str, record_type: str, timeout: float
) -> Any:
    """Chiama il resolver rispettando la sua arita' dichiarata.

    Contratto preferito ``resolver(host, record_type, timeout)`` (come in
    ``osintr.sources.surface``); sono accettate anche le forme
    ``resolver(host, record_type)`` e ``resolver(host)``.
    """
    try:
        parameters = [
            p for p in inspect.signature(resolver).parameters.values()
            if p.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.VAR_POSITIONAL,
            )
        ]
        arity = 3 if any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in parameters
        ) else len(parameters)
    except (TypeError, ValueError):
        arity = 3
    if arity >= 3:
        return resolver(host, record_type, timeout)
    if arity == 2:
        return resolver(host, record_type)
    if arity == 1:
        return resolver(host)
    raise TypeError("resolver non valido: serve almeno resolver(host)")


def _normalize_answers(
    raw: Any, record_type: str
) -> tuple[list[str], list[str]]:
    """Risposte normalizzate + risposte scartate (con motivo implicito).

    Gli IP CGNAT 198.18.0.0/15 sono artefatti del proxy di egresso gia'
    noti a osintr: se contassero, ogni sonda sembrerebbe un wildcard.
    """
    if raw is None:
        return [], []
    if isinstance(raw, Mapping):
        raw = raw.get(record_type) or raw.get(record_type.lower()) or []
    if isinstance(raw, (str, bytes)):
        raw = [raw]
    answers: set[str] = set()
    discarded: set[str] = set()
    for item in raw or []:
        text = str(item).strip().lower().rstrip(".")
        if not text:
            continue
        if record_type in ("A", "AAAA"):
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                discarded.add(text)
                continue
            if isinstance(address, ipaddress.IPv4Address) and address in (
                ipaddress.ip_network("198.18.0.0/15")
            ):
                discarded.add(text)
                continue
            answers.add(str(address))
        else:
            if _DOMAIN_RE.match(text) or text == "localhost":
                answers.add(text)
            else:
                discarded.add(text)
    return sorted(answers), sorted(discarded)


def probe_dns_wildcard(
    domain: str,
    resolver: DnsResolver,
    *,
    seed: str = "osintr",
    record_types: Sequence[str] = _ALLOWED_RECORD_TYPES,
    timeout: float = 4.0,
    progress: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Doppia sonda wildcard con deadline dura per ciascun host.

    ``timeout`` e' il budget massimo di ogni sonda (tutti i tipi insieme),
    non di ogni query. Le query girano in thread daemon paralleli: se un
    resolver resta bloccato oltre la deadline, la funzione restituisce
    comunque un esito onesto e il processo puo' uscire senza Ctrl+C.
    Il resolver puo' restituire risposte oppure un dict strutturato
    ``{"answers": [...], "resolver": "...", "attempts": [...]}`` per
    dichiarare i fallback usati. Vuoto definitivo = nessun record;
    eccezioni/timeout = indisponibilita'.
    """
    normalized = _normalize_domain(domain)
    if resolver is None or not callable(resolver):
        raise TypeError("resolver iniettabile obbligatorio (callable)")
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        raise ValueError("timeout wildcard non valido: indica secondi > 0") from None
    if timeout <= 0:
        raise ValueError("timeout wildcard non valido: indica secondi > 0")
    timeout = min(timeout, 30.0)
    types: list[str] = []
    for record_type in record_types:
        upper = str(record_type).strip().upper()
        if upper not in _ALLOWED_RECORD_TYPES:
            raise ValueError(
                f"Tipo record non ammesso per la sonda: {record_type!r} "
                f"(ammessi: {', '.join(_ALLOWED_RECORD_TYPES)})"
            )
        if upper not in types:
            types.append(upper)
    if not types:
        raise ValueError("Serve almeno un tipo record (A, AAAA o CNAME)")

    def emit(message: str) -> None:
        if progress is not None:
            try:
                progress(message)
            except Exception:
                pass

    labels = deterministic_wildcard_labels(normalized, seed=seed)
    probes: list[dict[str, Any]] = []
    queries = 0
    errors = 0
    started_all = time.monotonic()
    emit(f"Controllo wildcard {normalized}: 2 sonde, timeout duro {timeout:g} s per sonda.")
    for probe_index, label in enumerate(labels, start=1):
        host = f"{label}.{normalized}"
        emit(f"Sonda {probe_index}/2 {host}: query {', '.join(types)}...")
        answers: dict[str, list[str]] = {t: [] for t in types}
        discarded: dict[str, list[str]] = {}
        probe_errors: list[str] = []
        resolver_attempts: list[Any] = []
        resolvers_used: list[str] = []
        outcomes: dict[str, dict[str, Any]] = {}

        def run_query(record_type: str) -> None:
            try:
                outcomes[record_type] = {
                    "raw": _call_resolver(resolver, host, record_type, timeout)
                }
            except BaseException as exc:
                outcomes[record_type] = {"error": exc}

        threads: dict[str, threading.Thread] = {}
        deadline = time.monotonic() + timeout
        for record_type in types:
            queries += 1
            thread = threading.Thread(
                target=run_query, args=(record_type,),
                name=f"osintr-wildcard-{probe_index}-{record_type}",
                daemon=True,
            )
            threads[record_type] = thread
            thread.start()
        for record_type in types:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                threads[record_type].join(remaining)
            if threads[record_type].is_alive():
                errors += 1
                probe_errors.append(
                    f"{record_type}: TimeoutError: resolver bloccato oltre "
                    f"il timeout duro di {timeout:g} s per sonda"
                )
                continue
            outcome = outcomes.get(record_type, {})
            if "error" in outcome:
                exc = outcome["error"]
                errors += 1
                probe_errors.append(f"{record_type}: {type(exc).__name__}: {exc}")
                continue
            raw = outcome.get("raw")
            if isinstance(raw, Mapping) and (
                "answers" in raw or "attempts" in raw or "resolver" in raw
            ):
                if raw.get("resolver"):
                    resolvers_used.append(str(raw["resolver"]))
                attempts = raw.get("attempts")
                if isinstance(attempts, Sequence) and not isinstance(attempts, (str, bytes)):
                    resolver_attempts.extend(attempts)
                raw = raw.get("answers") or []
            cleaned, dropped = _normalize_answers(raw, record_type)
            answers[record_type] = cleaned
            if dropped:
                discarded[record_type] = dropped
        flat = sorted({value for values in answers.values() for value in values})
        probes.append({
            "host": host,
            "label": label,
            "answers": answers,
            "flat_answers": flat,
            "discarded_answers": discarded,
            "errors": probe_errors,
            "resolved": bool(flat),
            "resolvers_used": sorted(set(resolvers_used)),
            "resolver_attempts": resolver_attempts,
            "timeout_seconds": timeout,
        })
        emit(
            f"Sonda {probe_index}/2 terminata"
            + (f" con {len(probe_errors)} errori/timeout; continuo." if probe_errors else ".")
        )

    first, second = probes
    first_set, second_set = set(first["flat_answers"]), set(second["flat_answers"])
    common = sorted(first_set & second_set)
    union = sorted(first_set | second_set)

    if errors == queries:
        verdict, is_wildcard, confidence = "unavailable", None, 0.0
        explanation = (
            "Il resolver ha fallito su tutte le query: nessuna conclusione "
            "sul wildcard (indisponibilita', non assenza)."
        )
    elif first["resolved"] and second["resolved"] and first_set == second_set:
        verdict, is_wildcard, confidence = "wildcard_confirmed", True, 0.95
        explanation = (
            "Entrambe le label impossibili risolvono con le stesse "
            "risposte: wildcard DNS confermato; i sottodomini che "
            "risolvono solo su queste risposte non provano esistenza."
        )
    elif first["resolved"] and second["resolved"]:
        verdict, is_wildcard = "wildcard_likely", True
        confidence = 0.85 if common else 0.75
        explanation = (
            "Entrambe le label impossibili risolvono ma con risposte "
            "diverse (rotazione/round-robin probabile): wildcard molto "
            "probabile; trattare con cautela ogni sottodominio risolto "
            "sulle stesse risposte."
        )
    elif first["resolved"] or second["resolved"]:
        verdict, is_wildcard, confidence = "inconclusive", None, 0.35
        explanation = (
            "Risolve una sola delle due sonde: puo' essere un wildcard "
            "incoerente, un record reale omonimo o DNS instabile; "
            "nessuna conclusione senza una verifica ulteriore."
        )
    else:
        verdict, is_wildcard, confidence = "no_wildcard_observed", False, 0.80
        explanation = (
            "Nessuna delle due label impossibili risolve: nessun wildcard "
            "osservato per i tipi interrogati (non e' una prova assoluta "
            "per altri tipi o viste DNS)."
        )
    if errors and verdict not in ("unavailable",):
        confidence = round(confidence * 0.85, 3)
        explanation += " Alcune query sono fallite: confidenza ridotta."
    emit(f"Controllo wildcard terminato: {verdict}.")

    return {
        "domain": normalized,
        "seed": seed,
        "verdict": verdict,
        "is_wildcard": is_wildcard,
        "confidence": confidence,
        "explanation": explanation,
        "probes": probes,
        "common_answers": common,
        "union_answers": union,
        "wildcard_answers": union if is_wildcard else [],
        "queries": queries,
        "errors": errors,
        "record_types": types,
        "timeout_seconds_per_probe": timeout,
        "elapsed_seconds": round(time.monotonic() - started_all, 3),
        "method": (
            "Esattamente due host di controllo deterministici dal seed; "
            "nessuna enumerazione di sottodomini, nessun brute force; "
            "timeout duro per sonda con thread daemon, quindi il prompt "
            "torna anche se un resolver resta bloccato; risposte CGNAT "
            "198.18.0.0/15 scartate come artefatto proxy. "
            + _ATTRIBUTION_NOTE
        ),
    }


def classify_host_against_wildcard(
    answers: Any, wildcard_result: Mapping[str, Any]
) -> dict[str, Any]:
    """Un host risolto prova esistenza, o e' solo il wildcard?

    ``answers``: dict tipo->risposte oppure iterable di risposte.
    """
    if isinstance(answers, Mapping):
        flat = {
            str(value).strip().lower().rstrip(".")
            for values in answers.values() for value in (values or [])
        }
    elif isinstance(answers, (str, bytes)):
        flat = {str(answers).strip().lower().rstrip(".")}
    else:
        flat = {
            str(value).strip().lower().rstrip(".") for value in (answers or [])
        }
    flat.discard("")
    wildcard = {
        str(value).lower()
        for value in wildcard_result.get("wildcard_answers") or []
    }
    if not flat:
        verdict = "no_answers"
        explanation = "L'host non ha risposte: nessuna esistenza provata."
    elif wildcard and flat <= wildcard:
        verdict = "wildcard_only_likely"
        explanation = (
            "Tutte le risposte coincidono con quelle del wildcard: "
            "l'host potrebbe non esistere affatto."
        )
    elif wildcard and flat & wildcard:
        verdict = "mixed"
        explanation = (
            "Risposte in parte del wildcard e in parte proprie: "
            "l'host ha probabilmente un record reale, da verificare."
        )
    else:
        verdict = "distinct_from_wildcard"
        explanation = (
            "Nessuna risposta coincide col wildcard: il record sembra "
            "proprio dell'host."
        )
    return {
        "verdict": verdict,
        "explanation": explanation,
        "answers": sorted(flat),
        "wildcard_answers": sorted(wildcard),
        "own_answers": sorted(flat - wildcard),
    }


# ---------------------------------------------------------------------------
# 3. Controllo con identita' fantasma (controllo negativo)
# ---------------------------------------------------------------------------

def ghost_identity(seed: str, *, kind: str = "username") -> dict[str, Any]:
    """Identita' impossibile deterministica da ``seed``.

    Username: ``ghost_`` + 24 cifre esadecimali (formato valido ovunque,
    collisione con un account reale praticamente impossibile). Email:
    dominio ``.invalid`` riservato da RFC 2606, quindi inesistente per
    costruzione. Stesso seed -> stessa identita', cosi' il controllo e'
    riproducibile e confrontabile tra run; il seed non compare in chiaro.
    """
    if not str(seed or "").strip():
        raise ValueError("seed obbligatorio per l'identita' fantasma")
    normalized_kind = str(kind).strip().lower()
    if normalized_kind not in ("username", "email"):
        raise ValueError(f"kind non ammesso: {kind!r} (username o email)")
    digest = hashlib.sha256(
        f"osintr-ghost-v1\0{normalized_kind}\0{seed}".encode()
    ).hexdigest()[:24]
    if normalized_kind == "username":
        value = f"ghost_{digest}"
        reason = (
            "Handle valido ma con 96 bit di entropia dal seed: un account "
            "reale con questo nome e' praticamente impossibile; se una "
            "piattaforma lo dichiara esistente, sta producendo un falso "
            "positivo (o risponde in modo inaffidabile)."
        )
    else:
        value = f"ghost-{digest}@example.invalid"
        reason = (
            "Il dominio .invalid e' riservato (RFC 2606) e non puo' "
            "esistere: un 'found' su questa email e' per costruzione un "
            "falso positivo della piattaforma/modulo."
        )
    return {
        "kind": normalized_kind,
        "value": value,
        "deterministic": True,
        "impossible_reason": reason,
        "caution": (
            "Il controllo va eseguito con gli stessi strumenti e nelle "
            "stesse condizioni della ricerca reale; un fantasma 'pulito' "
            "aumenta la fiducia ma non prova l'identita' dei riscontri."
        ),
    }


_STATUS_SEVERITY = {
    STATUS_FOUND: 4,
    STATUS_RATE_LIMIT: 3,
    STATUS_UNAVAILABLE: 2,
    STATUS_UNKNOWN: 1,
    STATUS_NOT_FOUND: 0,
}


def apply_ghost_control(
    real_results: Any,
    ghost_results: Any,
    *,
    seed: str | None = None,
    ghost_kind: str = "username",
    real_seed: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Sottrai i falsi positivi rivelati dal controllo fantasma.

    ``real_results`` e ``ghost_results`` hanno le stesse forme accettate da
    :func:`review_identity_pivots` (report, payload, lista di record). Se
    il fantasma risulta ``found`` su una piattaforma, i riscontri reali su
    quella piattaforma sono sottratti; se il fantasma e' inconcludente
    (rate-limit/indisponibile) la confidenza dei candidati da quella
    piattaforma viene ridotta; se e' ``not_found`` il controllo sostiene
    (lievemente) i riscontri reali. Senza risultati fantasma i candidati
    restano invariati e lo stato e' ``not_run``.
    """
    real_observations = _extract_observations(real_results)
    ghost_observations = _extract_observations(ghost_results)
    ghost = ghost_identity(seed, kind=ghost_kind) if seed else None

    # Esito peggiore del fantasma per piattaforma (o per fonte se la
    # piattaforma non e' nota): un solo "found" basta a compromettere.
    control_by_platform: dict[str, dict[str, Any]] = {}
    for obs in ghost_observations:
        key = obs.platform or f"source:{obs.source}"
        current = control_by_platform.get(key)
        if current is None or _STATUS_SEVERITY[obs.status] > _STATUS_SEVERITY[
            current["ghost_status"]
        ]:
            control_by_platform[key] = {
                "platform": obs.platform or None,
                "source": obs.source,
                "ghost_status": obs.status,
            }

    compromised = {
        key for key, info in control_by_platform.items()
        if info["ghost_status"] == STATUS_FOUND
    }
    inconclusive = {
        key for key, info in control_by_platform.items()
        if info["ghost_status"] in (
            STATUS_RATE_LIMIT, STATUS_UNAVAILABLE, STATUS_UNKNOWN,
        )
    }
    clean = {
        key for key, info in control_by_platform.items()
        if info["ghost_status"] == STATUS_NOT_FOUND
    }

    def control_key(obs: _Observation) -> str:
        return obs.platform or f"source:{obs.source}"

    retained: list[_Observation] = []
    subtracted: list[_Observation] = []
    platform_factor: dict[str, float] = {}
    for obs in real_observations:
        key = control_key(obs)
        if obs.status == STATUS_FOUND and key in compromised:
            subtracted.append(obs)
            continue
        retained.append(obs)
        if obs.platform:
            if key in inconclusive:
                platform_factor[obs.platform] = 0.75
            elif key in clean:
                platform_factor[obs.platform] = 1.05

    seed_value = (real_seed or "").strip()
    original_candidates = _build_candidates(
        real_observations, seed=seed_value, limit=limit
    )
    adjusted_candidates = _build_candidates(
        retained, seed=seed_value,
        platform_factor=platform_factor or None, limit=limit,
    )
    adjusted_keys = {
        (c["kind"], c["value"].lower()) for c in adjusted_candidates
    }
    subtracted_candidates = [
        {**candidate, "subtracted_reason": (
            "Il controllo fantasma risulta found sulle stesse "
            "piattaforme: falso positivo probabile."
        )}
        for candidate in original_candidates
        if (candidate["kind"], candidate["value"].lower()) not in adjusted_keys
    ]

    decisive_ghost = len(compromised) + len(clean)
    false_positive_rate = (
        round(len(compromised) / decisive_ghost, 3) if decisive_ghost else None
    )
    if not ghost_observations:
        control_status = "not_run"
        confidence = 0.0
        explanation = (
            "Controllo fantasma non eseguito: candidati invariati, "
            "nessuna stima dei falsi positivi."
        )
    elif compromised:
        control_status = "contaminated"
        confidence = 0.90
        explanation = (
            "Il fantasma risulta found su alcune piattaforme: quei "
            "riscontri reali sono stati sottratti come falsi positivi "
            "probabili; le altre piattaforme restano utilizzabili."
        )
    elif decisive_ghost and not inconclusive:
        control_status = "clean"
        confidence = min(0.95, 0.55 + 0.05 * decisive_ghost)
        explanation = (
            "Il fantasma non risulta da nessuna parte: nessun falso "
            "positivo rivelato; la fiducia nei riscontri reali aumenta, "
            "senza diventare una prova di identita'."
        )
    else:
        control_status = "inconclusive"
        confidence = 0.35
        explanation = (
            "Il controllo fantasma e' in parte inconcludente "
            "(rate-limit/indisponibile): confidenza ridotta sulle "
            "piattaforme non verificate, nessuna sottrazione."
        )

    platform_controls = []
    for key in sorted(control_by_platform):
        info = control_by_platform[key]
        if key in compromised:
            effect = "subtract_real_found"
        elif key in inconclusive:
            effect = "downgrade_confidence"
        else:
            effect = "supports_real_found"
        platform_controls.append({**info, "effect": effect})

    return {
        "ghost": ghost,
        "control_status": control_status,
        "confidence": round(confidence, 3),
        "explanation": explanation,
        "summary": {
            "real_observations": len(real_observations),
            "ghost_observations": len(ghost_observations),
            "ghost_found_platforms": len(compromised),
            "ghost_clean_platforms": len(clean),
            "ghost_inconclusive_platforms": len(inconclusive),
            "subtracted_observations": len(subtracted),
            "subtracted_candidates": len(subtracted_candidates),
            "retained_candidates": len(adjusted_candidates),
            "estimated_platform_false_positive_rate": false_positive_rate,
        },
        "platform_controls": platform_controls,
        "subtracted_observations": [obs.to_dict() for obs in subtracted],
        "subtracted_candidates": subtracted_candidates,
        "adjusted_candidates": adjusted_candidates,
        "warnings": [
            "La sottrazione vale per piattaforma: un riscontro reale "
            "sostenuto anche da piattaforme pulite resta, con la sola "
            "provenienza compromessa rimossa.",
            "Un controllo pulito non esclude omonimia ne' falsi positivi "
            "su piattaforme non coperte dal fantasma.",
        ],
        "method": (
            "Controllo negativo offline su esiti gia' raccolti; nessuna "
            "nuova richiesta viene eseguita da questa funzione. "
            + _ATTRIBUTION_NOTE
        ),
    }


# ---------------------------------------------------------------------------
# 4. Provider autonomi senza chiavi, selezionabili per target/preset
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _KeylessProvider:
    provider_id: str
    label: str
    target_types: tuple[str, ...]
    categories: tuple[str, ...]
    access: str  # "free" | "optional_key" | "local_tool"
    existing_in: str  # modulo osintr dove il provider gia' vive
    limit_it: str
    priority: int = 50
    optional_key_env: str | None = None

    @property
    def requires_install(self) -> bool:
        return self.access == "local_tool"

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "label": self.label,
            "target_types": list(self.target_types),
            "categories": list(self.categories),
            "access": self.access,
            "requires_key": False,
            "optional_key_env": self.optional_key_env,
            "requires_install": self.requires_install,
            "autonomous_without_key": True,
            "existing_in": self.existing_in,
            "limit_it": self.limit_it,
            "priority": self.priority,
        }


def _provider(
    provider_id: str, label: str, target_types: Sequence[str],
    categories: Sequence[str], existing_in: str, limit_it: str,
    *, access: str = "free", priority: int = 50,
    optional_key_env: str | None = None,
) -> _KeylessProvider:
    return _KeylessProvider(
        provider_id, label, tuple(target_types), tuple(categories),
        access, existing_in, limit_it, priority, optional_key_env,
    )


#: Catalogo dei provider gia' presenti in osintr che funzionano senza
#: chiave (``free``), con chiave solo facoltativa (``optional_key``: senza
#: chiave limiti ridotti) o come strumento locale da installare
#: (``local_tool``: nessuna chiave, ma il binario deve esserci).
KEYLESS_PROVIDERS: tuple[_KeylessProvider, ...] = (
    # Dominio / infrastruttura
    _provider("crtsh", "crt.sh (certificati e sottodomini)", ("domain", "company"),
              ("domain", "infrastructure"), "osintr.sources.crtsh",
              "Servizio pubblico spesso lento: poche query, timeout generoso.", priority=10),
    _provider("rdap", "RDAP (registrazione domini)", ("domain",),
              ("domain",), "osintr.sources.registries",
              "Query pubbliche ai registri; risposte variabili per TLD.", priority=12),
    _provider("doh", "DNS-over-HTTPS (Google)", ("domain",),
              ("domain", "infrastructure"), "osintr.sources.doh",
              "Risoluzione pubblica; non sostituisce il DNS autoritativo.", priority=14),
    _provider("hackertarget", "HackerTarget (host search/DNS)", ("domain", "ip"),
              ("domain", "infrastructure"), "osintr.sources.hackertarget",
              "Quota gratuita giornaliera per IP: usare con parsimonia.", priority=30),
    _provider("wayback", "Wayback Machine (archivio web)", ("domain", "url"),
              ("domain", "historical"), "osintr.sources.historical",
              "Solo pagine archiviate; copertura discontinua.", priority=22),
    _provider("commoncrawl", "Common Crawl (URL storici)", ("domain", "url"),
              ("domain", "historical"), "osintr.sources.historical",
              "Indice pubblico enorme ma interrogabile solo a campioni.", priority=34),
    _provider("urlscan", "urlscan.io (ricerca scansioni esistenti)", ("domain", "url"),
              ("domain", "infrastructure"), "osintr.sources.urlscan",
              "Senza chiave solo ricerca di scansioni esistenti, nessuna "
              "nuova scansione; limiti piu' bassi.",
              access="optional_key", optional_key_env="URLSCAN_API_KEY", priority=20),
    _provider("duckduckgo", "DuckDuckGo HTML (ricerca web)", ("domain", "person", "company", "username", "email"),
              ("web",), "osintr.sources.public_web",
              "Motore pubblico: puo' rispondere con captcha da reti condivise.", priority=36),
    _provider("github", "GitHub API (utenti/repo pubblici)", ("username", "domain", "company"),
              ("identity", "web"), "osintr.doctor_live",
              "Senza token limite basso per IP; solo dati pubblici.", priority=38),
    _provider("regulators", "Registri regolatori UE (ESMA/CONSOB)", ("domain", "company"),
              ("company", "finance"), "osintr.sources.regulators",
              "Elenchi pubblici aggiornati periodicamente; assenza non prova legittimita'.", priority=26),
    _provider("ripestat", "RIPEstat (ASN/prefisso/abuse)", ("ip",),
              ("infrastructure",), "osintr.sources.ripestat",
              "API pubblica, circa 1.000 richieste/giorno di cortesia.", priority=12),
    _provider("shodan_internetdb", "Shodan InternetDB (porte/CVE noti)", ("ip",),
              ("infrastructure",), "osintr.sources.infrastructure",
              "Dati recenti aggregati, non una scansione in tempo reale.", priority=18),
    _provider("greynoise", "GreyNoise Community (rumore di massa)", ("ip",),
              ("infrastructure",), "osintr.sources.infrastructure",
              "Senza chiave circa 10 ricerche/giorno; 404 = IP non osservato.",
              access="optional_key", optional_key_env="GREYNOISE_API_KEY", priority=24),
    # Identita' username/email
    _provider("sherlock", "Sherlock (profili per username, locale)", ("username",),
              ("identity",), "osintr.sources.external_tools",
              "Strumento locale da installare; le piattaforme possono "
              "limitare/bloccare: esiti da revisionare, omonimia possibile.",
              access="local_tool", priority=10),
    _provider("maigret", "Maigret (profili per username, locale)", ("username",),
              ("identity",), "osintr.sources.external_tools",
              "Strumento locale da installare; migliaia di siti, usare "
              "limiti prudenti; omonimia possibile.",
              access="local_tool", priority=12),
    _provider("socialscan", "socialscan (disponibilita' username/email, locale)",
              ("username", "email"), ("identity",), "osintr.scanners.username",
              "Strumento locale; 'available' significa non registrato, "
              "non e' un riscontro.",
              access="local_tool", priority=20),
    _provider("holehe", "holehe (email registrata su servizi, locale)", ("email",),
              ("identity",), "osintr.scanners.email",
              "Strumento locale; moduli fragili che si rompono spesso: "
              "gli esiti rotti non sono assenze.",
              access="local_tool", priority=14),
    _provider("arcticshift", "Arctic Shift (archivio Reddit)", ("username",),
              ("identity",), "osintr.sources.arcticshift",
              "Archivio pubblico; stesso username non prova stessa persona.", priority=22),
    _provider("hudsonrock", "Hudson Rock Cavalier (log infostealer)",
              ("email", "username", "domain"), ("identity", "threat"),
              "osintr.sources.hudsonrock",
              "Dati aggregati da log infostealer: presenza non prova "
              "responsabilita' del titolare.", priority=16),
    _provider("leakcheck", "LeakCheck pubblico (breach email)", ("email",),
              ("identity", "threat"), "osintr.sources.breach",
              "Endpoint pubblico ridotto: fonti e campi, non le password.", priority=18),
    _provider("xposedornot", "XposedOrNot (breach email)", ("email",),
              ("identity", "threat"), "osintr.doctor_live",
              "Verifica pubblica per email; copertura parziale dei breach.", priority=26),
    # Societa' / registri
    _provider("gleif", "GLEIF LEI (entita' legali mondiali)", ("company", "person"),
              ("company",), "osintr.sources.gleif",
              "Registro LEI pubblico; omonimie frequenti, correlare paese/ID.", priority=16),
    _provider("icij", "ICIJ Offshore Leaks", ("company", "person"),
              ("company", "finance"), "osintr.sources.icij",
              "Panama/Pandora Papers: omonimia molto probabile, mai "
              "attribuzione senza correlazione.", priority=28),
    _provider("edgar", "SEC EDGAR (quotate USA)", ("company",),
              ("company", "finance"), "osintr.sources.edgar",
              "Solo societa' con obblighi SEC; User-Agent identificativo richiesto.", priority=30),
    _provider("brasilapi", "BrasilAPI (CNPJ)", ("cnpj", "company"),
              ("company",), "osintr.sources.registries",
              "Dati pubblici CNPJ; fallback Minha Receita se irraggiungibile.", priority=20),
    _provider("minhareceita", "Minha Receita (CNPJ)", ("cnpj", "company"),
              ("company",), "osintr.sources.registries",
              "Fallback pubblico per CNPJ brasiliani.", priority=32),
    _provider("casadosdados", "Casa dos Dados (nome -> CNPJ)", ("company",),
              ("company",), "osintr.sources.registries",
              "Ricerca pubblica gratuita per nome/marchio sulla base Receita; "
              "candidati accettati solo con match forte.", priority=21),
    _provider("vies", "VIES (partita IVA UE)", ("piva", "company"),
              ("company",), "osintr.sources.registries",
              "Validazione IVA intra-UE; alcuni Stati rispondono a singhiozzo.", priority=22),
    _provider("portugal_registry", "Registro societario PT (eInforma, NIF)",
              ("nif_pt", "company"), ("company",),
              "osintr.sources.portugal_registry",
              "Aggregatore pubblico, non e' la certidao ufficiale.", priority=34),
    _provider("fr_annuaire_entreprises", "Annuaire des Entreprises (FR)",
              ("company",), ("company",), "osintr.sources.country_registries",
              "Registro pubblico francese senza chiave.", priority=36),
    _provider("no_brreg_enhetsregisteret", "Bronnoysundregistrene (NO)",
              ("company",), ("company",), "osintr.sources.country_registries",
              "Registro pubblico norvegese senza chiave.", priority=38),
    _provider("fi_prh_ytj", "PRH/YTJ (FI)", ("company",),
              ("company",), "osintr.sources.country_registries",
              "Registro pubblico finlandese senza chiave.", priority=40),
    _provider("cz_ares", "ARES (CZ)", ("company",),
              ("company",), "osintr.sources.country_registries",
              "Registro pubblico ceco senza chiave.", priority=42),
    _provider("pl_krs", "KRS (PL)", ("company",),
              ("company",), "osintr.sources.country_registries",
              "Registro pubblico polacco senza chiave.", priority=44),
    _provider("ee_ariregister", "e-Business Register (EE)",
              ("company",), ("company",), "osintr.sources.country_registries",
              "Registro pubblico estone senza chiave (ricerca portale RIK).", priority=45),
    _provider("ch_zefix", "Zefix (CH)", ("company",),
              ("company",), "osintr.sources.country_registries",
              "Registro pubblico svizzero; dormiente senza credenziali gratuite UFRC.", priority=46),
    _provider("statistics", "Eurostat/INE (statistiche di contesto)", ("company", "place"),
              ("context",), "osintr.sources.statistics",
              "Solo contesto aggregato, nessun dato su singole persone.", priority=48),
    # Crypto / vulnerabilita'
    _provider("mempool", "mempool.space (Bitcoin on-chain)", ("wallet_btc",),
              ("crypto",), "osintr.sources.bitcoin",
              "Solo Bitcoin; le correlazioni on-chain sono euristiche, "
              "non attribuzione.", priority=10),
    _provider("epss", "FIRST EPSS + CISA KEV (CVE sfruttate)", ("cve",),
              ("threat",), "osintr.sources.kev_epss",
              "Probabilita' di sfruttamento, non prova di compromissione.", priority=12),
    _provider("nvd", "NVD (dettagli CVE)", ("cve",),
              ("threat",), "osintr.sources.infrastructure",
              "Senza chiave limiti bassi di frequenza.", priority=20),
    # Geo / trasporti
    _provider("nominatim", "Nominatim/OpenStreetMap (geocodifica)", ("place", "coordinates", "person", "company"),
              ("geo",), "osintr.sources.geocoding",
              "Policy OSM: massimo 1 richiesta/secondo, niente bulk.", priority=16),
    _provider("overpass", "Overpass/OpenStreetMap (POI)", ("coordinates", "place"),
              ("geo",), "osintr.sources.geoint",
              "Query pesanti possono essere rifiutate: raggi piccoli.", priority=22),
    _provider("openmeteo", "Open-Meteo (meteo/quota)", ("coordinates", "place"),
              ("geo", "context"), "osintr.geospatial.weather",
              "Contesto meteo, nessun dato personale.", priority=30),
    _provider("stac", "Planetary Computer STAC (metadati Sentinel/Landsat)",
              ("coordinates", "place"), ("geo", "satellite"),
              "osintr.satellite.stac",
              "Solo metadati scene senza chiave; download separato.", priority=34),
    _provider("opensky", "OpenSky (voli ADS-B pubblici)", ("flight", "coordinates"),
              ("transport", "geo"), "osintr.sources.opensky",
              "Copertura ADS-B discontinua; senza chiave limiti bassi.", priority=24),
    _provider("ais", "Open Waters AIS (navi pubbliche)", ("vessel", "coordinates"),
              ("transport", "geo"), "osintr.sources.ais",
              "Copertura AIS costiera discontinua.", priority=26),
)

_PROVIDERS_BY_ID = {p.provider_id: p for p in KEYLESS_PROVIDERS}

_TARGET_ALIASES = {
    "e-mail": "email", "mail": "email", "hostname": "domain",
    "host": "domain", "ip_address": "ip", "ipv4": "ip", "ipv6": "ip",
    "btc": "wallet_btc", "bitcoin": "wallet_btc", "wallet": "wallet_btc",
    "company_name": "company", "person_name": "person", "name": "person",
    "geo": "coordinates", "coordinate": "coordinates", "latlon": "coordinates",
    "cve_id": "cve", "icao24": "flight", "mmsi": "vessel",
    "address": "place", "location": "place",
}

# Preset allineati a osintr.presets, piu' due preset tecnici: il preset
# ordina/preferisce, il tipo di target filtra. Nessuna esecuzione.
_PRESET_PROFILES: dict[str, dict[str, Any]] = {
    "scam-domain": {
        "default_target_type": "domain",
        "preferred": ("crtsh", "rdap", "urlscan", "wayback", "regulators",
                      "hudsonrock", "doh", "commoncrawl", "duckduckgo"),
    },
    "crypto-company": {
        "default_target_type": "company",
        "preferred": ("gleif", "regulators", "crtsh", "icij", "edgar",
                      "duckduckgo", "mempool"),
    },
    "company": {
        "default_target_type": "company",
        "preferred": ("gleif", "crtsh", "regulators", "icij", "edgar",
                      "brasilapi", "vies", "duckduckgo"),
    },
    "person": {
        "default_target_type": "username",
        "preferred": ("sherlock", "maigret", "socialscan", "arcticshift",
                      "hudsonrock", "github", "duckduckgo"),
    },
    "email": {
        "default_target_type": "email",
        "preferred": ("holehe", "hudsonrock", "leakcheck", "socialscan",
                      "xposedornot", "duckduckgo"),
    },
    "wallet": {
        "default_target_type": "wallet_btc",
        "preferred": ("mempool",),
    },
    "identity": {
        "default_target_type": "username",
        "preferred": ("sherlock", "maigret", "holehe", "socialscan",
                      "hudsonrock", "arcticshift", "leakcheck"),
    },
    "infrastructure": {
        "default_target_type": "ip",
        "preferred": ("ripestat", "shodan_internetdb", "greynoise",
                      "hackertarget"),
    },
    "geo": {
        "default_target_type": "coordinates",
        "preferred": ("nominatim", "overpass", "openmeteo", "stac",
                      "opensky", "ais"),
    },
}


def keyless_provider_catalog() -> list[dict[str, Any]]:
    """Catalogo completo (copie) dei provider senza chiave gia' in osintr."""
    return [provider.to_dict() for provider in KEYLESS_PROVIDERS]


def _normalize_target_type(value: Any) -> str:
    text = str(value or "").strip().lower().replace(" ", "_")
    return _TARGET_ALIASES.get(text, text)


def _infer_target_type(target: str) -> str:
    text = target.strip()
    if _EMAIL_RE.fullmatch(text):
        return "email"
    try:
        ipaddress.ip_address(text)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"(?i)CVE-\d{4}-\d{4,}", text):
        return "cve"
    if re.fullmatch(r"(bc1[a-z0-9]{25,90}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})", text):
        return "wallet_btc"
    if "://" in text:
        return "url"
    if _DOMAIN_RE.match(text.lower().rstrip(".")):
        return "domain"
    return "username"


def select_keyless_providers(
    target_type: str | None = None,
    *,
    target: str | None = None,
    preset: str | None = None,
    include_optional_key: bool = True,
    include_local_tools: bool = True,
    max_providers: int = 12,
    only: Iterable[str] | None = None,
    exclude: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Seleziona provider senza chiave per target/preset, senza eseguirli.

    Il tipo di target filtra (``domain``, ``email``, ``username``, ``ip``,
    ``company``, ``person``, ``cnpj``, ``piva``, ``nif_pt``,
    ``wallet_btc``, ``cve``, ``coordinates``, ``place``, ``flight``,
    ``vessel``, ``url``); se manca viene dedotto da ``target`` o dal
    preset. Il preset (allineato a ``osintr.presets`` piu' ``identity``,
    ``infrastructure``, ``geo``) ordina i preferiti. ``only``/``exclude``
    permettono la selezione manuale; ID sconosciuti sollevano
    ``ValueError`` invece di essere ignorati in silenzio.
    ``max_providers`` e' un tetto dichiarato (clamp 0..50).
    """
    only_ids = [str(item).strip().lower() for item in (only or []) if str(item).strip()]
    exclude_ids = {
        str(item).strip().lower() for item in (exclude or []) if str(item).strip()
    }
    unknown = sorted(
        {item for item in only_ids + list(exclude_ids)
         if item not in _PROVIDERS_BY_ID}
    )
    if unknown:
        raise ValueError(
            f"Provider sconosciuti: {', '.join(unknown)}. "
            f"Disponibili: {', '.join(sorted(_PROVIDERS_BY_ID))}."
        )
    preset_key = str(preset).strip().lower() if preset else None
    if preset_key is not None and preset_key not in _PRESET_PROFILES:
        raise ValueError(
            f"Preset sconosciuto: {preset!r}. "
            f"Disponibili: {', '.join(sorted(_PRESET_PROFILES))}."
        )

    warnings: list[str] = []
    resolved_type = _normalize_target_type(target_type) if target_type else ""
    if not resolved_type and target:
        resolved_type = _infer_target_type(target)
    if not resolved_type and preset_key:
        resolved_type = _PRESET_PROFILES[preset_key]["default_target_type"]
    if not resolved_type and not only_ids:
        raise ValueError(
            "Serve target_type, target, preset oppure only=[...] "
            "per selezionare i provider."
        )
    if target_type and _normalize_target_type(target_type) == "wallet_btc" \
            and str(target_type).strip().lower() == "wallet":
        warnings.append(
            "Nel catalogo senza chiave c'e' solo Bitcoin (mempool.space): "
            "per Tron/Ethereum servono i provider con chiave gia' presenti."
        )

    preferred: tuple[str, ...] = (
        _PRESET_PROFILES[preset_key]["preferred"] if preset_key else ()
    )
    preferred_rank = {provider_id: rank for rank, provider_id in enumerate(preferred)}

    excluded_reasons: Counter[str] = Counter()
    candidates: list[_KeylessProvider] = []
    pool = (
        [_PROVIDERS_BY_ID[item] for item in dict.fromkeys(only_ids)]
        if only_ids else list(KEYLESS_PROVIDERS)
    )
    for provider in pool:
        if provider.provider_id in exclude_ids:
            excluded_reasons["user_excluded"] += 1
            continue
        if resolved_type and resolved_type not in provider.target_types:
            excluded_reasons["target_mismatch"] += 1
            continue
        if provider.access == "optional_key" and not include_optional_key:
            excluded_reasons["optional_key_disabled"] += 1
            continue
        if provider.access == "local_tool" and not include_local_tools:
            excluded_reasons["local_tool_disabled"] += 1
            continue
        candidates.append(provider)

    if only_ids:
        ordered = candidates  # l'ordine manuale dell'utente vince
    else:
        ordered = sorted(
            candidates,
            key=lambda p: (
                preferred_rank.get(p.provider_id, len(preferred) + 100),
                p.priority,
                p.provider_id,
            ),
        )
    cap = max(0, min(50, int(max_providers)))
    selected = ordered[:cap]
    over_limit = [p.provider_id for p in ordered[cap:]]
    if over_limit:
        excluded_reasons["over_limit"] += len(over_limit)
    if preset_key and resolved_type != _PRESET_PROFILES[preset_key][
        "default_target_type"
    ] and target_type:
        warnings.append(
            f"Il preset {preset_key} nasce per target "
            f"{_PRESET_PROFILES[preset_key]['default_target_type']}: "
            f"la selezione resta filtrata su {resolved_type}."
        )
    if any(p.requires_install for p in selected):
        warnings.append(
            "Alcuni provider selezionati sono strumenti locali: nessuna "
            "chiave, ma il binario deve essere installato; se manca va "
            "segnalato come unavailable, non come assenza di riscontri."
        )
    if any(p.access == "optional_key" for p in selected):
        warnings.append(
            "Alcuni provider hanno una chiave facoltativa: senza chiave "
            "funzionano con limiti ridotti (vedi limit_it)."
        )
    if not selected:
        warnings.append(
            "Nessun provider senza chiave compatibile con la selezione: "
            "controllare target/preset o usare i provider con chiave."
        )

    return {
        "target_type": resolved_type or None,
        "preset": preset_key,
        "selected": [provider.to_dict() for provider in selected],
        "selected_ids": [provider.provider_id for provider in selected],
        "over_limit_ids": over_limit,
        "excluded_counts": dict(sorted(excluded_reasons.items())),
        "limits": {
            "max_providers": cap,
            "selected_count": len(selected),
            "requires_key_count": 0,
            "optional_key_count": sum(
                1 for p in selected if p.access == "optional_key"
            ),
            "local_tool_count": sum(
                1 for p in selected if p.access == "local_tool"
            ),
            "network_provider_count": sum(
                1 for p in selected if p.access != "local_tool"
            ),
            "note": (
                "Selezione dichiarata, nessuna esecuzione e nessuna rete "
                "da questa funzione. 'Senza chiave' non significa senza "
                "limiti: quote pubbliche, rate-limit e blocchi restano "
                "possibili e vanno riportati come unavailable/rate_limit, "
                "mai come assenza di dati."
            ),
        },
        "warnings": warnings,
        "method": (
            "Catalogo limitato a provider gia' presenti in osintr "
            "(campo existing_in); nessun provider inventato. "
            + _ATTRIBUTION_NOTE
        ),
    }
