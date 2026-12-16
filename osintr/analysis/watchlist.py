"""Matching prudente sanzioni/PEP/watchlist, anti-omonimia.

Un provider fuzzy restituisce *candidati*, non identita'. Questo modulo
classifica ogni candidato con regole deterministiche: nome esatto o
simile, specificita' dei token, categoria (sanzioni, PEP, altra
watchlist), riscontri (identificativo, data di nascita, paese, tipo) e
conflitti. Lo score del provider e' solo un segnale secondario: non
trasforma mai un nome generico in una corrispondenza forte.

Punti suggeriti (verdetto): sanzioni corroborata 30, probabile 15,
possibile 8; watchlist 20/10/5; PEP 0 (contesto, non sanzione);
omonimia debole o conflitto 0. L'identita' non viene mai attribuita:
``identity_assertion`` e' sempre False e serve verifica sulla lista
ufficiale aggiornata.
"""

from __future__ import annotations

import math
import re
from difflib import SequenceMatcher
from typing import Any, Iterable, Mapping

from .risk_datasets import normalize_name

_GENERIC_TOKENS = frozenset({
    "global", "international", "trading", "trade", "capital", "group",
    "holding", "holdings", "services", "service", "solutions",
    "consulting", "management", "investment", "investments", "finance",
    "financial", "bank", "club", "center", "centre", "company",
    "enterprise", "enterprises", "industries", "industry",
    "development", "technology", "technologies", "logistics", "import",
    "export", "general", "united", "national", "first", "prime",
    "alpha", "omega", "star", "golden", "royal", "new", "world",
    "europe", "european", "america", "american", "asia", "asian",
    "energy", "power", "oil", "gas", "shipping", "marine", "aviation",
    "construction", "engineering", "systems", "system", "network",
    "partners", "associates", "ventures", "resources", "commercial",
    "industrial", "business", "corporation", "limited", "public",
    "private", "state", "central", "people", "peoples", "republic",
    "ministry", "department", "agency", "authority", "office",
    "ltda", "srl", "spa", "sa", "bv", "gmbh", "llc", "inc", "corp",
    "plc", "oy", "ab", "as", "sarl", "unipessoal", "lda", "kk", "gk",
    "the", "and", "for", "von", "van", "der", "den", "de", "di", "da",
    "do", "dos", "das", "del", "la", "le", "el", "al", "bin", "ibn",
})

_POINTS = {
    "sanctions": {"corroborated": 30, "probable": 15, "possible": 8},
    "watchlist": {"corroborated": 20, "probable": 10, "possible": 5},
    "unknown": {"corroborated": 10, "probable": 5, "possible": 3},
    "pep": {"corroborated": 0, "probable": 0, "possible": 0},
}

_TYPE_ALIASES = {
    "person": "persona", "individual": "persona", "persona": "persona",
    "company": "organizzazione", "organization": "organizzazione",
    "organisation": "organizzazione", "entity": "organizzazione",
    "organizzazione": "organizzazione", "vessel": "nave", "nave": "nave",
    "aircraft": "aeromobile", "aeromobile": "aeromobile",
}


def _clean(value: Any, limit: int = 300) -> str:
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(value or ""))
    return " ".join(text.split())[:limit]


def _clean_list(value: Any, limit: int = 20) -> list[str]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        value = [value] if value else []
    out: list[str] = []
    for item in value:
        text = _clean(item, 200)
        if text and text not in out:
            out.append(text)
        if len(out) >= limit:
            break
    return out


def _score(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return min(1.0, max(0.0, number))


def _distinctive(tokens: Iterable[str]) -> list[str]:
    return [
        token for token in tokens
        if token not in _GENERIC_TOKENS
        and (len(token) >= 4 or any(ch.isdigit() for ch in token))
    ]


def _category(candidate: Mapping[str, Any]) -> str:
    explicit = _clean(candidate.get("category")).lower()
    if explicit in {"sanctions", "sanzioni"}:
        return "sanctions"
    if explicit == "pep":
        return "pep"
    if explicit in {"watchlist", "frode", "terrorismo", "riciclaggio",
                    "avviso_regolatore"}:
        return "watchlist"
    haystack = " ".join(
        item
        for key in ("topics", "datasets", "programs", "sources")
        for item in _clean_list(candidate.get(key), 30)
    ).lower()
    source_text = _clean(candidate.get("source")).lower()
    if source_text not in {"opensanctions", "open sanctions"}:
        haystack += " " + source_text
    pep = any(word in haystack for word in (
        "pep", "politically exposed", "politician", "role.pep",
    ))
    sanctions = any(word in haystack for word in (
        "sanction", "sdn", "ofac", "consolidated screening",
        "eu_fsf", "eu sanctions", "uk sanctions", "un_sc", "un sanctions",
        "asset freeze", "blocked person",
    ))
    if sanctions:
        return "sanctions"
    if pep:
        return "pep"
    if any(word in haystack for word in (
        "wanted", "crime", "debar", "watchlist", "terror", "fraud",
        "regulator", "warning",
    )):
        return "watchlist"
    return "unknown"


def _identifiers(value: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if isinstance(value, Mapping):
        value = [value]
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        return out
    for item in value:
        if isinstance(item, Mapping):
            type_ = _clean(item.get("type") or item.get("schema"), 60).lower()
            number = _clean(
                item.get("value") or item.get("number") or item.get("id"), 120
            )
            country = _clean(item.get("country"), 2).upper()
        else:
            type_, number, country = "", _clean(item, 120), ""
        normalized = re.sub(r"[^A-Z0-9]", "", number.upper())
        if normalized:
            entry = {"type": type_, "value": number, "normalized": normalized}
            if country:
                entry["country"] = country
            if entry not in out:
                out.append(entry)
    return out[:20]


def _dates(value: Any) -> list[str]:
    dates = []
    for text in _clean_list(value, 10):
        match = re.search(r"\b(\d{4})(?:-(\d{2})-(\d{2}))?\b", text)
        if match:
            dates.append(match.group(0))
    return dates


def assess_watchlist_candidate(
    query_name: str,
    candidate: Mapping[str, Any],
    *,
    country: str | None = None,
    entity_type: str | None = None,
    date_of_birth: str | None = None,
    identifiers: Any = None,
) -> dict[str, Any]:
    """Classifica un candidato; mai attribuzione di identita'."""
    query_norm = normalize_name(query_name or "")
    query_tokens = query_norm.split()
    names = _clean_list(
        [candidate.get("name"), candidate.get("caption")]
        + _clean_list(candidate.get("aliases") or candidate.get("alt_names"), 20),
        25,
    )
    best_relation = "different"
    best_name = names[0] if names else ""
    best_similarity = 0.0
    rank = {"different": 0, "similar": 1, "subset": 2, "token_set": 3,
            "normalized_exact": 4}
    for name in names:
        norm = normalize_name(name)
        if not norm or not query_norm:
            continue
        similarity = SequenceMatcher(None, query_norm, norm).ratio()
        if norm == query_norm:
            relation = "normalized_exact"
        elif sorted(norm.split()) == sorted(query_tokens):
            relation = "token_set"
        elif set(query_tokens) <= set(norm.split()) or set(norm.split()) <= set(query_tokens):
            relation = "subset"
        elif similarity >= 0.85:
            relation = "similar"
        else:
            relation = "different"
        if (rank[relation], similarity) > (rank[best_relation], best_similarity):
            best_relation, best_name, best_similarity = relation, name, similarity

    distinctive_query = _distinctive(query_tokens)
    distinctive_candidate = _distinctive(normalize_name(best_name).split())
    specific = (
        len(distinctive_query) >= 2
        or (len(distinctive_query) == 1 and len(distinctive_query[0]) >= 8)
    )
    category = _category(candidate)
    provider_score = _score(candidate.get("score"))
    corroboration: list[str] = []
    conflicts: list[str] = []

    wanted_ids = _identifiers(identifiers)
    owned_ids = _identifiers(candidate.get("identifiers") or candidate.get("ids"))
    identifier_exact = False
    for wanted in wanted_ids:
        for owned in owned_ids:
            if wanted["normalized"] == owned["normalized"] and (
                not wanted["type"] or not owned["type"]
                or wanted["type"] == owned["type"]
            ):
                identifier_exact = True
    if identifier_exact:
        corroboration.append("identificativo esatto")
    elif wanted_ids and owned_ids:
        wanted_types = {item["type"] for item in wanted_ids if item["type"]}
        owned_types = {item["type"] for item in owned_ids if item["type"]}
        if wanted_types & owned_types:
            conflicts.append("identificativo dello stesso tipo diverso")

    wanted_dob = (_dates([date_of_birth]) or [""])[0]
    owned_dobs = _dates(
        candidate.get("date_of_birth") or candidate.get("birth_dates")
        or candidate.get("birthDate")
    )
    if wanted_dob and owned_dobs:
        if any(
            wanted_dob == owned
            or (len(wanted_dob) == 4 and owned.startswith(wanted_dob))
            or (len(owned) == 4 and wanted_dob.startswith(owned))
            for owned in owned_dobs
        ):
            corroboration.append("data di nascita coerente")
        else:
            conflicts.append("data di nascita diversa: probabile omonimo")

    wanted_country = _clean(country, 2).upper()
    owned_countries = [
        _clean(item, 2).upper()
        for item in _clean_list(
            candidate.get("countries") or candidate.get("country"), 20
        )
        if re.fullmatch(r"[A-Za-z]{2}", _clean(item, 2))
    ]
    if wanted_country and owned_countries:
        if wanted_country in owned_countries:
            corroboration.append(f"paese coerente ({wanted_country})")
        else:
            conflicts.append("paese diverso da quelli in lista")

    wanted_type = _TYPE_ALIASES.get(_clean(entity_type).lower(), "")
    owned_type = _TYPE_ALIASES.get(
        _clean(candidate.get("entity_type") or candidate.get("type")
               or candidate.get("schema")).lower(), ""
    )
    if wanted_type and owned_type:
        if wanted_type == owned_type:
            corroboration.append("tipo entita' coerente")
        else:
            conflicts.append("tipo entita' diverso")

    hard_conflict = any(
        text.startswith(("data di nascita diversa", "tipo entita' diverso",
                         "identificativo dello stesso tipo diverso"))
        for text in conflicts
    )
    if hard_conflict and not identifier_exact:
        classification = "conflict_likely_homonym"
    elif identifier_exact:
        classification = "corroborated"
    elif best_relation in {"normalized_exact", "token_set"} and specific:
        classification = "probable" if corroboration else "possible"
    elif best_relation in {"normalized_exact", "token_set"}:
        classification = "weak_homonymy"
    elif (
        best_relation == "subset" and specific
        and set(distinctive_query) == set(distinctive_candidate)
    ):
        # Extra solo forma giuridica/generico (es. LTDA): nome completo
        # presente, non omonimia debole. Senza corroborazioni resta
        # possibile, mai probabile.
        classification = "probable" if corroboration else "possible"
    elif best_relation == "subset" and specific and corroboration:
        classification = "possible"
    elif best_relation == "similar" and best_similarity >= 0.92 and specific and corroboration:
        classification = "possible"
    else:
        classification = "weak_homonymy"

    if (
        classification == "possible"
        and provider_score is not None
        and provider_score < 0.5
        and not corroboration
    ):
        classification = "weak_homonymy"

    if category == "pep" and classification in {"corroborated", "probable", "possible"}:
        display = "pep_context"
    else:
        display = classification
    points = _POINTS[category].get(classification, 0)
    if classification in {"weak_homonymy", "conflict_likely_homonym"}:
        points = 0

    return {
        "category": category,
        "classification": display,
        "match_strength": classification,
        "name_relation": best_relation,
        "matched_name": best_name,
        "name_similarity": round(best_similarity, 3),
        "distinctive_tokens": distinctive_query,
        "candidate_distinctive_tokens": distinctive_candidate,
        "provider_score": provider_score,
        "corroboration": corroboration,
        "conflicts": conflicts,
        "points": points,
        "identity_assertion": False,
        "next_checks": [
            "verificare sulla lista ufficiale aggiornata",
            "confrontare identificativo, data di nascita, paese e tipo entita'",
        ],
    }


def assess_watchlist_matches(
    query_name: str,
    candidates: Iterable[Mapping[str, Any]],
    **context: Any,
) -> dict[str, Any]:
    """Deduplica, valuta e riassume i candidati di un provider."""
    assessed: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for candidate in candidates or []:
        if not isinstance(candidate, Mapping):
            continue
        name = _clean(candidate.get("name") or candidate.get("caption"))
        source_id = _clean(
            candidate.get("id") or candidate.get("entity_number")
            or candidate.get("source_entry_id"), 120
        )
        source = _clean(candidate.get("source"), 120)
        key = (source_id, normalize_name(name), source.lower())
        if key in seen:
            continue
        seen.add(key)
        item = dict(candidate)
        item["assessment"] = assess_watchlist_candidate(
            query_name, candidate, **context
        )
        assessed.append(item)

    # Piu' voci distinte con lo stesso nome esatto: ambiguita' reale.
    exact_names: dict[str, int] = {}
    for item in assessed:
        assessment = item["assessment"]
        if assessment["name_relation"] in {"normalized_exact", "token_set"}:
            norm = normalize_name(assessment["matched_name"])
            exact_names[norm] = exact_names.get(norm, 0) + 1
    ambiguous = any(count > 1 for count in exact_names.values())
    if ambiguous:
        for item in assessed:
            assessment = item["assessment"]
            if (
                assessment["classification"] == "probable"
                and "identificativo esatto" not in assessment["corroboration"]
            ):
                assessment["classification"] = "possible"
                assessment["match_strength"] = "possible"
                assessment["points"] = _POINTS[assessment["category"]]["possible"]
            assessment.setdefault("warnings", []).append(
                "piu' voci distinte con lo stesso nome: possibile omonimia"
            )

    counts: dict[str, int] = {}
    categories: dict[str, int] = {}
    for item in assessed:
        assessment = item["assessment"]
        counts[assessment["classification"]] = counts.get(assessment["classification"], 0) + 1
        categories[assessment["category"]] = categories.get(assessment["category"], 0) + 1
    strongest = max(
        (item["assessment"] for item in assessed),
        key=lambda item: item["points"],
        default=None,
    )
    return {
        "matches": assessed,
        "match_count": len(assessed),
        "classification_counts": counts,
        "category_counts": categories,
        "strongest_classification": (
            strongest["classification"] if strongest else "none"
        ),
        "strongest_category": strongest["category"] if strongest else "none",
        "points": strongest["points"] if strongest else 0,
        "ambiguous_homonymy": ambiguous,
        "identity_assertion": False,
        "note": (
            "candidati da provider fuzzy: nome uguale non attribuisce "
            "l'identita'; PEP e' contesto, non sanzione; verificare "
            "sulla lista ufficiale aggiornata"
        ),
    }
