"""Sintesi esecutiva deterministica, risoluzione entita' e confidenza.

Questo modulo non raccoglie dati e non usa IA. Trasforma solo evidenze
gia' persistite in:

* una pagina esecutiva limitata (giudizio, prove principali, collegamenti,
  timeline essenziale, incertezze e prossime verifiche);
* una lettura esplicita delle entita' collegate, distinguendo identificatori
  forti, possibili omonimie, varianti di nome e infrastruttura condivisa;
* una confidenza calibrata 0-100 per finding/correlazioni, con fattori
  dichiarati. La confidenza descrive quanto e' solida l'evidenza, non la
  probabilita' di illecito e non modifica da sola score/verdetto.

Nessun collegamento viene presentato come identita' o proprieta' comune:
``identity_assertion`` resta sempre ``False`` finche' non esiste una fonte
primaria che attribuisca esplicitamente l'identita'.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter, defaultdict
from typing import Any, Mapping, Sequence

__all__ = [
    "build_executive_summary",
    "calibrate_evidence_confidence",
    "resolve_entities",
    "source_families",
    "source_family",
]

_DECLARED = {
    "high": 85,
    "alta": 85,
    "medium-high": 72,
    "medio-alta": 72,
    "medium": 58,
    "media": 58,
    "low": 34,
    "bassa": 34,
    "weak": 28,
    "debole": 28,
    "certa": 88,
    "approssimata": 52,
}
_PRIMARY_HINTS = (
    "registro", "registry", "rdap", "whois", "receita", "companies house",
    "regolatore", "regulator", "ofac", "sanzioni", "sanctions", "lei",
)
_THREAT_HINTS = (
    "virustotal", "urlscan", "abuseipdb", "otx", "greynoise", "abuse.ch",
    "threat", "breach", "leak", "darkweb", "dark web",
)
_ARCHIVE_HINTS = ("wayback", "archiv", "snapshot", "historical", "storico")
_HEURISTIC_HINTS = ("euristic", "heuristic", "similar", "simile", "ai", "gemini", "groq", "openrouter")
_PERSON_TYPES = {
    "nome persona", "whois owner/person", "amministratore societario",
    "socio societario", "persona target", "nome simile (da verificare)",
}
_INFRA_TYPES = {
    "ip", "ip condiviso", "hosting", "nameserver", "mx", "asn", "certificato",
    "favicon", "infrastruttura", "dominio co-ospitato", "sottodominio",
}
_STRONG_TYPES = {
    "email", "telefono", "cnpj", "partita iva", "vat", "nif", "wallet",
    "iban", "company id", "identificativo societario", "username",
}


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple, set)) else []


def _text(value: Any, limit: int = 400) -> str:
    if value in (None, "", [], {}):
        return ""
    text = re.sub(r"\s+", " ", str(value)).strip()
    return text[:limit].rstrip()


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _band(score: int) -> str:
    if score >= 75:
        return "alta"
    if score >= 55:
        return "media"
    if score >= 35:
        return "bassa"
    return "molto bassa"


def _fold(value: Any) -> str:
    """Minuscole senza accenti/punteggiatura: chiave di confronto, mai display."""

    text = unicodedata.normalize("NFKD", _text(value, 500).casefold())
    text = "".join(char for char in text if not unicodedata.combining(char))
    return re.sub(r"[^a-z0-9]+", " ", text).strip()


# Alias della stessa catena di dati: due etichette diverse non sono due
# fonti indipendenti (RDAP e WHOIS leggono lo stesso registro domini;
# BrasilAPI/Minha Receita/Casa dos Dados rispecchiano la Receita Federal;
# sito/homepage/contatti sono la stessa autodichiarazione).
_SOURCE_FAMILY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("input_utente", ("target fornito", "input utente", "fornito dall analista", "dichiarato dall analista")),
    ("report_interno", ("report di scansione", "report interno", "nomi in report")),
    ("registro_domini", ("rdap", "whois", "registro domini")),
    ("registro_br_receita", ("receita", "brasilapi", "minha receita", "casa dos dados", "company registry br", "registro brasile")),
    ("registro_pt", ("portugal registry", "registo comercial", "registro portogallo", "racius")),
    ("registro_uk", ("companies house", "companieshouse")),
    ("registro_ch", ("zefix",)),
    ("registro_ee", ("e business register", "rik", "registro estonia")),
    ("registro_societario", ("company registry", "registro societario", "registro imprese", "registro")),
    ("archivio_web", ("wayback", "archive org", "web archive", "snapshot archiviato", "webarchive")),
    ("sito_dichiarato", ("sito", "website", "homepage", "pagina web", "contatti", "web content", "contenuto web")),
    ("dns_pubblico", ("dns", "doh", "email auth", "mx record", "spf", "dmarc")),
    ("ct_log", ("crt sh", "certificate transparency", "certificati ct")),
    ("urlscan", ("urlscan",)),
    ("virustotal", ("virustotal",)),
    ("abuseipdb", ("abuseipdb",)),
    ("otx", ("otx", "alienvault")),
    ("greynoise", ("greynoise",)),
    ("abuse_ch", ("abuse ch", "urlhaus", "threatfox", "malwarebazaar")),
    ("icij", ("icij", "offshore leaks")),
    ("sanzioni_ufficiali", ("ofac", "sanzioni", "sanctions", "opensanctions")),
    ("username_profili", ("holehe", "sherlock", "maigret", "username")),
    ("motore_ricerca", ("google search", "bing", "duckduckgo", "web search", "ricerca web", "motore di ricerca")),
    ("breach", ("xposedornot", "leakcheck", "breach", "hudson rock")),
    ("darkweb_intel", ("intelx", "intelligencex", "darkweb", "dark web")),
    ("threat_intel", ("threat", "shodan", "netlas", "censys")),
    ("ai_sintesi", ("gemini", "groq", "openrouter", "sintesi ai", "sintesi ia")),
)
_NON_EVIDENCE_FAMILIES = {"input_utente", "report_interno"}


def source_family(value: Any) -> str:
    """Famiglia di provenienza: alias/mirror della stessa catena = una fonte."""

    folded = _fold(value)
    if not folded:
        return ""
    # URL: la famiglia e' l'host, non il percorso (stesso sito, pagine diverse).
    raw = _text(value, 500)
    host_match = re.match(r"(?:https?://)?(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})(?:[/:?#]|$)", raw.casefold())
    if host_match and ("://" in raw or "/" in raw):
        folded = _fold(host_match.group(1))
    for family, hints in _SOURCE_FAMILY_RULES:
        if any(hint == folded or f" {hint} " in f" {folded} " for hint in hints):
            return family
    return folded.replace(" ", "_")


def source_families(values: Any) -> set[str]:
    """Famiglie distinte da stringhe/liste/dizionari di provenienza annidati."""

    families: set[str] = set()
    if isinstance(values, Mapping):
        for nested in values.values():
            families |= source_families(nested)
    elif isinstance(values, (list, tuple, set)):
        for nested in values:
            families |= source_families(nested)
    elif values not in (None, ""):
        family = source_family(values)
        if family:
            families.add(family)
    return families


def _evidence_families(item: Mapping[str, Any]) -> set[str]:
    families = source_families(item.get("provenance"))
    families |= source_families(item.get("sources"))
    if item.get("source"):
        families |= source_families(item.get("source"))
    return families - _NON_EVIDENCE_FAMILIES


def _contradiction_list(item: Mapping[str, Any]) -> list[str]:
    raw = item.get("contradictions")
    if raw in (None, "", [], {}):
        raw = item.get("conflicts")
    values = [raw] if isinstance(raw, str) else _values(raw)
    seen: dict[str, str] = {}
    for value in values:
        text = _text(value, 300)
        if text:
            seen.setdefault(_fold(text), text)
    return [seen[key] for key in sorted(seen)]


def _identifier_key(kind: Any, value: Any) -> str:
    """Chiave dedup identificatore, prudente sui formati case-sensitive."""

    folded_kind = _fold(kind)
    raw = _text(value, 500)
    if "telefono" in folded_kind or "phone" in folded_kind:
        digits = re.sub(r"\D", "", raw)
        return f"tel:{digits}" if digits else _fold(raw)
    if any(token in folded_kind for token in ("cnpj", "partita iva", "vat", "nif", "iban", "company id", "identificativo societario")):
        return "id:" + re.sub(r"[^A-Z0-9]", "", raw.upper())
    if "email" in folded_kind:
        return "email:" + raw.casefold()
    if "wallet" in folded_kind:
        # EVM hex e' case-insensitive; base58 (BTC/TRON/SOL) no: mai fondere
        # indirizzi che differiscono solo per maiuscole.
        return "wallet:" + (raw.casefold() if re.fullmatch(r"0x[0-9a-fA-F]{40}", raw) else raw)
    if "dominio" in folded_kind or "domain" in folded_kind or "host" in folded_kind:
        host = raw.casefold().removeprefix("https://").removeprefix("http://")
        return "host:" + host.removeprefix("www.").rstrip("/.")
    return _fold(raw)


def _target_key(value: Any) -> str:
    raw = _text(value, 300)
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", raw):
        return raw.casefold()
    if "@" in raw or re.fullmatch(r"(?:www\.)?[a-z0-9.-]+\.[a-z]{2,}", raw.casefold()):
        return raw.casefold().removeprefix("www.").rstrip(".")
    return raw


def calibrate_evidence_confidence(item: Mapping[str, Any]) -> dict[str, Any]:
    """Confidenza calibrata e spiegata per un finding/correlazione.

    Fattori: confidenza dichiarata, classe della fonte, specificita'
    dell'identificatore, indipendenza delle fonti, eta' dell'evidenza e
    contraddizioni dichiarate. Valori malformati (NaN/infiniti/booleani)
    non crashano e non vengono trattati come confidenza alta.
    """

    factors: list[str] = []
    declared_raw = item.get("confidence", item.get("confidenza"))
    declared_num = _finite_number(declared_raw)
    if declared_num is not None:
        score = declared_num * 100 if 0 <= declared_num <= 1 else declared_num
        score = max(0.0, min(100.0, score))
        factors.append("confidenza numerica dichiarata")
    else:
        key = _text(declared_raw, 40).casefold()
        score = float(_DECLARED.get(key, 50))
        factors.append(
            f"confidenza dichiarata {key}" if key in _DECLARED
            else "confidenza non dichiarata: base neutra"
        )

    source_text = " ".join(
        _text(item.get(key), 200).casefold()
        for key in ("source", "sources", "provenance", "basis", "reason")
        if item.get(key)
    )
    if any(hint in source_text for hint in _PRIMARY_HINTS):
        score += 10
        factors.append("fonte primaria/registro o lista ufficiale (+10)")
    elif any(hint in source_text for hint in _THREAT_HINTS):
        score += 5
        factors.append("fonte threat-intel strutturata (+5)")
    if any(hint in source_text for hint in _ARCHIVE_HINTS):
        score -= 14
        factors.append("evidenza archiviata/storica, non attuale (-14)")
    if any(hint in source_text for hint in _HEURISTIC_HINTS):
        score -= 16
        factors.append("euristica/similarita' o sintesi IA (-16)")

    kind = _text(item.get("type") or item.get("kind") or item.get("code"), 120).casefold()
    strength = _text(item.get("strength"), 40).casefold()
    if kind in _PERSON_TYPES or "nome simile" in kind:
        score -= 22
        factors.append("nome persona: omonimia possibile (-22)")
    elif kind in _INFRA_TYPES:
        score -= 16
        factors.append("infrastruttura condivisibile, non identita' (-16)")
    elif kind in _STRONG_TYPES or strength in {"strong", "forte"}:
        score += 8
        factors.append("identificatore specifico (+8)")
    elif strength in {"weak", "debole"}:
        score -= 10
        factors.append("collegamento dichiarato debole (-10)")

    # Indipendenza dalle famiglie di provenienza reali: alias/mirror della
    # stessa catena (RDAP/WHOIS, mirror di registro, sito/homepage) contano
    # una volta. Un numero dichiarato senza provenienza a supporto non
    # genera bonus: non e' verificabile dai dati persistiti.
    families = _evidence_families(item)
    declared_groups = _finite_number(item.get("independent_source_groups"))
    groups = len(families)
    if declared_groups is not None and int(declared_groups) > groups:
        factors.append(
            "gruppi indipendenti dichiarati oltre la provenienza persistita: "
            "contano solo le famiglie verificabili"
        )
    if groups >= 3:
        score += 8
        factors.append("almeno 3 gruppi di fonti indipendenti (+8)")
    elif groups == 2:
        score += 5
        factors.append("2 gruppi di fonti indipendenti (+5)")
    elif groups == 1:
        factors.append("una sola catena di provenienza: nessun bonus indipendenza")

    age = _finite_number(item.get("age_days"))
    if age is not None:
        if age > 730:
            score -= 14
            factors.append("evidenza oltre 2 anni (-14)")
        elif age > 365:
            score -= 9
            factors.append("evidenza oltre 1 anno (-9)")
        elif age > 90:
            score -= 4
            factors.append("evidenza oltre 90 giorni (-4)")

    contradictions = _contradiction_list(item)
    if contradictions:
        penalty = min(24, 8 * len(contradictions))
        score -= penalty
        factors.append(f"{len(contradictions)} contraddizioni dichiarate (-{penalty})")

    final = int(round(max(0.0, min(100.0, score))))
    return {
        "score": final,
        "band": _band(final),
        "factors": factors,
        "independent_source_groups": groups,
        "source_families": sorted(families),
        "contradictions": contradictions,
        "meaning": "solidita' dell'evidenza, non probabilita' di illecito",
    }


def _normalise_name(value: Any) -> str:
    text = unicodedata.normalize("NFKD", _text(value, 300).casefold())
    text = "".join(char for char in text if not unicodedata.combining(char))
    return re.sub(r"[^a-z0-9]+", " ", text).strip()


def _entity_status(item: Mapping[str, Any]) -> tuple[str, str]:
    kind = _text(item.get("type"), 120).casefold()
    strength = _text(item.get("strength"), 40).casefold()
    if "nome simile" in kind:
        return "variante_nome_da_verificare", "Nomi simili ma non identici: variante o omonimia."
    if kind in _PERSON_TYPES:
        return "possibile_omonimia", "Stesso nome non prova stessa persona."
    if kind in _INFRA_TYPES:
        return "infrastruttura_condivisa", "Infrastruttura comune non prova controllo comune."
    if strength in {"strong", "forte"} or kind in _STRONG_TYPES:
        return "collegamento_forte_provvisorio", "Identificatore specifico condiviso, attribuzione non provata."
    return "collegamento_debole_da_corroborare", "Segnale debole: serve corroborazione indipendente."


def resolve_entities(correlations: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Raggruppa target collegati senza trasformarli in identita' certe.

    Le componenti sono costruite solo dai target dichiarati nelle
    correlazioni. Ogni componente elenca stati, prove a supporto, rischi
    di omonimia/condivisione e verifiche che confermerebbero o
    smentirebbero il collegamento.
    """

    parent: dict[str, str] = {}

    def find(node: str) -> str:
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(left: str, right: str) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[b] = a

    # Dedup prima di contare: lo stesso identificatore riemesso (formati
    # diversi, target in ordine diverso, tipo persona generico/specifico)
    # e' una prova sola con provenienza unita, non "piu' identificatori
    # forti convergenti".
    merged: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
    order: list[tuple[str, str, tuple[str, ...]]] = []
    _person_priority = {
        "amministratore societario": 0, "socio societario": 1,
        "whois owner person": 2, "persona target": 3, "nome persona": 4,
    }
    for raw in correlations:
        if not isinstance(raw, Mapping):
            continue
        target_by_key: dict[str, str] = {}
        for target in _values(raw.get("targets")):
            text = _text(target, 200)
            if text:
                target_by_key.setdefault(_target_key(text), text)
        targets = [target_by_key[key] for key in sorted(target_by_key)]
        if len(targets) < 2:
            continue
        status, note = _entity_status(raw)
        kind = _text(raw.get("type"), 120) or "identificatore"
        folded_kind = _fold(kind)
        if folded_kind in _person_priority or "nome simile" in folded_kind:
            canonical_kind = "persona"
        elif "email" in folded_kind:
            canonical_kind = "email"
        elif "telefono" in folded_kind or "phone" in folded_kind:
            canonical_kind = "telefono"
        elif "wallet" in folded_kind:
            canonical_kind = "wallet"
        else:
            canonical_kind = folded_kind
        key = (
            canonical_kind,
            _identifier_key(kind, raw.get("value")),
            tuple(sorted(target_by_key)),
        )
        provenance = {
            _text(k, 200): sorted({_text(s, 200) for s in _values(v) if _text(s, 200)})
            for k, v in _mapping(raw.get("provenance")).items()
            if _text(k, 200)
        }
        sources = sorted({_text(s, 200) for s in _values(raw.get("sources")) if _text(s, 200)})
        contradictions = _contradiction_list(raw)
        if key not in merged:
            merged[key] = {
                "type": kind,
                "value": _text(raw.get("value"), 300),
                "strength": _text(raw.get("strength"), 40) or "non dichiarata",
                "targets": targets,
                "status": status,
                "note": note,
                "identity_assertion": False,
                "provenance": provenance,
                "sources": sources,
                "contradictions": contradictions,
                "occurrences": 1,
                "reason": _text(raw.get("reason"), 400),
                "_raw": dict(raw),
            }
            order.append(key)
        else:
            item = merged[key]
            item["occurrences"] += 1
            for target, values in provenance.items():
                item["provenance"][target] = sorted(
                    set(item["provenance"].get(target, [])) | set(values)
                )
            item["sources"] = sorted(set(item["sources"]) | set(sources))
            item["contradictions"] = sorted(
                set(item["contradictions"]) | set(contradictions),
                key=_fold,
            )
            if _fold(item["strength"]) not in {"strong", "forte"} and _fold(raw.get("strength")) in {"strong", "forte"}:
                item["strength"] = _text(raw.get("strength"), 40)
                item["status"], item["note"] = _entity_status({**raw, "type": item["type"]})
            if _person_priority.get(folded_kind, 9) < _person_priority.get(_fold(item["type"]), 9):
                item["type"] = kind
                item["status"], item["note"] = _entity_status({**raw, "type": kind})
            if not item["reason"]:
                item["reason"] = _text(raw.get("reason"), 400)
        for target in targets[1:]:
            union(targets[0], target)

    clean: list[dict[str, Any]] = []
    for key in order:
        item = merged[key]
        raw = item.pop("_raw")
        # Confidenza ricalcolata sui dati uniti: provenienza completa e
        # contraddizioni di tutte le occorrenze, non della prima.
        item["confidence"] = calibrate_evidence_confidence({
            **raw,
            "type": item["type"],
            "strength": item["strength"],
            "provenance": item["provenance"],
            "sources": item["sources"],
            "contradictions": item["contradictions"],
        })
        clean.append(item)

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in clean:
        grouped[find(item["targets"][0])].append(item)

    resolved: list[dict[str, Any]] = []
    for index, items in enumerate(
        sorted(grouped.values(), key=lambda rows: (-len({t for r in rows for t in r["targets"]}), -len(rows))),
        start=1,
    ):
        targets = sorted({target for item in items for target in item["targets"]})
        statuses = Counter(item["status"] for item in items)
        strong = statuses.get("collegamento_forte_provvisorio", 0)
        homonym = statuses.get("possibile_omonimia", 0) + statuses.get("variante_nome_da_verificare", 0)
        infra = statuses.get("infrastruttura_condivisa", 0)
        if strong >= 2:
            reading = "piu' identificatori forti convergono: collegamento solido ma attribuzione ancora da provare"
        elif strong == 1:
            reading = "un identificatore forte collega i target: verificare riuso/condivisione"
        elif homonym and not infra:
            reading = "solo nomi: possibile omonimia, nessuna attribuzione"
        elif infra and not homonym:
            reading = "solo infrastruttura condivisa: nessun controllo comune provato"
        else:
            reading = "segnali deboli/misti: corroborazione indipendente necessaria"
        resolved.append({
            "id": f"E{index}",
            "targets": targets,
            "reading": reading,
            "identity_assertion": False,
            "status_counts": dict(sorted(statuses.items())),
            "links": items,
            "confirm_with": [
                "secondo identificatore specifico indipendente",
                "fonte primaria/registro ufficiale con ruolo e periodo coerenti",
            ],
            "refute_if": [
                "omonimia o variante di trascrizione",
                "identificatore condiviso/riusato (ufficio, agenzia, hosting)",
                "date, luoghi o dati societari incompatibili",
            ],
        })
    return resolved


def _severity_rank(item: Mapping[str, Any]) -> tuple[float, int]:
    points = _finite_number(item.get("points"))
    severity = {"critical": 5, "high": 4, "segnale": 3, "medium": 3, "low": 2, "info": 1}
    return (points if points is not None else 0, severity.get(_text(item.get("severity"), 30).casefold(), 0))


def build_executive_summary(data: Mapping[str, Any]) -> dict[str, Any]:
    """Una pagina logica: massimo 5 prove, 4 collegamenti, 6 eventi."""

    cover = _mapping(data.get("cover"))
    summary = _mapping(data.get("verdict_summary"))
    network = _mapping(summary.get("network_verdict"))
    targets = [t for t in _values(data.get("targets")) if isinstance(t, Mapping)]
    findings = [f for f in _values(data.get("findings")) if isinstance(f, Mapping)]
    correlations = [c for c in _values(data.get("correlations")) if isinstance(c, Mapping)]
    timeline = [e for e in _values(data.get("timeline")) if isinstance(e, Mapping)]
    coverage = [c for c in _values(data.get("coverage")) if isinstance(c, Mapping)]
    errors = [e for e in _values(data.get("errors")) if isinstance(e, Mapping)]

    # Duplicati (stesso codice/target/dettaglio con formattazione diversa)
    # non devono riempire le 5 prove chiave ne' sembrare prove distinte.
    unique_findings: dict[tuple[str, str, str], Mapping[str, Any]] = {}
    for item in findings:
        dedup_key = (
            _fold(item.get("code")),
            _target_key(item.get("target")),
            _fold(item.get("detail") or item.get("title")),
        )
        current = unique_findings.get(dedup_key)
        if current is None or _severity_rank(item) > _severity_rank(current):
            unique_findings[dedup_key] = item
    deduped_findings = list(unique_findings.values())
    duplicate_findings = len(findings) - len(deduped_findings)
    ranked_findings = sorted(deduped_findings, key=_severity_rank, reverse=True)
    # Prove chiave = segnali di rischio, non evidenze generiche di
    # fonte (SRC_*_EVIDENCE info): quelle entrano solo se non esiste
    # nessun finding di rischio, altrimenti riempivano la pagina
    # nascondendo i contributi reali al verdetto (test v48).
    risk_findings = [
        item for item in ranked_findings
        if not (
            _text(item.get("code"), 80).upper().startswith("SRC_")
            and _text(item.get("severity"), 30).casefold() in {"info", ""}
            and (_finite_number(item.get("points")) or 0) <= 0
        )
    ]
    key_pool = risk_findings or ranked_findings
    key_evidence = []
    for item in key_pool[:5]:
        key_evidence.append({
            "target": _text(item.get("target"), 200),
            "code": _text(item.get("code"), 80),
            "severity": _text(item.get("severity"), 30),
            "points": item.get("points") if _finite_number(item.get("points")) is not None else None,
            "detail": _text(item.get("detail") or item.get("title"), 320),
            "source": _text(item.get("source") or item.get("basis"), 160),
            "confidence": calibrate_evidence_confidence(item),
        })

    entities = resolve_entities(correlations)
    key_links = []
    for entity in entities[:4]:
        best = max(entity["links"], key=lambda link: link["confidence"]["score"])
        key_links.append({
            "id": entity["id"],
            "targets": entity["targets"][:6],
            "reading": entity["reading"],
            "best_link": {
                "type": best["type"], "value": best["value"],
                "status": best["status"], "confidence": best["confidence"],
            },
            "identity_assertion": False,
        })

    dated = [e for e in timeline if _text(e.get("date"), 60)]
    dated.sort(key=lambda e: (_text(e.get("date"), 60), _text(e.get("label"), 300)))
    timeline_key = []
    if dated:
        # Inizio, eventi centrali e fine: una pagina senza fingere completezza.
        indexes = sorted({0, len(dated) // 3, len(dated) // 2, (2 * len(dated)) // 3, len(dated) - 1})
        for idx in indexes:
            event = dated[idx]
            timeline_key.append({
                "date": _text(event.get("date"), 60),
                "display_date": _text(event.get("display_date") or event.get("date"), 60),
                "precision": _text(event.get("precision"), 30),
                "label": _text(event.get("label"), 240),
                "target": _text(event.get("target"), 200),
                "source": _text(event.get("source"), 160),
                "date_confidence": _text(event.get("date_confidence") or event.get("confidence"), 40),
            })

    all_links = [link for entity in entities for link in entity["links"]]
    contradiction_texts = sorted(
        {_fold(text): text for item in [*deduped_findings, *correlations]
         for text in _contradiction_list(item)}.values(),
        key=_fold,
    )
    single_family_links = sum(
        1 for link in all_links
        if link["confidence"].get("independent_source_groups", 0) <= 1
    )
    data_quality = {
        "findings_input": len(findings),
        "findings_unique": len(deduped_findings),
        "duplicate_findings_removed": duplicate_findings,
        "correlations_input": len(correlations),
        "correlation_links_unique": len(all_links),
        "duplicate_correlations_removed": max(0, len(correlations) - len(all_links)),
        "contradictions": contradiction_texts,
        "single_source_family_links": single_family_links,
        "source_families": sorted(
            {family for link in all_links
             for family in link["confidence"].get("source_families", [])}
        ),
        "note": (
            "Duplicati e alias della stessa catena di dati contano una "
            "volta; indipendenza = famiglie di provenienza distinte."
        ),
    }

    uncertainties: list[str] = []
    if contradiction_texts:
        uncertainties.append(
            f"{len(contradiction_texts)} contraddizioni dichiarate da risolvere "
            "prima di rafforzare il giudizio"
        )
    insufficient = [c for c in coverage if c.get("coverage_insufficient")]
    if insufficient:
        uncertainties.append(f"copertura insufficiente su {len(insufficient)} target")
    if errors:
        uncertainties.append(f"{len(errors)} errori di fonte: assenza di segnale non e' prova di assenza")
    unscanned = [t for t in targets if not t.get("scanned")]
    if unscanned:
        uncertainties.append(f"{len(unscanned)} target non scansionati")
    if any(e["status_counts"].get("possibile_omonimia") or e["status_counts"].get("variante_nome_da_verificare") for e in entities):
        uncertainties.append("nomi persona soggetti a omonimia: nessuna identita' attribuita")
    if not network:
        uncertainties.append("nessun verdetto di rete nei dati sorgente")

    next_checks: list[str] = []
    for item in _values(network.get("next_checks")):
        text = _text(item, 300)
        if text and text not in next_checks:
            next_checks.append(text)
    if contradiction_texts:
        next_checks.append("risolvere le contraddizioni nella fonte primaria piu' recente")
    if insufficient:
        next_checks.append("completare le fonti decisive mancanti prima di un giudizio PULITO")
    if entities:
        next_checks.append("corroborare i collegamenti con un secondo identificatore indipendente")
    if ranked_findings:
        next_checks.append("verificare le prove principali nella fonte primaria indicata")
    if not next_checks:
        next_checks.append("nessuna verifica urgente dai dati raccolti; conservare evidenze e hash")

    verdict = _text(network.get("verdict"), 60)
    score = network.get("score") if _finite_number(network.get("score")) is not None else None
    counts = _mapping(summary.get("counts"))
    if verdict:
        headline = f"{verdict}" + (f" ({score})" if score is not None else "")
    elif counts:
        headline = "; ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
    else:
        headline = "Giudizio non disponibile nei dati sorgente"

    return {
        "title": "Sintesi esecutiva (una pagina)",
        "headline": headline,
        "case_ref": _text(cover.get("case_ref"), 120),
        "generated_at": _text(cover.get("generated_at"), 80),
        "scope": {
            "targets": len(targets),
            "scanned": sum(1 for t in targets if t.get("scanned")),
            "findings": int(data.get("findings_total") or len(findings)),
            "correlations": len(correlations),
            "timeline_events": int(data.get("timeline_total") or len(timeline)),
        },
        "decision_basis": (
            [_text(r, 320) for r in _values(network.get("reasons"))[:4]]
            or [
                f"{_text(t.get('target'), 160)}: {_text(r, 260)}"
                for t in sorted(
                    targets,
                    key=lambda t: _finite_number(t.get("score")) or -1,
                    reverse=True,
                )[:2]
                for r in _values(t.get("reasons"))[:2]
            ]
        ),
        "key_evidence": key_evidence,
        "key_links": key_links,
        "entity_resolution": entities,
        "data_quality": data_quality,
        "timeline_key": timeline_key,
        "uncertainties": uncertainties[:5],
        "next_checks": next_checks[:5],
        "limits": [
            "Sintesi dai soli dati gia' raccolti: nessuna nuova verifica live.",
            "Confidenza = solidita' dell'evidenza, non probabilita' di illecito.",
            "Collegamenti e nomi non provano identita', proprieta' o controllo comune.",
        ],
        "truncation": {
            "key_evidence_shown": len(key_evidence),
            "key_evidence_total": len(deduped_findings),
            "duplicate_findings_removed": duplicate_findings,
            "key_links_shown": len(key_links),
            "key_links_total": len(entities),
            "timeline_shown": len(timeline_key),
            "timeline_total": len(dated),
        },
    }
