"""Build a network case from already collected multi-target results.

This module deliberately returns a serializable network-case payload.  PDF and
Markdown projections belong to T22; building the payload never performs I/O or
repeats a scan.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Any, Iterable, Mapping, Sequence

from ..analysis.correlation import find_correlations
from ..analysis.verdict import compute_verdict
from ..domain.cases import CaseDocument
from ..domain.findings import Finding


PERSON_KINDS = frozenset(
    {
        "Amministratore societario",
        "WHOIS owner/person",
        "Persona target",
        "Nome persona",
    }
)
CORPORATE_ROLE_KINDS = frozenset({"Amministratore societario", "WHOIS owner/person"})
SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
TYPE_LABEL_IT = {
    "domain": "Dominio",
    "email": "Email",
    "phone": "Telefono",
    "person": "Persona",
    "company_name": "Societa'/marchio",
    "username": "Username",
    "cnpj": "CNPJ",
    "piva": "P.IVA",
    "iban": "IBAN",
    "wallet_tron": "Wallet TRON",
    "wallet_blockchain": "Wallet blockchain",
    "malformed": "Malformato",
    "unknown": "Sconosciuto",
}
TYPE_LABEL_EN = {
    key: value
    for key, value in {
        "domain": "Domain",
        "email": "Email",
        "phone": "Phone",
        "person": "Person",
        "company_name": "Company/brand",
        "username": "Username",
        "cnpj": "CNPJ",
        "piva": "VAT",
        "iban": "IBAN",
        "wallet_tron": "TRON wallet",
        "wallet_blockchain": "Blockchain wallet",
        "malformed": "Malformed",
        "unknown": "Unknown",
    }.items()
}


@dataclass(frozen=True)
class NetworkEntry:
    target: str
    target_type: str
    data: Mapping[str, Any]
    case: Mapping[str, Any] | CaseDocument | None = None
    report_path: str | None = None

    def as_tuple(self) -> tuple[Any, ...]:
        return (self.target, self.target_type, self.data, self.case, self.report_path)


def _mapping(value: Any) -> Mapping[str, Any]:
    if isinstance(value, CaseDocument):
        return value.to_dict()
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple, set)) else []


def _looks_unreachable(data: Mapping[str, Any]) -> str:
    ip_error = str(_mapping(data.get("ip_info")).get("error") or "")
    http = _mapping(data.get("http_fingerprint"))
    http_error = str(http.get("https_error") or http.get("http_error") or "")
    if http.get("status_code") or _mapping(data.get("web_fingerprint")).get(
        "status_code"
    ):
        return ""
    for error in (ip_error, http_error):
        lower = error.lower()
        if (
            "resolve" in lower
            or "name or service not known" in lower
            or "errno -2" in lower
        ):
            return "DNS"
        if error and (
            "connection" in lower or "timed out" in lower or "timeout" in lower
        ):
            return "connessione"
    return ""


# Chiavi di metadati che da sole non provano che una fonte abbia restituito
# dati utili (stato, errori, query, note). Tutto il resto conta come evidenza.
_META_KEYS = frozenset(
    {
        "status",
        "error",
        "errors",
        "https_error",
        "http_error",
        "reason",
        "skipped",
        "query",
        "_note",
        "_source",
        "source",
        "source_url",
        "updated_at",
        "updated_at_utc",
        "sha256",
        "record_count",
        "target",
        "scanned_at",
        "schema_version",
        "target_raw",
        "target_normalized",
        "type",
        "class",
    }
)

# Alcune fonti non salvano i dati sotto il proprio nome: il registro CNPJ è in
# ``company_registry`` (e in ``raw_sources.brasilapi_cnpj``), lo screening
# sanzioni sotto ``sanctions_screening``.
_SOURCE_DATA_PATHS = {
    "brasilapi_cnpj": ("company_registry", "raw_sources.brasilapi_cnpj"),
    "sanctions_screening": ("sanctions_screening", "raw_sources.sanctions_screening"),
}


def _source_data(data: Mapping[str, Any], source: str) -> Any:
    """Dato grezzo di una fonte, seguendo gli alias noti (None se assente)."""

    for path in _SOURCE_DATA_PATHS.get(source, (source,)):
        current: Any = data
        for part in path.split("."):
            if isinstance(current, Mapping):
                current = current.get(part)
            else:
                current = None
                break
        if current is not None:
            return current
    return None


def _has_content(value: Any) -> bool:
    """True se il valore contiene dati reali (non solo metadati/stato).

    Usato per derivare lo stato di una fonte dalla presenza effettiva dei
    dati, invece di fidarsi di flag che possono essere sbagliati (es. WHOIS
    presente ma segnato "nessun risultato").
    """

    if value is None or value is False:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, set)):
        return any(_has_content(item) for item in value)
    if isinstance(value, Mapping):
        return any(
            key not in _META_KEYS and _has_content(item)
            for key, item in value.items()
        )
    return True


def _source_outcomes(data: Mapping[str, Any]) -> list[dict[str, str]]:
    """One row per consulted source: found / not_found / error / skipped.

    Lo stato è derivato dalla presenza effettiva dei dati (``_has_content``),
    non da un flag: una fonte "ok" con dati è "found", una fonte in errore
    che ha comunque restituito dati è "found" con dettaglio "dati parziali".
    An error or a skipped source is never reported as "not found"."""

    rows: list[dict[str, str]] = []
    for source, status in _mapping(data.get("source_status")).items():
        st = _mapping(status)
        state = str(st.get("status", ""))
        payload = _source_data(data, str(source))
        if state == "ok":
            outcome = "found" if _has_content(payload) else "not_found"
            detail = ""
        elif state == "skipped":
            outcome, detail = "skipped", str(st.get("reason") or "")
        elif state == "error":
            if _has_content(payload):
                outcome, detail = "found", str(st.get("error") or "")
            else:
                outcome, detail = "error", str(st.get("error") or "")
        else:
            outcome, detail = state or "unknown", str(st.get("error") or st.get("reason") or "")
        rows.append({"source": str(source), "outcome": outcome, "detail": detail})
    return rows


def _outcome_summary(rows: list[dict[str, str]], lang: str) -> str:
    n = {k: sum(1 for r in rows if r["outcome"] == k) for k in ("found", "not_found", "error", "skipped")}
    if not rows:
        return "no sources recorded" if lang == "en" else "nessuna fonte registrata"
    if lang == "en":
        noun = "source" if len(rows) == 1 else "sources"
        return f"{len(rows)} {noun}: {n['found']} with data, {n['not_found']} no result, {n['error']} error, {n['skipped']} not run"
    noun = "fonte" if len(rows) == 1 else "fonti"
    return f"{len(rows)} {noun}: {n['found']} con dati, {n['not_found']} nessun risultato, {n['error']} errore, {n['skipped']} non eseguite"


def _top_findings(case: Mapping[str, Any], max_n: int = 4) -> list[Finding]:
    findings: list[Finding] = []
    for item in _values(case.get("findings")):
        try:
            findings.append(
                item if isinstance(item, Finding) else Finding.from_dict(_mapping(item))
            )
        except (KeyError, TypeError, ValueError):
            continue
    findings.sort(key=lambda item: -SEVERITY_ORDER.get(item.severity, 0))
    return findings[:max_n]


def _classification_reasons(
    case: Mapping[str, Any], max_n: int = 4
) -> list[tuple[str, str, str, str]]:
    return [
        (item.severity, item.title, item.detail, item.basis)
        for item in _top_findings(case, max_n)
    ]


def _admins_from_company_data(data: Mapping[str, Any]) -> list[str]:
    names: list[str] = []
    sections = [_mapping(data.get("company_registry"))]
    discovered = _mapping(data.get("discovered_company_analysis"))
    sections.extend(
        _mapping(_mapping(info).get("registry"))
        for info in _mapping(discovered.get("cnpj")).values()
    )
    for section in sections:
        for socio in _values(section.get("socios")):
            item = _mapping(socio)
            name = item.get("nome") or item.get("name")
            role = str(item.get("qualificacao") or item.get("role") or "").lower()
            if name and any(
                word in role
                for word in (
                    "administrador",
                    "presidente",
                    "diretor",
                    "director",
                    "manager",
                )
            ):
                normalized = str(name).upper()
                if normalized not in names:
                    names.append(normalized)
    return names


def _all_socios(data: Mapping[str, Any]) -> list[str]:
    """Tutti i soci/amministratori (nome + ruolo) da tutti i registri.

    A differenza di ``_admins_from_company_data`` (solo ruoli dirigenziali),
    qui non si filtra per ruolo: le schede devono mostrare tutti i soci.
    """

    partners: list[str] = []
    seen: set[str] = set()
    sections = [_mapping(data.get("company_registry"))]
    discovered = _mapping(data.get("discovered_company_analysis"))
    sections.extend(
        _mapping(_mapping(info).get("registry"))
        for info in _mapping(discovered.get("cnpj")).values()
    )
    for section in sections:
        for socio in _values(section.get("socios")):
            item = _mapping(socio)
            name = item.get("nome") or item.get("name")
            if not name:
                continue
            role = str(item.get("qualificacao") or item.get("role") or "").strip()
            label = str(name).upper()
            if role:
                label += f" ({role})"
            if label not in seen:
                seen.add(label)
                partners.append(label)
    return partners


_ISP_DISPLAY = {
    "wix com inc": "Wix.com Inc.",
    "wix.com inc": "Wix.com Inc.",
}


def _display_isp(value: Any) -> Any:
    """Normalizza la grafia di ISP noti (es. "wix com inc" -> "Wix.com Inc.")."""

    if not value:
        return value
    return _ISP_DISPLAY.get(str(value).strip().lower(), value)


IDENTITY_LABEL_IT = {
    "email": "Indirizzo email (target)",
    "phone": "Numero di telefono (target)",
    "person": "Nominativo (ricerca pubblica, evidenza debole)",
    "company_name": "Nome societa'/marchio (ricerca pubblica, omonimia possibile)",
    "username": "Username (target)",
    "cnpj": "CNPJ (target)",
    "piva": "Partita IVA (target)",
    "iban": "IBAN (target)",
    "wallet_tron": "Wallet TRON (target)",
    "wallet_blockchain": "Wallet EVM (target)",
}
IDENTITY_LABEL_EN = {
    "email": "Email address (target)",
    "phone": "Phone number (target)",
    "person": "Name (public search, weak evidence)",
    "company_name": "Company/brand name (public search, homonymy possible)",
    "username": "Username (target)",
    "cnpj": "CNPJ (target)",
    "piva": "VAT number (target)",
    "iban": "IBAN (target)",
    "wallet_tron": "TRON wallet (target)",
    "wallet_blockchain": "EVM wallet (target)",
}

PERSON_IDENTITY_CAVEAT_IT = (
    "Ricerca su fonti pubbliche: un nominativo identico non dimostra la stessa "
    "persona fisica (possibile omonimia). Nessuna profilazione, nessuna inferenza "
    "oltre i dati raccolti."
)
PERSON_IDENTITY_CAVEAT_EN = (
    "Public-source search only: an identical name does not prove the same physical "
    "person (possible homonymy). No profiling, no inference beyond the collected data."
)


def _target_identity(entry: NetworkEntry, lang: str) -> dict[str, Any] | None:
    """Identità del target per i tipi non-dominio, con fonti, limiti e incertezza.

    I domini sono già descritti da ``_target_overview`` (WHOIS, IP, contenuti);
    per gli altri tipi l'identificatore stesso è il dato, e va mostrato con il
    suo limite: per le persone l'evidenza è debole, per i wallet va riportato
    l'esito del controllo OFAC quando eseguito.
    """

    if entry.target_type == "domain":
        return None
    labels = IDENTITY_LABEL_EN if lang == "en" else IDENTITY_LABEL_IT
    identity: dict[str, Any] = {
        "label": labels.get(entry.target_type, entry.target_type),
        "value": entry.target,
    }
    if entry.target_type == "person":
        identity["caveat"] = (
            PERSON_IDENTITY_CAVEAT_EN if lang == "en" else PERSON_IDENTITY_CAVEAT_IT
        )
    if entry.target_type in {"wallet_tron", "wallet_blockchain"}:
        matches = _values(entry.data.get("ofac_matches"))
        identity["ofac_matches"] = [str(item) for item in matches]
        identity["ofac_checked"] = "ofac" in _mapping(entry.data.get("source_status"))
    if entry.target_type in {"cnpj", "piva"}:
        registry = _mapping(entry.data.get("company_registry"))
        name = registry.get("name") or registry.get("razao_social")
        if name:
            identity["registered_name"] = str(name)
        status = registry.get("situacao_cadastral") or registry.get("status")
        if status:
            identity["status"] = str(status)
    return identity


def _target_overview(data: Mapping[str, Any]) -> dict[str, Any]:
    http = _mapping(data.get("http_fingerprint")) or _mapping(
        data.get("web_fingerprint")
    )
    additional = _mapping(data.get("additional_pages"))
    discovered = _mapping(data.get("discovered_company_analysis"))
    company: list[str] = []
    for number, info in _mapping(discovered.get("cnpj")).items():
        registry = _mapping(_mapping(info).get("registry"))
        if registry.get("razao_social") or registry.get("situacao_cadastral"):
            company.append(
                f"{registry.get('razao_social', '')} - CNPJ {number} - {registry.get('situacao_cadastral', '')}".strip(
                    " -"
                )
            )
    registry = _mapping(data.get("company_registry"))
    if registry.get("name") or registry.get("razao_social"):
        company.append(str(registry.get("name") or registry.get("razao_social")))
    ip_info = _mapping(data.get("ip_info"))
    emails = sorted(
        set(
            str(value)
            for section in (http, additional)
            for value in _values(section.get("emails_found"))
        )
    )
    phones = sorted(
        set(
            str(value)
            for section in (http, additional)
            for value in _values(section.get("phones_found"))
        )
    )
    crypto: dict[str, list[str]] = {}
    for section in (http, additional):
        for chain, values in _mapping(section.get("crypto_addresses_found")).items():
            crypto.setdefault(str(chain), [])
            crypto[str(chain)].extend(
                str(value)
                for value in _values(values)
                if str(value) not in crypto[str(chain)]
            )
    return {
        "company": company,
        "admins": _admins_from_company_data(data),
        "partners": _all_socios(data),
        "ip": ip_info.get("resolved_ip"),
        "loc": ", ".join(
            str(value)
            for value in (ip_info.get("city"), ip_info.get("country"))
            if value
        ),
        "isp": _display_isp(ip_info.get("isp") or ip_info.get("org")),
        "subdomains": _values(_mapping(data.get("subdomains")).get("subdomains")),
        "emails": emails,
        "phones": phones,
        "crypto": crypto,
        "whois_summary": _whois_summary(str(_mapping(data.get("whois")).get("raw") or "")),
    }


_WHOIS_KEYS = (
    "domain", "owner", "registrant", "person", "registrar", "provider",
    "created", "creation date", "expires", "registry expiry date", "nserver",
)  # fmt: skip


def _whois_summary(raw: str) -> str:
    """Campi utili del WHOIS (la prima riga e' quasi sempre solo '[Querying ...]')."""
    picked: list[str] = []
    for line in raw.splitlines():
        text = line.strip()
        if not text or text[0] in "[%#>":
            continue
        key, _, value = text.partition(":")
        if value.strip() and key.strip().lower() in _WHOIS_KEYS:
            item = f"{key.strip().lower()}: {value.strip()}"
            if item not in picked:
                picked.append(item)
    return " | ".join(picked[:6])


def _entry_values(
    entries: Iterable[NetworkEntry | Sequence[Any]],
) -> list[NetworkEntry]:
    normalized: list[NetworkEntry] = []
    for entry in entries:
        if isinstance(entry, NetworkEntry):
            normalized.append(entry)
            continue
        if len(entry) < 4:
            raise ValueError(
                "un network entry richiede almeno target, tipo, dati e caso"
            )
        normalized.append(
            NetworkEntry(
                str(entry[0]),
                str(entry[1]),
                _mapping(entry[2]),
                entry[3],
                entry[4] if len(entry) > 4 else None,
            )
        )
    return normalized


def _provenance_key(value: Any) -> str:
    """Chiave di confronto per collegare un arco di provenienza a un nodo.

    I valori scoperti in cascata possono differire dal target scansionato
    solo per maiuscole/spazi, prefisso www./@ o formattazione CNPJ:
    il confronto li tollera, l'output usa sempre il nome del nodo.
    """

    text = re.sub(r"\s+", " ", str(value or "")).strip()
    digits = re.sub(r"\D", "", text)
    if len(digits) >= 11 and re.fullmatch(r"[\d.\-/ ]+", text):
        return digits
    text = text.casefold().rstrip(".").lstrip("@")
    if text.startswith("www."):
        text = text[4:]
    return text


def provenance_edges_for_targets(
    edges: Iterable[Mapping[str, Any]] | None,
    target_names: Iterable[str],
) -> list[dict[str, str]]:
    """Normalizza archi di provenienza pivot sui soli nodi scansionati.

    Accetta le due forme in uso: ``entities_discovered`` del pivot
    (``from_target``/``value``) e ``from``/``to``, con ``source`` e
    ``reason``. Archi verso/da nodi non scansionati, auto-archi e
    duplicati esatti vengono scartati: nella mappa un nodo scoperto in
    cascata (societa', username...) non deve risultare isolato se la
    sua provenienza e' nota, ma non si inventano nodi mai scansionati.
    La provenienza dice solo "scoperto dai dati di X", non e' una
    correlazione ne' prova di collegamento.
    """

    names = [str(name) for name in target_names]
    exact = {name: name for name in names}
    by_key: dict[str, str | None] = {}
    for name in names:
        key = _provenance_key(name)
        # Chiave ambigua (due nodi indistinguibili normalizzati): solo
        # il confronto esatto puo' risolvere, niente attribuzioni a caso.
        by_key[key] = name if key not in by_key else None

    def resolve(value: Any) -> str | None:
        text = str(value or "").strip()
        if not text:
            return None
        return exact.get(text) or by_key.get(_provenance_key(text))

    normalized: list[dict[str, str]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for edge in edges or []:
        if not isinstance(edge, Mapping):
            continue
        source_node = resolve(edge.get("from_target") or edge.get("from"))
        target_node = resolve(
            edge.get("to") or edge.get("value") or edge.get("to_target")
        )
        if not source_node or not target_node or source_node == target_node:
            continue
        item = {
            "from": source_node,
            "to": target_node,
            "source": str(edge.get("source") or "").strip(),
            "reason": str(edge.get("reason") or "").strip(),
        }
        marker = (item["from"], item["to"], item["source"], item["reason"])
        if marker in seen:
            continue
        seen.add(marker)
        normalized.append(item)
    return normalized


def build_network_case(
    entries: Iterable[NetworkEntry | Sequence[Any]],
    correlations: Iterable[Mapping[str, Any]],
    *,
    analyst: str = "",
    case_ref: str = "",
    lang: str = "it",
    generated: str | None = None,
    provenance_edges: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the stable network-case payload while preserving entry order."""

    normalized_entries = _entry_values(entries)
    labels = TYPE_LABEL_EN if lang == "en" else TYPE_LABEL_IT
    targets: list[dict[str, Any]] = []
    for entry in normalized_entries:
        data = entry.data
        case = _mapping(entry.case)
        unreachable = _looks_unreachable(data)
        if unreachable and entry.target_type == "domain":
            level: str | None = None
            note = (
                f"NOT VERIFIED - site unreachable during the scan ({unreachable})"
                if lang == "en"
                else f"NON VERIFICATO - sito irraggiungibile durante la scansione ({unreachable}): riprovare, non e' un giudizio di basso rischio"
            )
        elif case:
            level = str(_mapping(case.get("assessment")).get("level", "n/d"))
            entity = _mapping(case.get("entity"))
            query = _mapping(entity.get("query"))
            note = str(entity.get("name") or query.get("vat") or "")
            # Un CNPJ nudo (14 cifre) non dice nulla: mostralo formattato.
            if not entity.get("name") and re.fullmatch(r"\d{14}", note):
                note = (
                    f"CNPJ {note[:2]}.{note[2:5]}.{note[5:8]}/"
                    f"{note[8:12]}-{note[12:]}"
                )
        else:
            level, note = None, ""
        outcomes = _source_outcomes(data)
        # Verdetto del singolo target: ricalcolato sempre dai dati che
        # si stanno mostrando. compute_verdict e' deterministico sul
        # report e il verdetto salvato puo' precedere l'arrivo dei
        # finding di sito (persistiti dopo la scansione): riusarlo
        # mostrerebbe un giudizio senza di loro. Ricalcolare qui
        # garantisce che il PDF di rete sia coerente con i dati.
        verdict = compute_verdict(data)
        ai_block = _mapping(data.get("gemini_analysis"))
        ai_provenance = None
        if ai_block.get("analysis"):
            ai_provenance = {
                "provider": str(ai_block.get("provider") or "sconosciuto"),
                "model": str(ai_block.get("model_used") or ""),
            }
        ai_insights = _mapping(data.get("ai_insights"))
        ai_insights_text = ""
        if ai_insights:
            from ..analysis.ai_insights import render_ai_section

            ai_insights_text = render_ai_section(ai_insights)[:3000]
        targets.append(
            {
                "target": entry.target,
                "type": entry.target_type,
                "type_label": labels.get(entry.target_type, entry.target_type),
                "level": level,
                "verdict": verdict,
                "note": note,
                "report_path": entry.report_path,
                "ai_provenance": ai_provenance,
                "ai_insights_text": ai_insights_text,
                "reasons": _classification_reasons(case),
                # i finding di sito/indirizzi hanno solo codice+parametri: il testo
                # leggibile lo risolve la presentazione (render_finding)
                "reason_findings": [f.to_dict() for f in _top_findings(case)],
                "overview": _target_overview(data),
                "identity": _target_identity(entry, lang),
                "ofac_matches": _values(data.get("ofac_matches")),
                "source_status": dict(_mapping(data.get("source_status"))),
                "errors": _values(data.get("errors")),
                "sources_consulted": outcomes,
                "outcome_summary": _outcome_summary(outcomes, lang),
                "malformed": entry.target_type == "malformed",
            }
        )

    shared: list[dict[str, Any]] = []
    for correlation in correlations:
        item = {
            "kind": str(correlation.get("type", correlation.get("kind", ""))),
            "value": str(correlation.get("value", "")),
            "strength": str(correlation.get("strength", "weak")),
            "targets": sorted(
                str(target) for target in _values(correlation.get("targets"))
            ),
        }
        for key in ("roles", "sources", "metadata"):
            if correlation.get(key):
                item[key] = correlation[key]
        shared.append(item)

    subjects: dict[str, dict[str, Any]] = {}
    caveat = (
        "Un nominativo identico non dimostra la stessa persona fisica: possibile omonimia o dato pubblico non aggiornato."
        if lang != "en"
        else "An identical name does not prove the same physical person; possible homonymy or stale public data."
    )
    meta_caveat = (
        "Una correlazione basata solo sul nome è debole e richiede evidenze indipendenti."
        if lang != "en"
        else "A name-only correlation is weak and requires independent evidence."
    )
    for item in shared:
        if item["kind"] not in PERSON_KINDS:
            continue
        subject = subjects.setdefault(
            str(item["value"]),
            {
                "name": str(item["value"]),
                "roles": [],
                "all_targets": set(),
                "caveat": caveat,
            },
        )
        subject["roles"].append(
            {
                "kind": item["kind"],
                "targets": item["targets"],
                "strength": item["strength"],
            }
        )
        subject["all_targets"].update(item["targets"])
    for subject in subjects.values():
        subject["all_targets"] = sorted(subject["all_targets"])
        # corporate roles (administrator / WHOIS owner) before name-only matches
        subject["roles"].sort(key=lambda role: role["kind"] not in CORPORATE_ROLE_KINDS)

    # Discrepanze di ortografia tra il nome del target e il nome registrato
    # (es. "Ana Sintetica" nel target, "ANA SYNTHETICA" nel registro): nomi simili ma
    # non identici, da segnalare invece di trattarli come due persone diverse
    # o come lo stesso nominativo senza avvertire.
    spelling_notes: list[dict[str, str]] = []
    person_targets = {
        entry.target
        for entry in normalized_entries
        if entry.target_type == "person"
    }
    for subject_name in subjects:
        normalized_subject = re.sub(r"\s+", " ", subject_name.strip()).upper()
        for target_name in sorted(person_targets):
            normalized_target = re.sub(r"\s+", " ", target_name.strip()).upper()
            if normalized_target == normalized_subject:
                continue
            if (
                difflib.SequenceMatcher(
                    None, normalized_target, normalized_subject
                ).ratio()
                >= 0.8
            ):
                spelling_notes.append(
                    {"target": target_name, "registry": subject_name}
                )

    return {
        "meta": {
            "analyst": analyst,
            "case_ref": case_ref,
            "lang": lang,
            "generated": generated or datetime.now(timezone.utc).isoformat(),
            "homonymy_caveat": meta_caveat,
            "tool_version": "1.0",
        },
        "targets": targets,
        "shared": shared,
        "subjects": list(subjects.values()),
        "spelling_notes": spelling_notes,
        # Provenienza cascata (distinta dalle correlazioni "shared"):
        # solo archi tra nodi effettivamente scansionati.
        "provenance_edges": provenance_edges_for_targets(
            provenance_edges, [entry.target for entry in normalized_entries]
        ),
    }


def run_network_scan(
    entries: Iterable[NetworkEntry | Sequence[Any]],
    *,
    min_shared: int = 2,
    analyst: str = "",
    case_ref: str = "",
    lang: str = "it",
    generated: str | None = None,
    provenance_edges: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Correlate supplied results and build the network case without I/O."""

    normalized_entries = _entry_values(entries)
    reports = {entry.target: dict(entry.data) for entry in normalized_entries}
    correlations = find_correlations(reports, min_shared=min_shared)
    return build_network_case(
        normalized_entries,
        correlations,
        analyst=analyst,
        case_ref=case_ref,
        lang=lang,
        generated=generated,
        provenance_edges=provenance_edges,
    )


__all__ = [
    "NetworkEntry",
    "build_network_case",
    "provenance_edges_for_targets",
    "run_network_scan",
]
