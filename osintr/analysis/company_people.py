"""Persone e soggetti collegati a una societa', normalizzati con prudenza.

Le fonti societarie espongono schemi diversi (QSA brasiliano, manager,
officer/director, linked_people gia' estratti). Questo modulo produce
una vista unica e confrontabile nel tempo senza attribuire identita':
stesso nome non prova stessa persona fisica, un soggetto presente in
una scheda registro non e' dichiarato "attuale" oltre la data/fonte
della scheda, e un soggetto scomparso da una scansione successiva non
e' automaticamente cessato (puo' essere copertura diversa).

Solo identificatori societari pubblici (CNPJ di socio persona
giuridica) vengono conservati. Identificativi personali mascherati o
completi non entrano nella vista normalizzata.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import date, datetime
from typing import Any, Mapping

__all__ = [
    "classify_company_role",
    "company_people_from_registry",
    "company_people_from_report",
    "company_snapshot_from_report",
    "company_people_summary",
]

_ADMIN_WORDS = (
    "administrador", "amministratore", "administrator", "diretor",
    "director", "direttore", "presidente", "president", "gerente",
    "manager", "conselheiro", "consigliere", "board member",
    "liquidante", "liquidator", "titular", "owner", "officer",
)
_PARTNER_WORDS = (
    "socio", "partner", "acionista", "shareholder", "quotista",
    "associado", "member",
)
_REPRESENTATIVE_WORDS = (
    "representante legal", "rappresentante legale",
    "legal representative", "representative", "procurador",
    "procuratore",
)
_FORMER_WORDS = (
    "former", "ex-", "ex ", "cessato", "cessata", "resigned",
    "dimesso", "dimessa", "retired", "historical", "storico",
    "storica", "past officer",
)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value] if value not in (None, "") else []


def _fold(value: Any) -> str:
    text = unicodedata.normalize("NFKD", str(value or "").casefold())
    text = "".join(char for char in text if not unicodedata.combining(char))
    return re.sub(r"\s+", " ", text).strip()


def _text(value: Any, limit: int = 240) -> str:
    if value in (None, "") or isinstance(value, (Mapping, list, tuple, set)):
        return ""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _date(value: Any) -> str | None:
    """Data ISO giorno valida, altrimenti None (mai inventata)."""
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = _text(value, 40)
    if not text:
        return None
    candidate = text[:10]
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%Y/%m/%d"):
        try:
            parsed = datetime.strptime(candidate, fmt).date()
        except ValueError:
            continue
        if 1900 <= parsed.year <= 2100:
            return parsed.isoformat()
        return None
    return None


def classify_company_role(role: Any) -> str:
    """Categoria ruolo deterministica da testo libero multilingue."""
    folded = _fold(role)
    if not folded:
        return "collegato"
    is_admin = any(word in folded for word in _ADMIN_WORDS)
    is_partner = any(word in folded for word in _PARTNER_WORDS)
    is_representative = any(
        word in folded for word in _REPRESENTATIVE_WORDS
    )
    if is_admin and is_partner:
        return "socio_amministratore"
    if is_admin:
        return "amministratore"
    if is_representative:
        return "rappresentante_legale"
    if is_partner:
        return "socio"
    return "collegato"


def _role_label(category: str, former: bool) -> str:
    labels = {
        "socio_amministratore": "socio-amministratore",
        "amministratore": "amministratore/dirigente",
        "rappresentante_legale": "rappresentante legale",
        "socio": "socio",
        "collegato": "soggetto collegato",
    }
    label = labels.get(category, "soggetto collegato")
    return f"ex {label}" if former else label


def _company_id(item: Mapping[str, Any]) -> str | None:
    for key in ("cnpj", "cnpj_socio", "cnpj_cpf_do_socio", "company_id"):
        digits = re.sub(r"\D", "", str(item.get(key) or ""))
        if len(digits) == 14:
            return digits
    return None


def _subject_type(item: Mapping[str, Any], company_id: str | None) -> str:
    raw = _text(
        item.get("identificador_socio")
        or item.get("identificador_de_socio")
        or item.get("subject_type")
        or item.get("tipo_soggetto")
    )
    folded = _fold(raw)
    if company_id or raw == "1" or any(
        word in folded
        for word in ("juridica", "legal entity", "company", "societa")
    ):
        return "persona_giuridica"
    if raw in {"2", "3"} or any(
        word in folded for word in ("fisica", "natural person", "person")
    ):
        return "persona_fisica"
    return "non_dichiarato"


def _entry(
    item: Any,
    *,
    source: str,
    company_name: str = "",
    company_identifier: str = "",
    default_role: str = "",
) -> dict[str, Any] | None:
    if isinstance(item, Mapping):
        name = _text(
            item.get("nome") or item.get("nome_socio") or item.get("name")
            or item.get("nome_representante_legal")
            or item.get("representative_name")
        )
        role_raw = _text(
            item.get("qualificacao") or item.get("qualificacao_socio")
            or item.get("role") or item.get("relation")
            or item.get("qualificacao_representante_legal")
            or default_role
        )
        joined = _date(
            item.get("data_entrada") or item.get("data_entrada_sociedade")
            or item.get("appointed_on") or item.get("appointed")
            or item.get("joined_on") or item.get("start_date")
            or item.get("data_inicio") or item.get("valid_from")
        )
        left = _date(
            item.get("data_saida") or item.get("data_saida_sociedade")
            or item.get("resigned_on") or item.get("resigned")
            or item.get("left_on") or item.get("end_date")
            or item.get("data_fim") or item.get("valid_until")
            or item.get("cessation_date")
        )
        company_id = _company_id(item)
        subject_type = _subject_type(item, company_id)
        status_raw = _fold(
            item.get("status") or item.get("stato") or item.get("situacao")
        )
        historical = bool(
            item.get("historical") or item.get("storico")
            or item.get("is_former") or item.get("former")
        )
    else:
        name = _text(item)
        role_raw = _text(default_role)
        joined = left = None
        company_id = None
        subject_type = "non_dichiarato"
        status_raw = ""
        historical = False
    if not name or not any(char.isalpha() for char in name):
        return None
    former = bool(
        left or historical
        or any(word in _fold(role_raw) for word in _FORMER_WORDS)
        or any(word in status_raw for word in _FORMER_WORDS)
    )
    category = classify_company_role(role_raw)
    warnings: list[str] = []
    if joined and left and left < joined:
        warnings.append(
            "data di uscita anteriore all'ingresso: verificare la fonte"
        )
    return {
        "name": name,
        "name_normalized": _fold(name),
        "role_raw": role_raw,
        "role_category": category,
        "role_label": _role_label(category, former),
        "status": "cessato_dichiarato" if former else "presente_nel_registro",
        "former": former,
        "subject_type": subject_type,
        "company_id": company_id,
        "joined_on": joined,
        "left_on": left,
        "company_name": _text(company_name),
        "company_identifier": _text(company_identifier),
        "sources": [source],
        "identity_assertion": False,
        "warnings": warnings,
    }


def _dedupe(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    order: list[tuple[Any, ...]] = []
    for entry in entries:
        core = (
            entry["name_normalized"],
            entry["role_category"],
            entry["status"],
            entry.get("company_id") or "",
            entry.get("joined_on") or "",
            entry.get("left_on") or "",
        )
        company_key = _fold(entry.get("company_identifier"))
        key = None
        for existing_key in order:
            if existing_key[:6] != core:
                continue
            if not company_key or not existing_key[6] or existing_key[6] == company_key:
                key = existing_key
                break
        if key is None:
            key = (*core, company_key)
        if key not in merged:
            merged[key] = dict(entry)
            merged[key]["sources"] = list(entry["sources"])
            merged[key]["warnings"] = list(entry["warnings"])
            order.append(key)
            continue
        current = merged[key]
        current["sources"] = sorted(
            set(current["sources"]) | set(entry["sources"])
        )
        current["warnings"] = sorted(
            set(current["warnings"]) | set(entry["warnings"])
        )
        if not current.get("role_raw") and entry.get("role_raw"):
            current["role_raw"] = entry["role_raw"]
        if current.get("subject_type") == "non_dichiarato":
            current["subject_type"] = entry["subject_type"]
        for field_name in ("company_name", "company_identifier"):
            if not current.get(field_name) and entry.get(field_name):
                current[field_name] = entry[field_name]
    result = [merged[key] for key in order]
    counts: dict[str, int] = {}
    for entry in result:
        counts[entry["name_normalized"]] = (
            counts.get(entry["name_normalized"], 0) + 1
        )
    for entry in result:
        entry["same_name_entries"] = counts[entry["name_normalized"]]
        entry["ambiguity"] = (
            "stesso nominativo in piu' voci/ruoli: possibile omonimia "
            "o piu' cariche, identita' non attribuita"
            if counts[entry["name_normalized"]] > 1 else None
        )
    rank = {
        "socio_amministratore": 0, "amministratore": 0,
        "rappresentante_legale": 1, "socio": 2, "collegato": 3,
    }
    result.sort(
        key=lambda e: (
            e["former"], rank.get(e["role_category"], 3),
            e["name_normalized"], e.get("joined_on") or "",
        )
    )
    return result


def company_people_from_registry(
    registry: Mapping[str, Any], *, source: str = "registro societario"
) -> list[dict[str, Any]]:
    """Vista normalizzata da una scheda registro (anche schema grezzo)."""
    if not isinstance(registry, Mapping) or registry.get("found") is False:
        return []
    company_name = _text(
        registry.get("razao_social") or registry.get("name")
        or registry.get("denominacao") or registry.get("company_name")
    )
    company_identifier = _text(
        registry.get("cnpj") or registry.get("nif") or registry.get("nipc")
        or registry.get("vat") or registry.get("piva")
        or _mapping(registry.get("identificativo")).get("valore")
    )
    entries: list[dict[str, Any]] = []
    fields = (
        ("company_people", ""),
        ("socios", "socio"), ("sócios", "socio"), ("qsa", "socio"),
        ("managers", "manager"), ("administrators", "amministratore"),
        ("gerentes", "gerente"), ("partners", "partner"),
        ("directors", "director"), ("officers", "officer"),
        ("representatives", "rappresentante legale"),
    )
    seen_fields: set[str] = set()
    for field_name, default_role in fields:
        if field_name in seen_fields:
            continue
        seen_fields.add(field_name)
        for item in _values(registry.get(field_name)):
            entry = _entry(
                item, source=source, company_name=company_name,
                company_identifier=company_identifier,
                default_role=default_role,
            )
            if entry:
                entries.append(entry)
            # Rappresentante legale annidato nella riga socio (QSA):
            # soggetto distinto, non un alias del socio.
            if isinstance(item, Mapping):
                rep_name = _text(
                    item.get("nome_representante_legal")
                    or item.get("representative_name")
                )
                if rep_name and _fold(rep_name) != _fold(
                    item.get("nome") or item.get("nome_socio")
                    or item.get("name")
                ):
                    rep = _entry(
                        {
                            "name": rep_name,
                            "role": item.get(
                                "qualificacao_representante_legal"
                            ) or "representante legal",
                        },
                        source=source, company_name=company_name,
                        company_identifier=company_identifier,
                    )
                    if rep:
                        entries.append(rep)
    return _dedupe(entries)


def company_people_from_report(
    report: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """Tutti i soggetti societari strutturati presenti in un report."""
    if not isinstance(report, Mapping):
        return []
    entries: list[dict[str, Any]] = []
    for item in _values(report.get("company_people")):
        entry = _entry(item, source="company_people")
        if entry:
            # Conserva metadati gia' normalizzati se presenti.
            if isinstance(item, Mapping):
                for key in ("company_name", "company_identifier"):
                    if item.get(key) and not entry.get(key):
                        entry[key] = _text(item[key])
                if item.get("sources"):
                    entry["sources"] = [
                        _text(v) for v in _values(item["sources"]) if _text(v)
                    ] or entry["sources"]
            entries.append(entry)
    for section_name in ("company_registry", "portugal_registry"):
        entries.extend(
            company_people_from_registry(
                _mapping(report.get(section_name)), source=section_name
            )
        )
    discovered = _mapping(report.get("discovered_company_analysis"))
    for kind in ("cnpj", "piva"):
        for info in _mapping(discovered.get(kind)).values():
            entries.extend(
                company_people_from_registry(
                    _mapping(_mapping(info).get("registry")),
                    source="discovered_company_analysis",
                )
            )
    for item in _values(report.get("linked_people")):
        entry = _entry(item, source="linked_people")
        if entry:
            entries.append(entry)
    return _dedupe(entries)


def company_people_summary(
    people: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "totale": len(people),
        "presenti_nel_registro": sum(
            1 for p in people if not p.get("former")
        ),
        "cessati_dichiarati": sum(1 for p in people if p.get("former")),
        "amministratori": sum(
            1 for p in people
            if p.get("role_category")
            in {"amministratore", "socio_amministratore"}
        ),
        "soci": sum(
            1 for p in people
            if p.get("role_category") in {"socio", "socio_amministratore"}
        ),
        "persone_giuridiche": sum(
            1 for p in people
            if p.get("subject_type") == "persona_giuridica"
        ),
        "nominativi_ambigui": len({
            p["name_normalized"] for p in people
            if p.get("same_name_entries", 1) > 1
        }),
        "identity_assertion": False,
        "nota": (
            "presente nel registro alla data/fonte della scheda; "
            "stesso nominativo non prova stessa persona fisica"
        ),
    }


def _registry_sections(report: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    sections: list[Mapping[str, Any]] = []
    for name in ("company_registry", "portugal_registry"):
        section = _mapping(report.get(name))
        if section and section.get("found") is not False:
            sections.append(section)
    discovered = _mapping(report.get("discovered_company_analysis"))
    for kind in ("cnpj", "piva"):
        for info in _mapping(discovered.get(kind)).values():
            registry = _mapping(_mapping(info).get("registry"))
            if registry and registry.get("found") is not False:
                sections.append(registry)
    return sections


def company_snapshot_from_report(
    report: Mapping[str, Any]
) -> dict[str, Any]:
    """Stato societario confrontabile tra scansioni (watch/caso).

    Le firme soggetto includono ruolo/stato/date: un cambio di carica
    dello stesso nominativo e' visibile senza attribuire identita'.
    """
    companies: list[dict[str, Any]] = []
    for section in _registry_sections(report):
        companies.append({
            "nome": _text(
                section.get("razao_social") or section.get("name")
                or section.get("denominacao") or section.get("company_name")
            ) or None,
            "identificativo": _text(
                section.get("cnpj") or section.get("nif")
                or section.get("nipc") or section.get("vat")
                or section.get("piva")
            ) or None,
            "stato": _text(
                section.get("situacao_cadastral") or section.get("status")
                or section.get("stato_normalizzato")
            ) or None,
            "indirizzo": _text(
                section.get("endereco") or section.get("address")
                or _mapping(section.get("indirizzo")).get("testo")
            ) or None,
            "capitale": section.get("capital_social")
            if isinstance(section.get("capital_social"), (int, float))
            and not isinstance(section.get("capital_social"), bool)
            else _text(section.get("capital_social")) or None,
            "attivita": _text(
                section.get("cnae_principal") or section.get("cnae")
            ) or None,
        })
    # Dedupe schede identiche (registro + scoperto).
    unique_companies = {
        repr(sorted(company.items())): company for company in companies
    }
    people = company_people_from_report(report)
    signatures = sorted({
        "|".join((
            person["name_normalized"], person["role_category"],
            person["status"], person.get("joined_on") or "",
            person.get("left_on") or "",
            person.get("company_id") or "",
        ))
        for person in people
    })
    return {
        "version": 1,
        "companies": sorted(
            unique_companies.values(),
            key=lambda c: (_fold(c.get("identificativo")), _fold(c.get("nome"))),
        ),
        "people": people,
        "people_signatures": signatures,
        "summary": company_people_summary(people),
    }
