"""Person-name scanner preserving complete names and weak evidence semantics."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..domain.targets import Target
from ._common import (
    ScannerConfig,
    ScannerServices,
    collect_source,
    empty_source,
    finish_result,
    maybe_analyze,
    safe_call,
)
from .registry_pivot import attach_registry_pivot


PERSON_QUERIES = (
    '"{target}"',
    '"{target}" empresa OR administrador OR diretor OR sócio',
    '"{target}" site:gov.br OR site:jus.br OR site:linkedin.com',
    '"{target}" leak OR breach OR pastebin',
)

# Nome societa'/marchio: le query cercano gli identificatori che fanno
# avanzare la cascata (CNPJ, contatti, domini), non solo menzioni.
COMPANY_NAME_QUERIES = (
    '"{target}"',
    '"{target}" CNPJ',
    '"{target}" empresa administrador sócio',
    '"{target}" site:gov.br OR site:jus.br OR site:linkedin.com',
    '"{target}" contato OR telefone OR telegram OR site oficial',
)


@dataclass
class PersonScanner:
    services: ScannerServices
    config: ScannerConfig = field(default_factory=ScannerConfig)
    queries: tuple[str, ...] = PERSON_QUERIES
    finding_code: str = "PERSON_WEB_EVIDENCE"
    finding_title: str = "Risultati web per il nominativo"
    finding_detail: str = (
        "I risultati possono appartenere a omonimi e non verificano l'identità."
    )

    def scan(self, target: Target, do_analyze: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {"name": target.normalized}
        if target.type == "company_name":
            data["company_name"] = target.normalized
        statuses: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, Any]] = []
        raw_sources: dict[str, Any] = {}
        findings: list[dict[str, Any]] = []
        web = self.services.public_web
        if web is None:
            for source in ("web_search", "telegram", "intelligence_x"):
                collect_source(
                    target,
                    data,
                    statuses,
                    errors,
                    raw_sources,
                    empty_source(source, "PublicWebSources non configurato"),
                    findings=findings,
                )
        else:
            dorking: dict[str, Any] = {}
            dork_status: dict[str, Any] | None = None
            for query in self.queries:
                value = query.format(target=target.normalized)
                result = safe_call("web_search", web.search, value)
                dorking[value] = result.data
                current = result.status.to_dict()
                # an error in any dork must not be masked by a later success
                if dork_status is None or dork_status.get("status") != "error":
                    dork_status = current
                if result.raw is not None:
                    raw_sources[f"web_search:{value}"] = result.raw
                if result.status.status == "error":
                    errors.append(
                        {
                            "source": "web_search",
                            "message": result.status.error or "errore",
                        }
                    )
            data["dorking"] = dorking
            # Dorking vuoto (0.18.9): degraded, non ok. Motori fallback
            # (Bing/lite) che restituiscono zero su ogni query non
            # provano assenza: copertura ridotta dichiarata.
            _total = sum(
                int(item.get("count") or 0)
                for item in dorking.values() if isinstance(item, dict)
            )
            if _total == 0 and (dork_status or {}).get("status") != "error":
                statuses["web_search"] = {
                    "status": "degraded",
                    "reason": (
                        "dorking vuoto su tutte le query (motore fallback): "
                        "assenza di risultati non prova assenza di dati"
                    ),
                }
                data["dorking_degraded"] = True
            else:
                statuses["web_search"] = dork_status or {"status": "ok"}
            if any(
                isinstance(item, dict) and item.get("count", 0)
                for item in dorking.values()
            ):
                findings.append(
                    {
                        "code": self.finding_code,
                        "severity": "info",
                        "confidence": "weak",
                        "kind": "fact",
                        "area": "person",
                        "basis": "web_search",
                        "params": {
                            "name": target.normalized,
                            "identity_verified": False,
                        },
                        "title": self.finding_title,
                        "detail": self.finding_detail,
                        "id": "",
                    }
                )
            for source_id, result, key in (
                (
                    "telegram",
                    safe_call("telegram", lambda: web.telegram(target.normalized)),
                    "telegram",
                ),
                (
                    "intelligence_x",
                    safe_call(
                        "intelligence_x",
                        lambda: web.intelligence_x(f'"{target.normalized}"'),
                    ),
                    "darkweb",
                ),
            ):
                collect_source(
                    target,
                    data,
                    statuses,
                    errors,
                    raw_sources,
                    result,
                    key=key,
                    findings=findings,
                )
        # ICIJ Offshore Leaks: candidati per nome (Panama/Pandora Papers).
        # Match debole per natura (omonimia): il verdetto conta solo un
        # match forte, con avvertenza esplicita.
        infra = self.services.infrastructure
        icij_fn = getattr(infra, "icij", None) if infra is not None else None
        if icij_fn is None:
            icij_result = empty_source(
                "icij", "InfrastructureSources non configurato"
            )
        else:
            icij_result = safe_call("icij", icij_fn, target.normalized)
        collect_source(
            target,
            data,
            statuses,
            errors,
            raw_sources,
            icij_result,
            key="icij",
            findings=findings,
        )
        # Pivot dai registri: il nome da solo non interroga mai i registri;
        # il collegamento con una società esiste solo se il nome compare
        # come socio/amministratore nei dati di registro già raccolti nella
        # stessa cartella di output. Il collegamento resta DEBOLE (omonimia)
        # e non esiste un registro pubblico nome -> società.
        if target.type == "company_name":
            # Ponte nome/marchio -> registro Brasile (v0.18.10): CNPJ
            # candidati forti entrano poi in cascata pivot; ambigui o
            # deboli restano dichiarati, mai scansionati a caso.
            registries = self.services.registries
            if registries is None or not hasattr(
                registries, "brazil_name_search"
            ):
                brazil_result = empty_source(
                    "brazil_name_search", "RegistrySources non configurato"
                )
            else:
                brazil_result = safe_call(
                    "brazil_name_search",
                    registries.brazil_name_search,
                    target.normalized,
                )
            collect_source(
                target, data, statuses, errors, raw_sources,
                brazil_result, key="brazil_name_search",
                findings=findings,
            )
        attach_registry_pivot(
            target, data, statuses, errors, findings, self.services
        )
        maybe_analyze(
            target, self.services, do_analyze, data, statuses, errors, raw_sources
        )
        return finish_result(
            target, data, statuses, errors, raw_sources, findings, self.services.clock
        )


@dataclass
class CompanyNameScanner(PersonScanner):
    """Scanner nome societa'/marchio: dorking + Telegram + ICIJ + registri noti.

    Non esiste un registro pubblico nome -> CNPJ: il collegamento con una
    societa' registrata arriva dai risultati dorking (CNPJ/dominii citati)
    o dai report di registro gia' raccolti (registry_pivot), sempre come
    evidenza da verificare, mai come identita' provata.
    """

    queries: tuple[str, ...] = COMPANY_NAME_QUERIES
    finding_code: str = "COMPANY_NAME_WEB_EVIDENCE"
    finding_title: str = "Risultati web per il nome societa'/marchio"
    finding_detail: str = (
        "I risultati possono riguardare omonimi o marchi diversi e non "
        "provano che si tratti della stessa societa'."
    )


def scan_company_name(
    target: Target,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    return CompanyNameScanner(services or ScannerServices()).scan(target, do_analyze)


def scan_person(
    target: Target,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    return PersonScanner(services or ScannerServices()).scan(target, do_analyze)
