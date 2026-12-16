"""CNPJ and EU VAT scanner; registries are never routed through domain scan."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from ..analysis.company_people import (
    company_people_from_registry,
    company_people_summary,
)
from ..domain.targets import Target
from ._common import (
    ScannerConfig,
    ScannerServices,
    collect_source,
    empty_source,
    finish_result,
    maybe_analyze,
    run_dorking,
    safe_call,
)


@dataclass
class CompanyScanner:
    services: ScannerServices
    config: ScannerConfig = field(default_factory=ScannerConfig)

    def scan(self, target: Target, do_analyze: bool = False) -> dict[str, Any]:
        value = target.normalized
        data: dict[str, Any] = {}
        statuses: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, Any]] = []
        raw_sources: dict[str, Any] = {}
        findings: list[dict[str, Any]] = []
        registries = self.services.registries
        infra = self.services.infrastructure
        if target.type == "nif_pt":
            # NIF portoghese: registro societario PT (eInforma).
            if getattr(infra, "portugal_nif", None) is None:
                result = empty_source(
                    "portugal_registry", "InfrastructureSources non configurato"
                )
            else:
                result = safe_call(
                    "portugal_registry", infra.portugal_nif, value
                )
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                result,
                key="company_registry",
                findings=findings,
            )
        elif registries is None:
            result = empty_source("company_registry", "RegistrySources non configurato")
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                result,
                key="company_registry",
                findings=findings,
            )
        elif target.type == "cnpj":
            result = safe_call("brasilapi_cnpj", lambda: registries.cnpj(value))
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                result,
                key="company_registry",
                findings=findings,
            )
        elif target.type == "piva":
            cleaned = re.sub(r"\s+", "", value).upper()
            result = safe_call(
                "vies", lambda: registries.vies(cleaned[:2], cleaned[2:])
            )
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                result,
                key="company_registry",
                findings=findings,
            )
            if cleaned.startswith("PT") and getattr(
                infra, "portugal_nif", None
            ) is not None:
                # P.IVA portoghese: anche scheda registro PT per NIF.
                collect_source(
                    target,
                    data,
                    statuses,
                    errors,
                    raw_sources,
                    safe_call(
                        "portugal_registry", infra.portugal_nif, cleaned[2:]
                    ),
                    key="portugal_registry",
                    findings=findings,
                )
        else:
            result = empty_source("company_registry", "tipo società non supportato")
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                result,
                key="company_registry",
                findings=findings,
            )
        registry = data.get("company_registry")
        name = (
            registry.get("name") or registry.get("razao_social")
            if isinstance(registry, dict)
            else None
        )
        # Pivot soggetti collegati: tutti i soci/amministratori dal
        # registro con ruolo reale (prima ogni socio QSA era etichettato
        # amministratore/gerente). Vista normalizzata + linked_people
        # compatibile per cascata/correlazioni.
        if isinstance(registry, dict):
            people = company_people_from_registry(
                registry, source="company_registry"
            )
            if people:
                data["company_people"] = people
                data["company_people_summary"] = company_people_summary(
                    people
                )
                data["linked_people"] = [
                    {
                        "name": person["name"],
                        "relation": person["role_label"],
                        "role_category": person["role_category"],
                        "status": person["status"],
                        "subject_type": person["subject_type"],
                        "joined_on": person["joined_on"],
                        "left_on": person["left_on"],
                        **(
                            {"cnpj": person["company_id"]}
                            if person.get("company_id") else {}
                        ),
                    }
                    for person in people
                ]
        content = self.services.web_content
        if not name:
            data["sanctions_screening"] = {
                "_note": "nessuna ragione sociale disponibile per lo screening"
            }
            statuses["sanctions_screening"] = {
                "status": "skipped",
                "reason": "nessuna ragione sociale disponibile per lo screening",
            }
        else:
            if content is None:
                screening = empty_source(
                    "sanctions_screening", "WebContentSources non configurato"
                )
            else:
                country = (
                    "BR" if target.type == "cnpj" else
                    "PT" if target.type == "nif_pt" else
                    value[:2].upper() if target.type == "piva" else None
                )
                screening = safe_call(
                    "sanctions_screening",
                    lambda: content.sanctions_screening(
                        str(name), country=country,
                        entity_type="organizzazione",
                        identifiers=[{
                            "type": target.type, "value": value,
                            "country": country,
                        }],
                    ),
                )
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                screening,
                key="sanctions_screening",
                findings=findings,
            )
        # GLEIF LEI (entita' legale mondiale) e ICIJ Offshore Leaks
        # (Panama/Pandora Papers) sulla ragione sociale: senza nome dal
        # registro restano saltati, come lo screening sanzioni.
        infra = self.services.infrastructure
        for source_id, key, method in (
            ("gleif", "gleif", "gleif"),
            ("icij", "icij", "icij"),
            ("edgar", "edgar", "edgar"),
            ("regulators", "regulators", "regulators"),
        ):
            if not name:
                result = empty_source(
                    source_id, "nessuna ragione sociale disponibile"
                )
            elif getattr(infra, method, None) is None:
                result = empty_source(
                    source_id, "InfrastructureSources non configurato"
                )
            else:
                result = safe_call(
                    source_id, getattr(infra, method), str(name)
                )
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
        web = self.services.public_web
        query = str(name or value)
        if web is None:
            for source, key in (
                ("web_search", "dorking"),
                ("intelligence_x", "darkweb"),
            ):
                collect_source(
                    target,
                    data,
                    statuses,
                    errors,
                    raw_sources,
                    empty_source(source, "PublicWebSources non configurato"),
                    key=key,
                    findings=findings,
                )
        else:
            # legacy behaviour: the generic (email-style) dork set over the legal name
            dorking, problems = run_dorking(web, query, "email")
            data["dorking"] = dorking
            if problems:
                statuses["web_search"] = {
                    "status": "error",
                    "error": "; ".join(problems[:3]),
                }
                errors.append(
                    {"source": "web_search", "message": "; ".join(problems[:3])}
                )
            else:
                statuses["web_search"] = {"status": "ok"}
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                safe_call("intelligence_x", web.intelligence_x, f'"{value}"'),
                key="darkweb",
                findings=findings,
            )
        maybe_analyze(
            target, self.services, do_analyze, data, statuses, errors, raw_sources
        )
        return finish_result(
            target, data, statuses, errors, raw_sources, findings, self.services.clock
        )


def scan_cnpj(
    target: Target,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    return CompanyScanner(services or ScannerServices()).scan(target, do_analyze)


def scan_piva(
    target: Target,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    return CompanyScanner(services or ScannerServices()).scan(target, do_analyze)
