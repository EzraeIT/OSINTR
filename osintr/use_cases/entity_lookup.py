"""Company/domain verification for forensic cases.

Port of the legacy ``lookup_entity``: VIES, BrasilAPI CNPJ, GLEIF, optional
keyed registries and a geographic plausibility check of the declared address.
A failing source is recorded in ``source_status`` and never turned into a
"not found" finding: absence of a record and a failed lookup are different.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Optional

from ..analysis.entities import assess_declared_address, name_similarity, parse_vat
from ..domain.findings import Finding
from ..sources._common import SourceResult
from ..sources.geocoding import GeocodingSources, cnpj_address_text
from ..sources.registries import (
    EU_VIES,
    OFFSHORE_FREQUENT,
    RegistrySources,
    country_from_vat,
    normalize_country,
    verification_sources,
)


def _record(
    statuses: dict[str, dict[str, Any]], result: SourceResult[Any]
) -> SourceResult[Any]:
    statuses[result.source_id] = result.status.to_dict()
    return result


def lookup_entity(
    registries: RegistrySources,
    geocoding: GeocodingSources | None,
    name: Optional[str] = None,
    country: Optional[str] = None,
    vat: Optional[str] = None,
    declared_name: Optional[str] = None,
    keys: Optional[Mapping[str, str]] = None,
) -> tuple[dict[str, Any], list[Finding], dict[str, dict[str, Any]]]:
    """Return ``(entity, findings, source_status)``."""

    keys = keys or {}
    statuses: dict[str, dict[str, Any]] = {}
    res: dict[str, Any] = {
        "query": {"name": name, "country": country, "vat": vat},
        "sources": [],
    }
    findings: list[Finding] = []
    cc, num = parse_vat(vat, country)
    ref_country = normalize_country(country) or country_from_vat(vat)
    if ref_country:
        res["country"] = ref_country
    digits = re.sub(r"\D", "", vat or "")

    def geo_check(address: str, expected: str, basis: str) -> None:
        if geocoding is None:
            return
        result = _record(statuses, geocoding.geocode(address, expected_country=expected))
        if result.status.status == "error":
            return  # plausibility could not be assessed; do not infer "not found"
        res["geo"] = result.data
        findings.extend(assess_declared_address(result.data, address, expected, basis))

    is_cnpj = (
        ref_country == "BR"
        or (not ref_country and len(digits) == 14 and not (vat or "")[:2].isalpha())
    ) and len(digits) == 14
    if is_cnpj:
        res["country"] = ref_country = "BR"
        result = _record(statuses, registries.cnpj(digits))
        record = result.data if result.status.status == "ok" else None
        found = bool(record and record.get("found", True))
        res["cnpj"] = record if found else None
        if result.status.status == "error":
            res["cnpj_error"] = result.status.error
        elif found and record is not None:
            res["sources"].append("BrasilAPI (CNPJ)")
            status = (record.get("status") or "").upper()
            if status and status != "ATIVA":
                findings.append(
                    Finding(
                        "ENT_CNPJ_INACTIVE",
                        "high",
                        "high",
                        "fact",
                        "entity",
                        "BrasilAPI (CNPJ)",
                        {
                            "status": record.get("status"),
                            "name": record.get("name") or "n/d",
                        },
                    )
                )
            reference = declared_name or name
            if (
                reference
                and record.get("name")
                and name_similarity(reference, record["name"]) < 0.5
            ):
                findings.append(
                    Finding(
                        "ENT_NAME_MISMATCH",
                        "medium",
                        "medium",
                        "interpretation",
                        "entity",
                        "BrasilAPI (CNPJ)",
                        {"declared": reference, "registered": record["name"]},
                    )
                )
            address = cnpj_address_text(record)
            if address:
                geo_check(address, "BR", "BrasilAPI (CNPJ) + Nominatim")
        else:
            findings.append(
                Finding(
                    "ENT_CNPJ_NOT_FOUND",
                    "medium",
                    "medium",
                    "fact",
                    "entity",
                    "BrasilAPI (CNPJ)",
                    {"cnpj": digits},
                )
            )
    if cc and num and cc in EU_VIES:
        result = _record(statuses, registries.vies(cc, num))
        record = result.data if result.status.status == "ok" else None
        res["vies"] = record
        if result.status.status == "error":
            res["vies_error"] = result.status.error
        elif record:
            res["sources"].append("VIES")
            if record["valid"]:
                findings.append(
                    Finding(
                        "ENT_VAT_OK",
                        "info",
                        "high",
                        "fact",
                        "entity",
                        "VIES",
                        {"vat": f"{cc}{num}", "name": record["name"] or "n/d"},
                    )
                )
                reference = declared_name or name
                if (
                    reference
                    and record["name"]
                    and name_similarity(reference, record["name"]) < 0.5
                ):
                    findings.append(
                        Finding(
                            "ENT_NAME_MISMATCH",
                            "medium",
                            "medium",
                            "interpretation",
                            "entity",
                            "VIES",
                            {"declared": reference, "registered": record["name"]},
                        )
                    )
            else:
                findings.append(
                    Finding(
                        "ENT_VAT_INVALID",
                        "high",
                        "medium",
                        "fact",
                        "entity",
                        "VIES",
                        {"vat": f"{cc}{num}"},
                    )
                )
            if record.get("address"):
                geo_check(record["address"], cc, "VIES + Nominatim")
    if ref_country in OFFSHORE_FREQUENT:
        findings.append(
            Finding(
                "ENT_OFFSHORE_JURISDICTION",
                "medium",
                "low",
                "interpretation",
                "entity",
                "Dichiarazione del sito / analista",
                {"country": ref_country},
            )
        )
    res["verification_sources"] = verification_sources(ref_country)
    if name:
        gleif = _record(statuses, registries.gleif(name))
        res["gleif"] = gleif.data if gleif.status.status == "ok" else None
        if gleif.status.status == "ok":
            res["sources"].append("GLEIF")
            if not gleif.data:
                findings.append(
                    Finding(
                        "ENT_LEI_NOT_FOUND",
                        "info",
                        "low",
                        "limit",
                        "entity",
                        "GLEIF",
                        {"name": name},
                    )
                )
        else:
            res["gleif_error"] = gleif.status.error
        oc = _record(
            statuses,
            registries.opencorporates(
                name, keys.get("OPENCORPORATES_API_KEY"), country
            ),
        )
        if oc.status.status == "ok":
            res["opencorporates"] = oc.data
            res["sources"].append("OpenCorporates")
        if not country or country.upper() in ("GB", "UK"):
            ch = _record(
                statuses,
                registries.companies_house(name, keys.get("COMPANIES_HOUSE_KEY")),
            )
            if ch.status.status == "ok":
                res["companies_house"] = ch.data
                res["sources"].append("Companies House (UK)")
        sanctions = _record(
            statuses,
            registries.opensanctions(
                name,
                keys.get("OPENSANCTIONS_API_KEY"),
                country=ref_country,
                entity_type="organizzazione",
                identifiers=(
                    [{"type": "vat", "value": vat, "country": ref_country}]
                    if vat else None
                ),
            ),
        )
        if sanctions.status.status == "ok":
            assessed = sanctions.data if isinstance(sanctions.data, dict) else {}
            matches = assessed.get("matches") or []
            res["opensanctions"] = assessed
            res["sources"].append("OpenSanctions")
            if matches:
                points = int(assessed.get("points") or 0)
                classification = assessed.get("strongest_classification")
                severity = (
                    "high" if points >= 15 else
                    "medium" if points >= 5 else
                    "low" if points else "info"
                )
                findings.append(
                    Finding(
                        "ENT_SANCTION_MATCH",
                        severity,
                        "medium" if points else "low",
                        "interpretation",
                        "entity",
                        "OpenSanctions",
                        {
                            "count": len(matches),
                            "name": name,
                            "score": max(
                                (x.get("assessment") or {}).get("provider_score") or 0
                                for x in matches
                            ),
                            "classification": classification,
                            "category": assessed.get("strongest_category"),
                            "watchlist_points": points,
                            "identity_assertion": False,
                        },
                    )
                )
    return res, findings, statuses
