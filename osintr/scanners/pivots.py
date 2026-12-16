"""Quick pivots on identifiers discovered while scanning a site.

Each pivot returns ``(payload, errors)``. Sub-source failures are listed in
``errors`` and surfaced by the domain scanner as an aggregate ``error`` status,
so a failed lookup is never rendered as an empty/negative result.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from ..analysis.content import analyze_phone
from ..sources._common import SourceResult
from ._common import (
    ScannerConfig,
    ScannerServices,
    empty_source,
    run_dorking,
    safe_call,
)
from .username import UsernameScanner

Payload = tuple[dict[str, Any], list[str]]

_CHAIN_FAMILY = {"bitcoin": "btc", "ethereum": "evm", "tron": "tron", "solana": "sol"}


def _value(result: SourceResult[Any], errors: list[str], label: str) -> Any:
    status = result.status
    if status.status == "error":
        errors.append(f"{label}: {status.error}")
    if result.data is not None:
        return result.data
    return {status.status: status.error or status.reason}


def contact_pivot(
    services: ScannerServices,
    config: ScannerConfig,
    emails: list[str],
    phones: list[str],
) -> Payload:
    if not emails and not phones:
        return {
            "_note": "nessuna email o numero di telefono trovato nella homepage del sito"
        }, []
    errors: list[str] = []
    content = services.content_or_none()
    web = services.public_web
    result: dict[str, Any] = {"emails": {}, "phones": {}}
    for email in emails[: config.pivot_max_emails]:
        entry: dict[str, Any] = {}
        for key, method in (("gravatar", "gravatar"), ("breaches", "breaches")):
            source = (
                empty_source(key, "WebContentSources non configurato")
                if content is None
                else safe_call(key, getattr(content, method), email)
            )
            entry[key] = _value(source, errors, f"{email} {key}")
        result["emails"][email] = entry
    for phone in phones[: config.pivot_max_phones]:
        analysis = analyze_phone(phone)
        if "error" in analysis:
            errors.append(f"{phone} analysis: {analysis['error']}")
        entry = {"analysis": analysis}
        for key in ("dorking", "telegram", "darkweb"):
            if web is None:
                source = empty_source(key, "PublicWebSources non configurato")
            elif key == "dorking":
                dorks, dork_problems = run_dorking(web, phone, "phone")
                errors.extend(f"{phone} dorking: {p}" for p in dork_problems)
                entry[key] = dorks
                continue
            elif key == "telegram":
                source = safe_call(key, web.telegram, phone)
            else:
                source = safe_call(key, web.intelligence_x, f'"{phone}"')
            entry[key] = _value(source, errors, f"{phone} {key}")
        result["phones"][phone] = entry
    result["_note"] = (
        "email: verifica leggera (Gravatar+breach) - per holehe/socialscan rilanciare osintr sulla singola email. "
        "telefoni: verifica completa automatica (analisi+dorking+Telegram+dark web)."
    )
    return result, errors


def crypto_pivot(
    services: ScannerServices, config: ScannerConfig, addresses: Mapping[str, list[str]]
) -> Payload:
    if not addresses:
        return {"_note": "nessun indirizzo crypto trovato nella homepage del sito"}, []
    errors: list[str] = []
    result: dict[str, Any] = {}
    chain = services.blockchain
    truncated: list[str] = []
    for raw_name in sorted(addresses):
        name = _CHAIN_FAMILY.get(raw_name, raw_name)
        values = list(dict.fromkeys(addresses.get(raw_name, []) or []))
        if len(values) > config.pivot_max_addresses:
            truncated.append(f"{name}: {len(values) - config.pivot_max_addresses} indirizzi oltre il tetto pivot ({config.pivot_max_addresses}/famiglia) non analizzati qui; restano target in cascata")
        for address in values[: config.pivot_max_addresses]:
            if chain is None:
                results = [
                    empty_source("blockchain", "BlockchainSources non configurato")
                ]
            else:
                try:
                    results = list(chain.snapshot(name, address))
                except Exception as exc:
                    results = [
                        empty_source("blockchain", f"{type(exc).__name__}: {exc}")
                    ]
            result.setdefault(name, {})[address] = [
                _value(item, errors, f"{name} {address}") for item in results
            ]
    if truncated:
        result["_truncated"] = truncated
    return result, errors


def company_pivot(
    services: ScannerServices,
    config: ScannerConfig,
    company_ids: Mapping[str, list[str]],
) -> Payload:
    if not company_ids:
        return {
            "_note": "nessun CNPJ o Partita IVA trovato nella homepage del sito"
        }, []
    errors: list[str] = []
    registries = services.registries
    content = services.content_or_none()
    result: dict[str, Any] = {}

    def screening(
        name: Any, label: str, *, country: str | None = None,
        identifier_type: str | None = None, identifier: str | None = None,
    ) -> Any:
        if not name:
            return {"_note": "nessuna ragione sociale disponibile"}
        if content is None:
            source = empty_source(
                "sanctions_screening", "WebContentSources non configurato"
            )
        else:
            source = safe_call(
                "sanctions_screening",
                lambda: content.sanctions_screening(
                    str(name), country=country,
                    entity_type="organizzazione",
                    identifiers=(
                        [{"type": identifier_type, "value": identifier,
                          "country": country}] if identifier else None
                    ),
                ),
            )
        return _value(source, errors, f"{label} sanctions")

    for cnpj in company_ids.get("cnpj", [])[: config.pivot_max_company_ids]:
        if registries is None:
            registry = empty_source("cnpj", "RegistrySources non configurato")
        else:
            registry = safe_call("cnpj", registries.cnpj, cnpj)
        data = _value(registry, errors, f"cnpj {cnpj}")
        name = data.get("razao_social") if isinstance(data, dict) else None
        result.setdefault("cnpj", {})[cnpj] = {
            "registry": data,
            "sanctions_screening": screening(
                name, cnpj, country="BR", identifier_type="cnpj",
                identifier=cnpj,
            ),
        }
    for piva in company_ids.get("piva", [])[: config.pivot_max_company_ids]:
        cleaned = re.sub(r"\s+", "", piva).upper()
        if registries is None:
            registry = empty_source("vies", "RegistrySources non configurato")
        else:
            registry = safe_call("vies", registries.vies, cleaned[:2], cleaned[2:])
        data = _value(registry, errors, f"piva {piva}")
        name = data.get("name") if isinstance(data, dict) else None
        result.setdefault("piva", {})[piva] = {
            "registry": data,
            "sanctions_screening": screening(
                name, piva, country=cleaned[:2], identifier_type="piva",
                identifier=cleaned,
            ),
        }
    return result, errors


def social_pivot(
    services: ScannerServices, config: ScannerConfig, social: Mapping[str, list[str]]
) -> Payload:
    if not social:
        return {"_note": "nessun link a profili social ufficiali trovato nel sito"}, []
    handles: list[tuple[str, str]] = []
    official_platforms: dict[str, list[str]] = {}
    for platform, values in social.items():
        for handle in values:
            key = str(handle).casefold()
            official_platforms.setdefault(key, [])
            if platform not in official_platforms[key]:
                official_platforms[key].append(platform)
            if key not in [h.casefold() for _, h in handles]:
                handles.append((platform, handle))
    handles = handles[: config.pivot_max_handles]
    errors: list[str] = []
    results: dict[str, Any] = {}
    scanner = UsernameScanner(services, config)
    for platform, handle in handles:
        try:
            # Solo le piattaforme linkate dal sito sono corroborate.
            # Lo stesso handle altrove resta possibile omonimia.
            pivot = scanner.pivot(handle, context={
                "official_platforms": official_platforms.get(handle.casefold(), [platform]),
            })
        except Exception as exc:
            errors.append(f"{handle}: {type(exc).__name__}: {exc}")
            continue
        for problem in pivot.pop("errors", []):
            errors.append(f"{handle} {problem['source']}: {problem['message']}")
        entry = {"found_via_platform": platform, **pivot}
        if platform != "instagram":
            entry.pop("instagram_toutatis", None)
        results[handle] = entry
    return {
        "handles_pivoted": list(results.keys()),
        "results": results,
        "_note": "pivot completo (sherlock/socialscan) eseguito solo sui primi 2 handle trovati, per contenere i tempi",
    }, errors
