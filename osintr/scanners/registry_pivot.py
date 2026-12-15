"""Pivot dai registri per singoli target (telefono / email / persona).

Problema risolto: uno scan di un telefono, di un'email o di una persona non
interroga mai i registri, quindi non trova da solo il collegamento con le
società. Il collegamento esiste solo nei dati di registro *già raccolti* in
precedenza (es. una scansione CNPJ salvata nella stessa cartella di output,
che riporta il telefono registrato della società).

Questo modulo NON inventa lookup diretti che non esistono:

* non esiste un lookup inverso pubblico telefono -> CNPJ (BrasilAPI espone
  solo CNPJ -> dati societari, incluso il telefono registrato);
* non esiste un lookup inverso pubblico email -> CNPJ/società;
* non esiste un registro pubblico nome persona -> società (i soci compaiono
  solo dentro i dati di una società già nota).

Quello che fa, invece, è confrontare il target corrente con i report già
salvati nella cartella di output (``prior_reports_dir``): se il telefono,
l'email o il nome compare nei dati di registro già raccolti, il collegamento
viene segnalato con la fonte citata (file del report precedente). Il
confronto riusa le impronte di ``osintr.analysis.correlation`` (stessa
semantica del ``--correlate``), quindi un collegamento telefono -> società
è FORTE mentre un collegamento per nome persona resta DEBOLE (omonimia).

Per l'email c'è anche un pivot diretto sul dominio, perché lì le fonti
pubbliche esistono davvero: WHOIS del dominio + reputazione (VirusTotal /
OTX / urlscan, dove già integrati) + verifica se il dominio dichiara una
società (organizzazione del registrante nel WHOIS, o dominio già scansionato
in precedenza con società collegata).
"""

from __future__ import annotations

import os
import re
from typing import Any, Mapping

from ..analysis.correlation import canonical_phone, extract_fingerprints
from ..domain.findings import Finding
from ..domain.targets import Target
from ..persistence.archive import report_paths
from ..persistence.json_store import JsonStore
from ._common import ScannerServices

# Campi WHOIS in cui può comparire l'organizzazione dichiarata del dominio.
_WHOIS_ORG_PATTERNS = (
    r"(?im)^(?:registrant organization|registrant name|orgname|organisation|owner|person):\s*(.+)$",
)

_GENERIC_WHOIS_VALUES = (
    "redacted for privacy",
    "redact",
    "privacy",
    "not disclosed",
    "withheld",
)


def load_prior_reports(output_dir: str | None) -> dict[str, dict[str, Any]]:
    """Ultimo report salvato per target nella cartella di output.

    Restituisce un dizionario vuoto quando la cartella non esiste o non
    contiene report validi: l'assenza di archivio è uno stato normale, non
    un errore.
    """

    if not output_dir or not os.path.isdir(output_dir):
        return {}
    try:
        # Import differito: use_cases.correlate importa a sua volta gli
        # scanner, quindi l'import a livello di modulo creerebbe un ciclo.
        from ..use_cases.correlate import load_all_reports

        return load_all_reports(report_paths(output_dir), JsonStore())
    except Exception:
        return {}


def _company_name(report: Mapping[str, Any]) -> str | None:
    """Ragione sociale da un report precedente, se presente."""

    registry = report.get("company_registry")
    if isinstance(registry, Mapping):
        name = registry.get("razao_social") or registry.get("name")
        if name:
            return str(name)
    discovered = report.get("discovered_company_analysis")
    if isinstance(discovered, Mapping):
        for section in (discovered.get("cnpj"), discovered.get("piva")):
            if isinstance(section, Mapping):
                for info in section.values():
                    if isinstance(info, Mapping):
                        inner = info.get("registry")
                        if isinstance(inner, Mapping):
                            name = inner.get("razao_social") or inner.get("name")
                            if name:
                                return str(name)
    return None


def _prior_target(report: Mapping[str, Any]) -> str:
    target = report.get("target") or report.get("target_normalized") or ""
    return str(target)


def _fingerprint_values(
    fingerprints: list[tuple[str, str]],
) -> dict[str, set[str]]:
    """Valori di impronta raggruppati per tipo, normalizzati per il confronto."""

    grouped: dict[str, set[str]] = {}
    for kind, value in fingerprints:
        grouped.setdefault(kind, set()).add(value.strip().lower())
    return grouped


def registry_links_for_target(
    target: Target, prior_reports: Mapping[str, Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """Collegamenti del target con i dati di registro già raccolti.

    Confronta le impronte del target corrente con quelle di ogni report
    precedente (escluso un eventuale report precedente dello *stesso*
    target: una riscansione non deve "trovare se stessa"). Ogni collegamento
    cita il report di provenienza (target + file + data di scansione).
    """

    current_report: dict[str, Any] = {
        "target": target.normalized,
        "type": target.type,
        "target_raw": target.raw,
    }
    strong, weak = extract_fingerprints(target.normalized, current_report)
    current_strong = _fingerprint_values(strong)
    current_weak = _fingerprint_values(weak)

    wanted_strong: list[tuple[str, str, str]] = []  # (tipo, valore, forza)
    if target.type == "phone":
        canonical = canonical_phone(target.normalized)
        if canonical:
            wanted_strong.append(("Telefono", canonical, "strong"))
    elif target.type == "email":
        email = target.normalized.lower()
        wanted_strong.append(("Email target", email, "strong"))
    wanted_weak: list[tuple[str, str, str]] = []
    if target.type == "company_name":
        name = re.sub(r"\s+", " ", target.normalized.strip()).upper()
        if name:
            wanted_weak.append(("Ragione sociale", name, "weak"))
            wanted_weak.append(("Nome commerciale", name, "weak"))
    if target.type == "person":
        name = re.sub(r"\s+", " ", target.normalized.strip()).upper()
        if name:
            wanted_weak.append(("Nome persona", name.lower(), "weak"))

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for prior_key, prior in prior_reports.items():
        prior_target = _prior_target(prior) or prior_key
        if prior_target.strip().lower() == target.normalized.strip().lower():
            continue  # riscansione dello stesso target: non è un collegamento
        prior_strong, prior_weak = extract_fingerprints(prior_target, prior)
        prior_strong_values = _fingerprint_values(prior_strong)
        prior_weak_values = _fingerprint_values(prior_weak)
        company = _company_name(prior)
        entry = {
            "linked_target": prior_target,
            "linked_target_type": str(prior.get("type") or ""),
            "company": company,
            "source_file": str(prior.get("_source_file") or ""),
            "scanned_at": str(prior.get("scanned_at") or ""),
        }
        for kind, value, strength in wanted_strong:
            if kind == "Email target":
                # L'email del target può comparire nei report precedenti come
                # "Email target", "Email nel sito" o "Email nel WHOIS".
                found = any(
                    value in values
                    for k, values in prior_strong_values.items()
                    if k.startswith("Email")
                )
            else:
                found = value in prior_strong_values.get(kind, set())
            if found:
                key = (kind, value, strength)
                grouped.setdefault(
                    key,
                    {"type": kind, "value": value, "strength": strength,
                     "linked": []},
                )["linked"].append(entry)
        for kind, value, strength in wanted_weak:
            # Il nome è un'impronta DEBOLE in entrambi i sensi: vale solo se
            # compare come nome persona (soci/amministratori, WHOIS, target
            # persona) in un report precedente. Omonimia sempre possibile.
            found = value in prior_weak_values.get(kind, set())
            if found:
                key = (kind, value, strength)
                grouped.setdefault(
                    key,
                    {"type": kind, "value": value, "strength": strength,
                     "linked": []},
                )["linked"].append(entry)
    links = [grouped[key] for key in sorted(grouped)]
    for link in links:
        link["linked_targets"] = sorted({e["linked_target"] for e in link["linked"]})
    return links


def domain_links(
    domain: str, prior_reports: Mapping[str, Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """Report precedenti che riguardano un dominio (o email di quel dominio)."""

    domain = domain.strip().lower().rstrip(".")
    if not domain:
        return []
    matches: list[dict[str, Any]] = []
    for prior_key, prior in prior_reports.items():
        prior_target = _prior_target(prior) or prior_key
        prior_lower = prior_target.strip().lower()
        strong, _ = extract_fingerprints(prior_target, prior)
        values = _fingerprint_values(strong)
        email_on_domain = any(
            value.endswith("@" + domain)
            for kind, vals in values.items()
            if kind.startswith("Email")
            for value in vals
        )
        if prior_lower == domain or email_on_domain:
            matches.append(
                {
                    "linked_target": prior_target,
                    "linked_target_type": str(prior.get("type") or ""),
                    "company": _company_name(prior),
                    "source_file": str(prior.get("_source_file") or ""),
                    "scanned_at": str(prior.get("scanned_at") or ""),
                }
            )
    return matches


def whois_organization(whois_data: Mapping[str, Any] | None) -> str | None:
    """Organizzazione dichiarata nel WHOIS, se leggibile e non generica."""

    if not isinstance(whois_data, Mapping):
        return None
    raw = str(whois_data.get("raw") or "")
    for pattern in _WHOIS_ORG_PATTERNS:
        for match in re.finditer(pattern, raw):
            value = match.group(1).strip()
            lowered = value.lower()
            if not value or "[" in value:
                continue
            if any(generic in lowered for generic in _GENERIC_WHOIS_VALUES):
                continue
            if len(value) < 3:
                continue
            return value
    return None


def attach_registry_pivot(
    target: Target,
    data: dict[str, Any],
    statuses: dict[str, dict[str, Any]],
    errors: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    services: ScannerServices,
    *,
    extra_domain: str | None = None,
) -> None:
    """Aggiunge al risultato lo scan il pivot sui report già raccolti.

    ``prior_reports_dir`` assente significa che lo scanner non sa dove
    guardare: il pivot viene saltato con motivo esplicito, non fallisce in
    silenzio. ``extra_domain`` (solo per le email) aggiunge anche i report
    precedenti che riguardano il dominio dell'indirizzo.
    """

    output_dir = services.prior_reports_dir
    if not output_dir:
        data["registry_pivot"] = {
            "links": [],
            "prior_reports_checked": 0,
            "_note": (
                "cartella di output non nota allo scanner: il pivot sui dati "
                "di registro già raccolti è disattivato (lanciare osintr con "
                "--output per abilitarlo)"
            ),
        }
        statuses["registry_pivot"] = {
            "status": "skipped",
            "reason": "prior_reports_dir non configurata",
        }
        return
    prior_reports = load_prior_reports(output_dir)
    links = registry_links_for_target(target, prior_reports)
    domain_matches: list[dict[str, Any]] = []
    if extra_domain:
        domain_matches = [
            match
            for match in domain_links(extra_domain, prior_reports)
            if match["linked_target"].strip().lower()
            != target.normalized.strip().lower()
        ]
    payload: dict[str, Any] = {
        "links": links,
        "domain_links": domain_matches,
        "prior_reports_checked": len(prior_reports),
        "prior_reports_dir": output_dir,
    }
    if not prior_reports:
        payload["_note"] = (
            "nessun report precedente trovato nella cartella di output: "
            "nessun dato di registro già raccolto con cui confrontare il "
            "target. Scansiona prima i CNPJ/le società nella stessa cartella."
        )
    elif not links and not domain_matches:
        payload["_note"] = (
            "nessun collegamento trovato nei dati di registro già raccolti "
            f"({len(prior_reports)} report precedenti controllati)"
        )
    data["registry_pivot"] = payload
    statuses["registry_pivot"] = {"status": "ok"}
    for link in links:
        strong = link["strength"] == "strong"
        companies = sorted(
            {e["company"] for e in link["linked"] if e.get("company")}
        )
        detail = (
            f"Il {link['type'].lower()} {link['value']} compare nei dati di "
            f"registro già raccolti per: {', '.join(link['linked_targets'])}"
            + (f" (società: {'; '.join(companies)})" if companies else "")
            + ". Fonte: "
            + ", ".join(
                sorted({e["source_file"] for e in link["linked"] if e.get("source_file")})
                or ["report precedente"]
            )
            + ("." if strong else
               " Il collegamento per nome è DEBOLE: può trattarsi di un omonimo, "
               "verificare con altri identificativi prima di considerarlo confermato.")
        )
        findings.append(
            Finding(
                code="REGISTRY_PIVOT_LINK",
                severity="medium" if strong else "info",
                confidence="medium" if strong else "weak",
                kind="fact",
                area=target.type,
                basis="registry_pivot",
                params={
                    "type": link["type"],
                    "value": link["value"],
                    "strength": link["strength"],
                    "linked_targets": link["linked_targets"],
                    "companies": companies,
                },
                title=(
                    "Collegamento con società dai registri già raccolti"
                    if strong
                    else "Possibile collegamento per nome con dati già raccolti"
                ),
                detail=detail,
            ).to_dict()
        )
    if domain_matches and not links:
        findings.append(
            Finding(
                code="REGISTRY_PIVOT_DOMAIN_LINK",
                severity="info",
                confidence="medium",
                kind="fact",
                area=target.type,
                basis="registry_pivot",
                params={
                    "domain": extra_domain,
                    "linked_targets": sorted(
                        {m["linked_target"] for m in domain_matches}
                    ),
                },
                title="Dominio già presente in report precedenti",
                detail=(
                    f"Il dominio {extra_domain} compare in report precedenti: "
                    + ", ".join(
                        sorted({m["linked_target"] for m in domain_matches})
                    )
                    + "."
                ),
            ).to_dict()
        )


__all__ = [
    "attach_registry_pivot",
    "domain_links",
    "load_prior_reports",
    "registry_links_for_target",
    "whois_organization",
]
