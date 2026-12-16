"""Watch/diff manuale tra scansioni dello stesso target.

Nessun daemon (su iOS non è possibile): ogni scansione con
``--watch-check`` confronta lo stato attuale con l'ultimo snapshot
salvato in ``~/.osintr/cases.db`` e poi salva il nuovo snapshot.
Programmabile da cron esterno sul PC (esempio in GUIDA.md); nessun
invio automatico di notifiche.

Lo stato confrontato è estratto dal report già prodotto: verdetto,
finding, sottodomini, DNS/IP, WHOIS, certificato, hash homepage,
entità di contatto, avvisi regolatori. Ogni cambiamento ha una
severità (alta/media/bassa) e una descrizione in italiano.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from .company_people import company_snapshot_from_report


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _strings(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return sorted({str(v) for v in value if v not in (None, "")})
    return []


def _find_first(report: Mapping[str, Any], *keys: str) -> Any:
    """Primo valore non vuoto per una delle chiavi, cercando in profondità limitata."""
    queue: list[Any] = [report]
    for _ in range(400):
        if not queue:
            break
        node = queue.pop(0)
        if isinstance(node, Mapping):
            for key in keys:
                value = node.get(key)
                if value not in (None, "", [], {}):
                    return value
            queue.extend(node.values())
        elif isinstance(node, list):
            queue.extend(node[:100])
    return None


def snapshot_state(report: Mapping[str, Any]) -> dict[str, Any]:
    """Stato confrontabile estratto da un report di scansione."""
    verdict = _mapping(report.get("verdict"))
    findings = []
    for key in ("findings", "site_findings"):
        for item in report.get(key) or []:
            if isinstance(item, Mapping) and item.get("code"):
                findings.append(str(item["code"]))
    surface = _mapping(report.get("domain_surface"))
    subdomains = _strings(
        [h.get("host") for h in surface.get("hosts") or [] if isinstance(h, Mapping)]
    ) or _strings(_mapping(report.get("subdomains")).get("subdomains"))
    fingerprint = _mapping(report.get("http_fingerprint"))
    homepage = fingerprint.get("homepage_sha256") or fingerprint.get("content_sha256")
    if not homepage and fingerprint.get("title"):
        homepage = hashlib.sha256(
            json.dumps(
                {k: fingerprint.get(k) for k in ("title", "final_url", "status_code")},
                sort_keys=True,
                default=str,
            ).encode()
        ).hexdigest()
    regulators = _mapping(report.get("regulators"))
    warnings = _strings(
        [
            w.get("name") or w.get("entity")
            for w in (regulators.get("warnings") or regulators.get("non_compliant") or [])
            if isinstance(w, Mapping)
        ]
    )
    return {
        "target": report.get("target_normalized") or report.get("target"),
        "scanned_at": report.get("scanned_at"),
        "verdict": verdict.get("verdict"),
        "score": verdict.get("score"),
        "finding_codes": sorted(set(findings)),
        "subdomains": subdomains,
        "resolved_ip": _find_first(report, "resolved_ip"),
        "nameservers": _strings(_find_first(report, "nameservers", "name_servers")),
        "whois_registrar": _find_first(report, "registrar"),
        "whois_expires": _find_first(report, "expiration_date", "expires_at", "expiry_date"),
        "cert_not_after": _find_first(report, "not_after"),
        "cert_issuer": _find_first(report, "issuer"),
        "homepage_hash": homepage,
        "emails": _strings(fingerprint.get("emails_found")),
        "phones": _strings(fingerprint.get("phones_found")),
        "analytics_ids": _strings(
            _mapping(report.get("exposures")).get("analytics_ids")
            or fingerprint.get("analytics_ids")
        ),
        "regulator_warnings": warnings,
        "company_snapshot": company_snapshot_from_report(report),
    }


def diff_states(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, Any]:
    """Cambiamenti tra due snapshot, con severità. Vuoto = nessun cambio."""
    changes: list[dict[str, Any]] = []

    def add(severity: str, kind: str, detail: str) -> None:
        changes.append({"severity": severity, "kind": kind, "detail": detail})

    if old.get("verdict") != new.get("verdict") or old.get("score") != new.get("score"):
        add(
            "alta",
            "verdetto",
            f"verdetto {old.get('verdict')} ({old.get('score')}) -> "
            f"{new.get('verdict')} ({new.get('score')})",
        )
    for label, key, sev_new, sev_gone in (
        ("finding", "finding_codes", "alta", "media"),
        ("avvisi regolatori", "regulator_warnings", "alta", "media"),
        ("sottodomini", "subdomains", "media", "bassa"),
        ("email sul sito", "emails", "media", "bassa"),
        ("telefoni sul sito", "phones", "media", "bassa"),
        ("ID analytics", "analytics_ids", "media", "bassa"),
        ("nameserver", "nameservers", "media", "media"),
    ):
        old_set, new_set = set(_strings(old.get(key))), set(_strings(new.get(key)))
        for item in sorted(new_set - old_set):
            add(sev_new, key, f"nuovo in {label}: {item}")
        for item in sorted(old_set - new_set):
            add(sev_gone, key, f"scomparso da {label}: {item}")
    for label, key, severity in (
        ("IP risolto", "resolved_ip", "media"),
        ("registrar WHOIS", "whois_registrar", "media"),
        ("scadenza dominio", "whois_expires", "bassa"),
        ("scadenza certificato", "cert_not_after", "bassa"),
        ("emittente certificato", "cert_issuer", "media"),
        ("contenuto homepage (hash)", "homepage_hash", "media"),
    ):
        if old.get(key) != new.get(key) and (old.get(key) or new.get(key)):
            add(severity, key, f"{label}: {old.get(key)} -> {new.get(key)}")
    old_company = _mapping(old.get("company_snapshot"))
    new_company = _mapping(new.get("company_snapshot"))
    if bool(old_company) != bool(new_company):
        add(
            "bassa", "company_snapshot",
            "baseline societaria assente in uno snapshot: confronto "
            "soci/amministratori non disponibile, nessuna cessazione dedotta",
        )
    elif old_company and new_company:
        old_people = set(_strings(old_company.get("people_signatures")))
        new_people = set(_strings(new_company.get("people_signatures")))
        for signature in sorted(new_people - old_people):
            add(
                "media", "company_people",
                f"nuova voce socio/amministratore nel registro: {signature}",
            )
        for signature in sorted(old_people - new_people):
            add(
                "media", "company_people",
                "voce socio/amministratore non piu' presente nella scheda "
                f"confrontata: {signature} (cessazione non provata: "
                "verificare copertura/fonte)",
            )
        old_companies = {
            json.dumps(item, sort_keys=True, default=str)
            for item in old_company.get("companies") or []
            if isinstance(item, Mapping)
        }
        new_companies = {
            json.dumps(item, sort_keys=True, default=str)
            for item in new_company.get("companies") or []
            if isinstance(item, Mapping)
        }
        if old_companies != new_companies and (old_companies or new_companies):
            add(
                "media", "company_registry",
                "scheda societaria cambiata (nome/stato/indirizzo/"
                "capitale/attivita'): verificare registro ufficiale",
            )
    order = {"alta": 0, "media": 1, "bassa": 2}
    changes.sort(key=lambda c: order.get(c["severity"], 3))
    return {
        "target": new.get("target") or old.get("target"),
        "previous_scan": old.get("scanned_at"),
        "current_scan": new.get("scanned_at"),
        "changed": bool(changes),
        "changes": changes,
    }


def render_watch_diff(diff: Mapping[str, Any]) -> str:
    lines = [f"WATCH {diff.get('target')}: confronto con la scansione precedente"]
    if not diff.get("changed"):
        lines.append("  nessun cambiamento rilevato.")
        return "\n".join(lines)
    for change in diff.get("changes") or []:
        lines.append(f"  [{change['severity']}] {change['detail']}")
    return "\n".join(lines)
