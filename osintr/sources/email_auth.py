"""Postura di autenticazione email di un dominio (DNS pubblico, senza chiave).

Legge MX, SPF, DMARC, MTA-STS, TLS-RPT, CAA e BIMI dai record DNS
pubblici. DKIM non e' determinabile dal solo dominio: il selettore e'
scelto dal mittente e senza un messaggio (o il selettore) non esiste
un record da interrogare; viene dichiarato, mai indovinato con
selettori comuni.

Un'assenza e' tale solo se il resolver risponde in modo definitivo
(NXDOMAIN/NoAnswer o DoH senza Answer). Timeout e guasti del resolver
sono lacune di copertura in ``coverage_errors``, mai assenze.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Sequence

Resolver = Callable[[str, str, float], Sequence[str]]



def _query(
    resolver: Resolver, name: str, record_type: str, timeout: float,
    errors: list[str],
) -> list[str] | None:
    """Record o [] se assenza definitiva; None se lacuna di copertura."""
    try:
        return [str(v).strip() for v in resolver(name, record_type, timeout) if str(v).strip()]
    except Exception as exc:
        kind = type(exc).__name__
        if kind in ("NXDOMAIN", "NoAnswer"):
            return []
        errors.append(f"{name} {record_type}: {kind}: {exc}")
        return None


def _tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def _parse_spf(records: list[str] | None, issues: list[dict[str, Any]]) -> dict[str, Any]:
    spf = [r for r in records or [] if r.lower().startswith("v=spf1")]
    out: dict[str, Any] = {"records": spf, "present": bool(spf)}
    if records is None:
        out["coverage"] = "non verificabile"
        return out
    if len(spf) > 1:
        issues.append({"code": "spf_multiple", "severity": "low",
                       "detail": f"{len(spf)} record SPF: RFC 7208 ne ammette uno, i ricevitori possono dare permerror"})
    if not spf:
        return out
    record = spf[0]
    mechanisms = record.split()[1:]
    lookups = sum(
        1 for m in mechanisms
        if re.match(r"^[+\-~?]?(include|a|mx|ptr|exists)([:/]|$)", m.lower())
        or m.lower().startswith("redirect=")
    )
    out["dns_lookup_mechanisms"] = lookups
    out["includes"] = [m.split(":", 1)[1] for m in mechanisms if m.lower().lstrip("+-~?").startswith("include:")]
    all_mech = next((m.lower() for m in mechanisms if re.fullmatch(r"[+\-~?]?all", m.lower())), None)
    out["all_mechanism"] = all_mech
    if all_mech in ("+all", "all", "?all"):
        issues.append({"code": "spf_permissive", "severity": "low",
                       "detail": f"SPF termina con {all_mech}: chiunque puo' risultare autorizzato a inviare per il dominio"})
    if lookups > 10:
        issues.append({"code": "spf_lookup_limit", "severity": "low",
                       "detail": f"SPF dichiara {lookups} meccanismi con lookup DNS (limite RFC 7208: 10, oltre permerror)"})
    return out


def _parse_dmarc(records: list[str] | None, issues: list[dict[str, Any]]) -> dict[str, Any]:
    dmarc = [r for r in records or [] if r.lower().startswith("v=dmarc1")]
    out: dict[str, Any] = {"records": dmarc, "present": bool(dmarc)}
    if records is None:
        out["coverage"] = "non verificabile"
        return out
    if len(dmarc) > 1:
        issues.append({"code": "dmarc_multiple", "severity": "low",
                       "detail": f"{len(dmarc)} record DMARC: la policy va ignorata dai ricevitori"})
        return out
    if not dmarc:
        return out
    tags = _tags(dmarc[0])
    out["tags"] = tags
    policy = tags.get("p", "").lower()
    out["policy"] = policy or None
    if policy not in ("none", "quarantine", "reject"):
        issues.append({"code": "dmarc_invalid", "severity": "low",
                       "detail": "record DMARC senza policy p valida (none/quarantine/reject)"})
    elif policy == "none":
        issues.append({"code": "dmarc_none", "severity": "low",
                       "detail": "DMARC p=none: solo monitoraggio, nessuna protezione anti-spoofing applicata"})
    pct = tags.get("pct")
    if pct is not None:
        try:
            out["pct"] = int(pct)
            if int(pct) < 100:
                issues.append({"code": "dmarc_pct_low", "severity": "info",
                               "detail": f"DMARC applicato al {pct}% dei messaggi (pct<100)"})
        except ValueError:
            issues.append({"code": "dmarc_invalid", "severity": "low",
                           "detail": f"DMARC pct non numerico: {pct!r}"})
    return out


def email_auth_posture(domain: str, resolver: Resolver, timeout: float = 8.0) -> dict[str, Any]:
    """Postura email completa; ``issues`` solo da assenze definitive."""
    domain = domain.strip().lower().rstrip(".")
    errors: list[str] = []
    issues: list[dict[str, Any]] = []
    mx = _query(resolver, domain, "MX", timeout, errors)
    txt = _query(resolver, domain, "TXT", timeout, errors)
    dmarc_txt = _query(resolver, f"_dmarc.{domain}", "TXT", timeout, errors)
    mta_txt = _query(resolver, f"_mta-sts.{domain}", "TXT", timeout, errors)
    tls_txt = _query(resolver, f"_smtp._tls.{domain}", "TXT", timeout, errors)
    bimi_txt = _query(resolver, f"default._bimi.{domain}", "TXT", timeout, errors)
    caa = _query(resolver, domain, "CAA", timeout, errors)

    mx_hosts = []
    null_mx = False
    for record in mx or []:
        parts = record.split()
        host = parts[-1].rstrip(".").lower() if parts else ""
        if host in ("", "."):
            null_mx = True
        elif host:
            mx_hosts.append(host)
    mail_capable = bool(mx_hosts)
    spf = _parse_spf(txt, issues)
    dmarc = _parse_dmarc(dmarc_txt, issues)
    if mail_capable and txt is not None and not spf["present"]:
        issues.append({"code": "spf_missing", "severity": "low",
                       "detail": "dominio con MX ma nessun record SPF"})
    if (mail_capable or spf["present"]) and dmarc_txt is not None and not dmarc["present"]:
        issues.append({"code": "dmarc_missing", "severity": "low",
                       "detail": "nessun record DMARC: il dominio puo' essere spoofato senza policy dichiarata"})

    mta = [r for r in mta_txt or [] if r.lower().startswith("v=stsv1")]
    tls_rpt = [r for r in tls_txt or [] if r.lower().startswith("v=tlsrptv1")]
    bimi = [r for r in bimi_txt or [] if r.lower().startswith("v=bimi1")]
    caa_tags: dict[str, list[str]] = {}
    for record in caa or []:
        match = re.match(r'\d+\s+(issuewild|issue|iodef)\s+"?([^"\s]+)', record)
        if match:
            caa_tags.setdefault(match.group(1), []).append(match.group(2))
    if mail_capable and mta_txt is not None and not mta:
        issues.append({"code": "mta_sts_missing", "severity": "info",
                       "detail": "nessun MTA-STS: consegna TLS verso gli MX non forzata da policy"})
    if caa is not None and not caa:
        issues.append({"code": "caa_missing", "severity": "info",
                       "detail": "nessun record CAA: qualsiasi CA puo' emettere certificati per il dominio"})
    return {
        "domain": domain,
        "mx": mx_hosts,
        "null_mx": null_mx,
        "mail_capable": mail_capable,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": {"determinable": False,
                 "note": "selettore DKIM non ricavabile dal solo dominio: serve un messaggio o il selettore dichiarato"},
        "mta_sts": {"present": bool(mta), "records": mta},
        "tls_rpt": {"present": bool(tls_rpt), "records": tls_rpt},
        "bimi": {"present": bool(bimi), "records": bimi},
        "caa": {"present": bool(caa), "records": caa or [], "tags": caa_tags},
        "issues": issues,
        "coverage_errors": errors,
        "_source": "record DNS pubblici (MX/TXT/CAA), senza chiave",
    }


def email_auth_finding(data: Any) -> dict[str, Any] | None:
    """Un solo finding aggregato debole per i problemi low (mai stacking)."""
    if not isinstance(data, dict):
        return None
    low = [i for i in data.get("issues") or [] if isinstance(i, dict) and i.get("severity") == "low"]
    if not low:
        return None
    return {
        "code": "EMAIL_AUTH_WEAK", "severity": "low", "confidence": "high",
        "kind": "fact", "area": "domain", "basis": "email_auth",
        "title": "Autenticazione email debole o assente",
        "detail": "; ".join(str(i.get("detail")) for i in low)
        + ". Segnale tecnico debole: facilita lo spoofing, non prova una frode.",
        "params": {"issue_codes": [str(i.get("code")) for i in low]},
    }
