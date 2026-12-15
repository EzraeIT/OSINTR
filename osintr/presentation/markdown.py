"""Markdown projection of a persisted scan result (readable in any notes app)."""

from __future__ import annotations

import re
from typing import Any

from ..analysis.verdict import compute_verdict


def _md_kv(label, value):
    if value in (None, "", [], {}):
        return None
    if isinstance(value, (list, tuple)):
        if not value:
            return None
        return f"- **{label}**: {', '.join(str(v) for v in value)}"
    if isinstance(value, dict):
        return None
    return f"- **{label}**: {value}"


def generate_markdown_report(data: dict[str, Any]) -> str:
    """Converte un report JSON (di qualsiasi tipo di target) in un Markdown leggibile,
    pensato per essere aperto in qualsiasi app note (incluso Obsidian) o convertito
    in altro formato in seguito, senza dipendenze esterne."""
    target = data.get("target", "?")
    ttype = data.get("type", "?")
    lines = [
        f"# Report OSINT — {target}",
        "",
        f"*Tipo: {ttype} · generato: {data.get('scanned_at', '?')}*",
        "",
    ]

    # Verdetto ricalcolato sempre dai dati che si stanno mostrando:
    # compute_verdict e' deterministico sul report e il verdetto
    # salvato puo' precedere l'arrivo dei finding di sito (persistiti
    # dopo la scansione). Ricalcolare qui garantisce che il Markdown
    # sia coerente con i dati del file, anche per report vecchi.
    verdict = compute_verdict(data)
    if isinstance(verdict, dict) and verdict.get("verdict"):
        lines.append("## Verdetto")
        lines.append(
            f"**{verdict['verdict']}** (punteggio rischio "
            f"{verdict.get('score', '?')}/100)"
        )
        for reason in verdict.get("reasons") or []:
            lines.append(f"- {reason}")
        lines.append("")

    if ttype == "domain":
        lines.append("## Infrastruttura")
        ip = data.get("ip_info", {})
        if isinstance(ip, dict):
            lines.append(_md_kv("IP", ip.get("resolved_ip")))
            lines.append(_md_kv("Hosting/ISP", ip.get("isp") or ip.get("org")))
            lines.append(_md_kv("Paese", ip.get("country")))
        w = data.get("whois", {})
        if isinstance(w, dict) and w.get("raw"):
            m = re.search(r"(?im)^owner:\s*(.+)$", w["raw"])
            if m:
                lines.append(_md_kv("WHOIS owner", m.group(1).strip()))
        lines.append("")

        hf = data.get("http_fingerprint", {})
        if isinstance(hf, dict):
            lines.append("## Sito")
            lines.append(_md_kv("Server", hf.get("server_header")))
            lines.append(_md_kv("Tecnologie rilevate", hf.get("technologies")))
            lines.append(_md_kv("Email trovate", hf.get("emails_found")))
            lines.append(_md_kv("Telefoni trovati", hf.get("phones_found")))
            sl = hf.get("social_links_found", {})
            if sl:
                for platform, handles in sl.items():
                    lines.append(_md_kv(f"Social ({platform})", handles))
            lines.append("")

        dca = data.get("discovered_company_analysis", {})
        if isinstance(dca, dict) and (dca.get("cnpj") or dca.get("piva")):
            lines.append("## Entità societarie trovate")
            for cnpj_num, info in dca.get("cnpj", {}).items():
                reg = info.get("registry", {})
                lines.append(f"### CNPJ {cnpj_num}")
                lines.append(_md_kv("Ragione sociale", reg.get("razao_social")))
                lines.append(_md_kv("Situazione", reg.get("situacao_cadastral")))
                admins = [
                    s.get("nome")
                    for s in reg.get("socios", [])
                    if "administrador" in (s.get("qualificacao") or "").lower()
                ]
                lines.append(_md_kv("Amministratori", admins))
            lines.append("")

        sim = data.get("similar_domains", {})
        if isinstance(sim, dict) and sim.get("registered_found"):
            lines.append("## Domini simili registrati (typosquat)")
            for r in sim["registered_found"]:
                lines.append(f"- {r['domain']} (IP {r.get('resolved_ip')})")
            lines.append("")

        dw = data.get("darkweb", {})
        if isinstance(dw, dict) and dw.get("count"):
            lines.append(
                f"## Dark web / leak\n{dw['count']} riscontri trovati (IntelligenceX)\n"
            )

        tg = data.get("telegram", {})
        dc = tg.get("direct_handle_check", {}) if isinstance(tg, dict) else {}
        if dc.get("page_found"):
            lines.append("## Telegram")
            lines.append(_md_kv("Canale", dc.get("url")))
            lines.append(_md_kv("Titolo", dc.get("channel_title")))
            lines.append("")

    elif ttype == "email":
        hh = data.get("holehe", {})
        if isinstance(hh, dict):
            lines.append("## Holehe")
            lines.append(_md_kv("Servizi trovati", hh.get("found_on")))
            lines.append("")
        mc = data.get("modern_checks", {})
        if isinstance(mc, dict):
            lines.append("## Controlli aggiuntivi")
            grav = mc.get("gravatar", {})
            if grav.get("found"):
                lines.append(_md_kv("Gravatar", grav.get("profile_url")))
            breach = mc.get("breaches", {})
            if breach.get("found_in_breaches"):
                lines.append(_md_kv("Breach trovati", breach.get("breach_count")))
            lines.append("")

    elif ttype == "phone":
        pa = data.get("phone_analysis", {})
        if isinstance(pa, dict):
            lines.append("## Analisi numero")
            lines.append(_md_kv("Regione", pa.get("region")))
            lines.append(_md_kv("Operatore", pa.get("carrier")))
            lines.append(_md_kv("Tipo linea", pa.get("line_type")))
            lines.append(_md_kv("Numero business", pa.get("likely_business_number")))
            lines.append("")

    elif ttype in ("cnpj", "piva"):
        cr = data.get("company_registry", {})
        if isinstance(cr, dict):
            lines.append("## Registro societario")
            lines.append(
                _md_kv("Ragione sociale", cr.get("razao_social") or cr.get("name"))
            )
            lines.append(
                _md_kv("Situazione", cr.get("situacao_cadastral") or cr.get("valid"))
            )
            admins = [
                s.get("nome")
                for s in cr.get("socios", [])
                if "administrador" in (s.get("qualificacao") or "").lower()
            ]
            if admins:
                lines.append(_md_kv("Amministratori", admins))
            lines.append("")

    # sintesi AI, se presente, sempre in fondo
    ga = data.get("gemini_analysis", {})
    if isinstance(ga, dict) and ga.get("analysis"):
        lines.append("## Sintesi AI")
        provider = ga.get("provider")
        model = ga.get("model_used")
        if provider or model:
            lines.append(
                f"*Analisi generata da {provider or 'sconosciuto'}"
                + (f" (modello {model})" if model else "")
                + ".*"
            )
        lines.append(ga["analysis"])
        lines.append("")

    ai_insights = data.get("ai_insights", {})
    if isinstance(ai_insights, dict) and ai_insights:
        from ..analysis.ai_insights import render_ai_section

        lines.append("## Sintesi AI — spiegazione/entita'/pivot (consultiva)")
        lines.append(render_ai_section(ai_insights))
        lines.append("")

    statuses = data.get("source_status") or {}
    errors = data.get("errors") or []
    if statuses or errors:
        lines.extend(["## Stato delle fonti", ""])
        for source, status in statuses.items():
            if isinstance(status, dict):
                detail = status.get("error") or status.get("reason") or ""
                lines.append(
                    f"- **{source}**: {status.get('status', 'unknown')}"
                    + (f" — {detail}" if detail else "")
                )
        for error in errors:
            if isinstance(error, dict):
                lines.append(
                    f"- **Errore {error.get('source', 'source')}**: "
                    f"{error.get('message', error.get('error', ''))}"
                )
        lines.append("")

    return "\n".join(line for line in lines if line is not None)
