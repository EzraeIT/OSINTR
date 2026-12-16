"""Adapt persisted scan_domain results to forensic cases and PDF sections.

Uses the data already collected by the domain scanner (CT/subdomains, Wayback,
typosquats, IP, ports, TLS, breaches, sanctions, company registries) to:

* add INF_* findings to the risk matrix;
* add the "infrastructure, history and related networks" PDF sections;
* optionally re-run the passive forensic analyses (JavaScript, returns,
  multi-chain addresses, on-chain flows) and merge them into the same case.

case_from_scan_offline never calls a source: a saved scan is the complete
input for regeneration, and unavailable checks stay visible.
"""

from __future__ import annotations
from osintr.analysis.html_text import html_to_text

import re
from datetime import date, datetime, timezone
from typing import Any, Callable, Optional

from ..analysis.entities import find_company_mentions, incorporation_findings
from ..analysis.watchlist import assess_watchlist_matches
from ..analysis.web import SECURITY_HEADERS, _cookie_issues
from ..domain.findings import Finding
from .forensic_case import ForensicCase, finalize_case

RISKY_PORTS = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}


def _d(x) -> dict:
    return x if isinstance(x, dict) else {}


def _l(x) -> list:
    return x if isinstance(x, list) else []


def _ok(x) -> bool:
    """Un blocco di scansione utilizzabile (non errore, non 'skipped')."""
    return isinstance(x, dict) and not x.get("error") and not x.get("skipped")


def _mask_email(e: str) -> str:
    user, _, dom = e.partition("@")
    return (user[:2] + "***@" + dom) if dom else e


# --------------------------------------------------------------------------- estrazione dai dati dello script
def collect_crypto(data: dict) -> list[str]:
    hf, ap = _d(data.get("http_fingerprint")), _d(data.get("additional_pages"))
    out: list[str] = []
    for src in (_d(hf.get("crypto_addresses_found")), _d(ap.get("crypto_found"))):
        for vals in src.values():
            for a in _l(vals):
                if a not in out:
                    out.append(a)
    return out


def company_from_scan(data: dict) -> dict:
    """Primo identificativo societario trovato: {'vat','country','company','incorporated','registry'}."""
    comp = _d(data.get("discovered_company_analysis"))
    for piva, blk in _d(comp.get("piva")).items():
        reg = _d(blk.get("registry"))
        cc = piva[:2].upper()
        return {
            "vat": piva,
            "country": cc,
            "company": reg.get("name"),
            "incorporated": None,
            "registry": reg,
            "sanctions": _d(blk.get("sanctions_screening")),
        }
    for cnpj, blk in _d(comp.get("cnpj")).items():
        reg = _d(blk.get("registry"))
        inc = reg.get("data_inicio_atividade")
        return {
            "vat": re.sub(r"\D", "", cnpj),
            "country": "BR",
            "company": reg.get("razao_social"),
            "incorporated": inc[:10]
            if isinstance(inc, str) and re.match(r"\d{4}-\d{2}-\d{2}", inc)
            else None,
            "registry": reg,
            "sanctions": _d(blk.get("sanctions_screening")),
        }
    return {}


# --------------------------------------------------------------------------- finding INF_*
def scan_findings(data: dict, lang: str = "it") -> list[Finding]:
    fs: list[Finding] = []
    ip = _d(data.get("ip_info")).get("resolved_ip")

    wb = _d(data.get("wayback"))
    if (
        wb
        and not wb.get("has_any_snapshot")
        and wb.get("coverage") == "complete"
        and "_available_api_error" not in wb
        and "_cdx_api_error" not in wb
        and not wb.get("_errors")
    ):
        fs.append(
            Finding(
                "INF_NO_WAYBACK",
                "low",
                "medium",
                "fact",
                "domain",
                "Wayback Machine / CDX",
                {},
            )
        )

    subs = _d(data.get("subdomains"))
    if _ok(subs) and subs.get("count"):
        fs.append(
            Finding(
                "INF_SUBDOMAINS",
                "info",
                "high",
                "fact",
                "web",
                "Certificate Transparency (crt.sh)",
                {"count": subs["count"]},
            )
        )

    sim = _d(data.get("similar_domains"))
    reg = [x for x in _l(sim.get("registered_found")) if isinstance(x, dict)]
    if reg:
        names = ", ".join(x.get("domain", "") for x in reg[:4])
        fs.append(
            Finding(
                "INF_TYPO_REGISTERED",
                "low",
                "low",
                "interpretation",
                "domain",
                "Risoluzione DNS delle varianti",
                {
                    "count": len(reg),
                    "checked": sim.get("permutations_checked", "n/d"),
                    "examples": names,
                },
            )
        )
        same = [x["domain"] for x in reg if ip and x.get("resolved_ip") == ip]
        if same:
            fs.append(
                Finding(
                    "INF_TYPO_SAME_IP",
                    "medium",
                    "medium",
                    "interpretation",
                    "domain",
                    "Risoluzione DNS delle varianti",
                    {"examples": ", ".join(same[:4])},
                )
            )

    rip = _d(data.get("reverse_ip"))
    n = rip.get("count") or 0
    if _ok(rip) and 0 < n <= 15:
        fs.append(
            Finding(
                "INF_RELATED_DOMAINS",
                "low",
                "low",
                "interpretation",
                "domain",
                "Reverse IP (HackerTarget)",
                {
                    "count": n,
                    "examples": ", ".join(_l(rip.get("co_hosted_domains"))[:4]),
                },
            )
        )

    ab = _d(data.get("abuseipdb"))
    score = ab.get("abuse_confidence_score")
    if _ok(ab) and isinstance(score, (int, float)) and score >= 25:
        fs.append(
            Finding(
                "INF_ABUSE_IP",
                "high" if score >= 75 else "medium",
                "medium",
                "fact",
                "web",
                "AbuseIPDB",
                {"score": score, "reports": ab.get("total_reports", "n/d")},
            )
        )

    ports = _d(data.get("exposed_ports"))
    if not _l(ports.get("open_ports")):
        # Fallback: le porte Shodan (API) quando il blocco InternetDB manca.
        shodan = _d(_d(data.get("additional_scan_engines")).get("shodan"))
        ports = {"open_ports": _l(shodan.get("open_ports"))}
    risky = sorted(p for p in _l(ports.get("open_ports")) if p in RISKY_PORTS)
    if risky:
        fs.append(
            Finding(
                "INF_EXPOSED_PORTS",
                "low",
                "medium",
                "fact",
                "web",
                "Shodan InternetDB (passivo)",
                {"ports": ", ".join(f"{p}/{RISKY_PORTS[p]}" for p in risky)},
            )
        )

    kv = _d(data.get("known_vulnerabilities"))
    if kv.get("total_cves_found"):
        fs.append(
            Finding(
                "INF_KNOWN_CVES",
                "low",
                "low",
                "interpretation",
                "web",
                "NVD (NIST)",
                {
                    "count": kv["total_cves_found"],
                    "software": ", ".join(map(str, _l(kv.get("signals_checked"))[:3])),
                },
            )
        )

    contacts = _d(data.get("discovered_contacts_analysis"))
    breached = [
        e
        for e, blk in _d(contacts.get("emails")).items()
        if _d(_d(blk).get("breaches")).get("found_in_breaches")
    ]
    if breached:
        fs.append(
            Finding(
                "INF_BREACHED_EMAIL",
                "info",
                "medium",
                "fact",
                "web",
                "XposedOrNot",
                {"count": len(breached), "total": len(_d(contacts.get("emails")))},
            )
        )

    dw = _d(data.get("darkweb"))
    if _ok(dw) and dw.get("count"):
        fs.append(
            Finding(
                "INF_DARKWEB_HITS",
                "low",
                "low",
                "fact",
                "web",
                "IntelligenceX",
                {"count": dw["count"]},
            )
        )

    comp = company_from_scan(data)
    sm = _d(comp.get("sanctions"))
    if sm.get("match_count"):
        assessed = sm
        if "classification_counts" not in sm:
            # Report salvati prima di v0.18.29: riclassifica offline,
            # mai punti automatici per il solo match_count fuzzy.
            assessed = assess_watchlist_matches(
                str(comp.get("company") or ""),
                [m for m in _l(sm.get("matches")) if isinstance(m, dict)],
                country=comp.get("country"),
                entity_type="organizzazione",
                identifiers=(
                    [{"type": "vat", "value": comp.get("vat"),
                      "country": comp.get("country")}] if comp.get("vat") else None
                ),
            )
        matches = _l(assessed.get("matches"))
        srcs = sorted({
            str(m.get("source")) for m in matches
            if isinstance(m, dict) and m.get("source")
        })
        points = int(assessed.get("points") or 0)
        fs.append(
            Finding(
                "INF_SANCTIONS_NAME",
                "high" if points >= 15 else "medium" if points >= 5 else "low" if points else "info",
                "medium" if points else "low",
                "interpretation",
                "entity",
                "Consolidated Screening List (trade.gov)",
                {
                    "name": comp.get("company") or "n/d",
                    "count": assessed.get("match_count") or len(matches),
                    "sources": ", ".join(srcs),
                    "classification": assessed.get("strongest_classification"),
                    "category": assessed.get("strongest_category"),
                    "watchlist_points": points,
                    "identity_assertion": False,
                },
            )
        )

    # Red flag di contenuto (homepage gia' scaricata, strutturate in
    # http_fingerprint.content_red_flags): finding propri, pesi in
    # VERDICT_RULES.md. Singoli deboli: un login clienti non e' una
    # truffa; conta la combinazione arbitraggio+area clienti+noindex.
    fp = _d(data.get("http_fingerprint"))
    flags = _d(fp.get("content_red_flags"))
    robots = _d(data.get("robots_sitemap"))
    if flags.get("noindex") or flags.get("robots_disallow_all") or (
        robots.get("disallow_all") is True
    ):
        fs.append(
            Finding(
                "WEB_NOINDEX",
                "medium",
                "high",
                "fact",
                "web",
                "Homepage (meta robots / header / robots.txt)",
                {
                    "meta_robots": flags.get("meta_robots") or "n/d",
                },
            )
        )
    if flags.get("client_area"):
        fs.append(
            Finding(
                "WEB_CLIENT_AREA",
                "low",
                "high",
                "fact",
                "web",
                "Homepage (testo/link)",
                {
                    "evidence": "; ".join(
                        flags.get("client_area_evidence") or []
                    )[:200]
                    or "area clienti/piattaforma dichiarata",
                },
            )
        )
    if flags.get("crypto_arbitrage"):
        fs.append(
            Finding(
                "WEB_CRYPTO_ARBITRAGE",
                "medium",
                "high",
                "fact",
                "web",
                "Homepage (testo)",
                {
                    "evidence": "; ".join(
                        flags.get("crypto_arbitrage_evidence") or []
                    )[:200],
                },
            )
        )
    if flags.get("return_promise"):
        fs.append(
            Finding(
                "WEB_RETURN_PROMISE",
                "high",
                "high",
                "fact",
                "web",
                "Homepage (testo)",
                {
                    "evidence": "; ".join(
                        flags.get("return_promise_evidence") or []
                    )[:200],
                },
            )
        )
    # Homepage archiviata: finding separati, peso ridotto per eta' nel
    # verdetto; mai presentati come contenuto attuale.
    archived = _d(data.get("archived_homepage"))
    if archived.get("available") is True and not flags:
        aflags = _d(archived.get("content_red_flags"))
        basis = (
            f"Homepage archiviata {archived.get('source_label') or archived.get('source')} "
            f"{archived.get('snapshot_date') or 'data n/d'} "
            f"({archived.get('age_label') or 'eta n/d'}): non prova il contenuto attuale"
        )
        params = {
            "age_days": archived.get("age_days"),
            "snapshot_date": archived.get("snapshot_date"),
            "source": archived.get("source"),
            "snapshot_url": archived.get("snapshot_url"),
        }
        for flag, code, severity in (
            ("noindex", "ARCHIVED_WEB_NOINDEX", "medium"),
            ("client_area", "ARCHIVED_WEB_CLIENT_AREA", "low"),
            ("crypto_arbitrage", "ARCHIVED_WEB_CRYPTO_ARBITRAGE", "medium"),
            ("return_promise", "ARCHIVED_WEB_RETURN_PROMISE", "high"),
        ):
            if aflags.get(flag):
                fs.append(Finding(code, severity, "medium", "fact", "web", basis, dict(params)))
    return fs


# --------------------------------------------------------------------------- sezioni extra del PDF
def extra_sections(data: dict, lang: str = "it") -> list[dict]:
    it = lang == "it"

    def t(a: str, b: str) -> str:
        return a if it else b

    secs: list[dict] = []

    # --- rete / infrastruttura
    rows = []
    ipi = _d(data.get("ip_info"))
    if ipi.get("resolved_ip"):
        loc = ", ".join(
            x for x in (ipi.get("city"), ipi.get("regionName"), ipi.get("country")) if x
        )
        rows.append(
            [t("Indirizzo IP", "IP address"), f"{ipi['resolved_ip']}  ({loc or 'n/d'})"]
        )
        rows.append(
            [
                t("Operatore / ASN", "Provider / ASN"),
                f"{ipi.get('isp') or ipi.get('org') or 'n/d'}  /  {ipi.get('as') or 'n/d'}",
            ]
        )
    ptr = _d(data.get("reverse_dns")).get("ptr_hostname")
    if ptr:
        rows.append(["PTR", ptr])
    ssl_ = _d(data.get("ssl"))
    if _ok(ssl_) and ssl_.get("not_before"):
        issuer = (
            _d(ssl_.get("issuer")).get("organizationName")
            or _d(ssl_.get("issuer")).get("commonName")
            or "n/d"
        )
        rows.append(
            [
                t("Certificato TLS", "TLS certificate"),
                f"{issuer}; {t('valido dal', 'valid from')} {ssl_['not_before']} {t('al', 'to')} {ssl_.get('not_after', 'n/d')}; "
                f"{len(_l(ssl_.get('san_domains')))} SAN",
            ]
        )
    ports = _d(data.get("exposed_ports"))
    if ports.get("found"):
        rows.append(
            [
                t("Porte note a Shodan", "Ports known to Shodan"),
                ", ".join(map(str, _l(ports.get("open_ports")))) or "-",
            ]
        )
        if ports.get("cpes"):
            rows.append(
                [
                    t("Software rilevato", "Detected software"),
                    ", ".join(_l(ports["cpes"])[:5]),
                ]
            )
    ab = _d(data.get("abuseipdb"))
    if _ok(ab):
        rows.append(
            [
                "AbuseIPDB",
                f"{t('punteggio', 'score')} {ab.get('abuse_confidence_score')}, "
                f"{ab.get('total_reports')} {t('segnalazioni (90 gg)', 'reports (90 d)')}",
            ]
        )
    if rows:
        secs.append(
            {
                "title": t("Rete e infrastruttura", "Network and infrastructure"),
                "cols": [t("Elemento", "Item"), t("Valore", "Value")],
                "rows": rows,
                "note": t(
                    "Dati passivi da fonti pubbliche; nessuna scansione attiva verso il target.",
                    "Passive data from public sources; no active scanning of the target.",
                ),
            }
        )

    # --- sottodomini + wayback
    rows = []
    subs = _d(data.get("subdomains"))
    if _ok(subs) and subs.get("subdomains"):
        lst = _l(subs["subdomains"])
        rows.append(
            [
                t("Sottodomini nei log CT", "Subdomains in CT logs"),
                f"{subs.get('count', len(lst))}: "
                + ", ".join(lst[:15])
                + (" ..." if len(lst) > 15 else ""),
            ]
        )
    wb = _d(data.get("wayback"))
    if wb:
        snap = _d(wb.get("latest_snapshot")).get("timestamp")
        hist = _l(wb.get("sample_history"))
        if wb.get("has_any_snapshot"):
            rows.append(
                [
                    "Wayback Machine",
                    f"{t('ultimo snapshot', 'latest snapshot')}: {snap or 'n/d'}; "
                    f"{t('primi snapshot', 'earliest snapshots')}: {', '.join(map(str, hist[:5])) or 'n/d'}",
                ]
            )
        elif wb.get("coverage") == "complete" and not wb.get("_errors"):
            rows.append(
                [
                    "Wayback Machine",
                    t("nessuno snapshot storico", "no historical snapshot"),
                ]
            )
        else:
            rows.append(
                [
                    "Wayback Machine",
                    t(
                        "copertura parziale/non disponibile: assenza non provata",
                        "partial/unavailable coverage: absence not proven",
                    ),
                ]
            )
        history = _d(wb.get("archive_history"))
        if history:
            rows.append(
                [
                    t("Versioni archiviate campionate", "Sampled archived versions"),
                    f"{history.get('captures_sampled', 'n/d')} "
                    f"({t('digest distinti', 'distinct digests')}: "
                    f"{history.get('distinct_digests', 'n/d')}); "
                    f"{history.get('first_capture_at') or 'n/d'} -> "
                    f"{history.get('last_capture_at') or 'n/d'}",
                ]
            )
        archived = _d(data.get("archived_homepage"))
        comparison = _d(archived.get("content_comparison"))
        if comparison:
            similarity = comparison.get("text_similarity")
            rows.append(
                [
                    t("Confronto snapshot", "Snapshot comparison"),
                    f"{comparison.get('classification') or 'n/d'}; "
                    f"{t('similarita testo', 'text similarity')}: "
                    f"{similarity if similarity is not None else 'n/d'}; "
                    f"{t('titolo cambiato', 'title changed')}: "
                    f"{_d(comparison.get('title')).get('changed', 'n/d')}",
                ]
            )
    if rows:
        secs.append(
            {
                "title": t("Cronologia e sottodomini", "History and subdomains"),
                "cols": [t("Fonte", "Source"), t("Esito", "Result")],
                "rows": rows,
                "note": t(
                    "L'assenza di storico è coerente con un sito recente, ma da sola non prova nulla.",
                    "A missing history fits a recent site, but proves nothing on its own.",
                ),
            }
        )

    # --- reti collegate
    rows = []
    sim = _d(data.get("similar_domains"))
    ip = ipi.get("resolved_ip")
    for x in _l(sim.get("registered_found"))[:10]:
        if isinstance(x, dict):
            rows.append(
                [
                    x.get("domain", ""),
                    f"{x.get('resolved_ip', '')}"
                    + (
                        t("  (stesso IP del target)", "  (same IP as target)")
                        if ip and x.get("resolved_ip") == ip
                        else ""
                    ),
                ]
            )
    rip = _d(data.get("reverse_ip"))
    if _ok(rip) and rip.get("co_hosted_domains") and (rip.get("count") or 0) <= 15:
        rows.append(
            [
                t("Altri domini sullo stesso IP", "Other domains on the same IP"),
                ", ".join(_l(rip["co_hosted_domains"])[:10]),
            ]
        )
    if rows:
        secs.append(
            {
                "title": t(
                    "Domini simili e reti collegate",
                    "Lookalike domains and related networks",
                ),
                "cols": [t("Dominio", "Domain"), "IP / " + t("nota", "note")],
                "rows": rows,
                "note": t(
                    f"Varianti controllate: {sim.get('permutations_checked', 'n/d')}. Una variante registrata non prova un "
                    "collegamento: va incrociata con registrant, nameserver e contenuti.",
                    f"Variants checked: {sim.get('permutations_checked', 'n/d')}. A registered variant does not prove a "
                    "link: cross-check registrant, nameservers and content.",
                ),
            }
        )

    # --- contatti, violazioni, sanzioni
    rows = []
    contacts = _d(data.get("discovered_contacts_analysis"))
    for e, blk in _d(contacts.get("emails")).items():
        b = _d(_d(blk).get("breaches"))
        if b.get("error"):
            res = t("controllo non riuscito", "check failed")
        elif b.get("found_in_breaches"):
            res = t(
                f"presente in {b.get('breach_count')} violazioni",
                f"found in {b.get('breach_count')} breaches",
            )
        else:
            res = t("non risulta in violazioni note", "not found in known breaches")
        rows.append([_mask_email(e), res])
    comp = company_from_scan(data)
    if comp:
        reg = _d(comp.get("registry"))
        status = reg.get("situacao_cadastral") or (
            "valida" if reg.get("valid") else None
        )
        if reg.get("valid") is not None and it:
            status = "valida" if reg.get("valid") else "NON valida"
        elif reg.get("valid") is not None:
            status = "valid" if reg.get("valid") else "NOT valid"
        rows.append(
            [
                t("Società trovata nel sito", "Company found on the site"),
                f"{comp.get('company') or 'n/d'} ({comp.get('vat')}), {status or 'n/d'}",
            ]
        )
        sm = _d(comp.get("sanctions"))
        if sm.get("skipped"):
            rows.append(
                [
                    t("Screening sanzioni", "Sanctions screening"),
                    t(
                        "non eseguito (chiave API mancante)",
                        "not run (missing API key)",
                    ),
                ]
            )
        elif "match_count" in sm:
            rows.append(
                [
                    t("Screening sanzioni", "Sanctions screening"),
                    t(
                        f"{sm['match_count']} candidati, classificazione "
                        f"{sm.get('strongest_classification') or 'da riclassificare'} "
                        f"({sm.get('points', 0)} punti, identita' non attribuita)",
                        f"{sm['match_count']} candidates, classification "
                        f"{sm.get('strongest_classification') or 'to reclassify'} "
                        f"({sm.get('points', 0)} points, identity not asserted)",
                    ),
                ]
            )
    dw = _d(data.get("darkweb"))
    if _ok(dw):
        rows.append(
            [
                "IntelligenceX",
                t(f"{dw.get('count', 0)} risultati", f"{dw.get('count', 0)} results"),
            ]
        )
    if rows:
        secs.append(
            {
                "title": t(
                    "Contatti, società e fonti di leak",
                    "Contacts, company and leak sources",
                ),
                "cols": [t("Elemento", "Item"), t("Esito", "Result")],
                "rows": rows,
                "note": t(
                    "Le email sono mascherate nel PDF. Una corrispondenza per nome nelle liste sanzioni può essere un falso positivo.",
                    "Emails are masked in the PDF. A name match in sanctions lists may be a false positive.",
                ),
            }
        )
    return secs


def case_from_scan(
    data: dict,
    builder: ForensicCase,
    *,
    lang: str = "it",
    tx: Optional[str] = None,
    tx_chain: str = "bsc",
    evidence: tuple = (),
    meta: Optional[dict] = None,
    etherscan_key: Optional[str] = None,
    save_dir: Optional[str] = None,
    country: Optional[str] = None,
    vat: Optional[str] = None,
    incorporated: Optional[str] = None,
    now: Optional[datetime] = None,
    discover: bool = True,
    progress: Optional[Callable[[str], None]] = None,
) -> dict:
    """Build the forensic case for a domain target, merging scan and extension data."""

    if data.get("type") != "domain":
        raise ValueError(
            "il rapporto PDF forense è disponibile per i target di tipo dominio"
        )
    domain = data["target"]
    comp = company_from_scan(data)
    document = builder.build(
        url=f"https://{domain}",
        addresses=tuple(collect_crypto(data)),
        tx=tx,
        tx_chain=tx_chain,
        company=comp.get("company"),
        country=country or comp.get("country"),
        vat=vat or comp.get("vat"),
        incorporated=incorporated or comp.get("incorporated"),
        evidence=evidence,
        meta=meta,
        etherscan_key=etherscan_key,
        save_dir=save_dir,
        now=now,
        lang=lang,
        discover=discover,
        progress=progress,
    )
    case = document.to_dict()
    existing = [Finding.from_dict(f) for f in case["findings"]]
    merged = [Finding(**{**f.to_dict(), "id": ""}) for f in existing]
    merged += scan_findings(data, lang)
    # Persistenza completa dei finding: il caso forense (analisi live di
    # sito/JS/economica + INF_*) vive altrimenti solo in memoria e il JSON
    # del target non lo contiene, quindi la rigenerazione offline perde i
    # finding "live-only" (caso qzxbank: cookie Wix, analisi JS). Il chiamante
    # (CLI) riscrive il JSON con questi finding dopo aver costruito il caso;
    # ``case_from_scan_offline`` li rilegge da ``site_findings``.
    data["site_findings"] = [f.to_dict() for f in merged]
    case["sources_used"].append(
        "Dati di scansione osintr (CT, Wayback, DNS, IP, porte, violazioni, registri)"
    )
    case["extra_sections"] = extra_sections(data, lang)
    case["scan_scanned_at"] = data.get("scanned_at")
    return finalize_case(case, merged)


def _visible_text_from_fingerprint(data: dict) -> str:
    """Testo visibile persistito (testo intero, poi campione HTML).

    ``_visible_text`` (da 2026-12-10) e' il testo della pagina; il vecchio
    ``_html_sample`` e' solo un frammento di 200 caratteri dell'``<head>``:
    da solo non prova l'assenza di un soggetto giuridico nel corpo.
    """

    hf = _d(data.get("http_fingerprint"))
    visible = str(hf.get("_visible_text") or "").strip()
    if visible:
        return visible
    sample = str(hf.get("_html_sample") or "")
    if not sample:
        return ""
    text = html_to_text(sample)
    return re.sub(r"\s+", " ", text).strip()


def _whois_created(data: dict) -> Optional[str]:
    """Data di registrazione del dominio (YYYY-MM-DD) dal WHOIS grezzo."""

    raw = str(_d(data.get("whois")).get("raw") or "")
    match = re.search(r"(?im)^created:\s*(\d{4})-?(\d{2})-?(\d{2})", raw)
    if not match:
        return None
    return f"{match.group(1)}-{match.group(2)}-{match.group(3)}"


def offline_site_findings(data: dict, lang: str = "it") -> list[Finding]:
    """Finding di sito ricostruibili dai dati persistiti (nessuna rete).

    Riproduce, quando i dati persistiti lo permettono, i finding che la
    scansione live aveva ricavato dal sito: ENT_NO_ENTITY (nessun soggetto
    giuridico nel testo visibile persistito), WEB_HEADERS_MISSING (header di
    sicurezza assenti), WEB_COOKIES (cookie senza attributi di sicurezza).
    Vale solo se il sito era raggiungibile (``status_code`` presente).

    Cookie: si leggono da ``http_fingerprint.cookies`` (tutti i Set-Cookie,
    da 2026-12-10) e, in fallback, da ``all_headers["set-cookie"]`` (un solo
    valore: il dict degli header ne collassa diversi). Nei JSON legacy
    (es. QZX) sopravvive solo il cookie Cloudflare ``__cf_bm``, che ha
    tutti gli attributi di sicurezza: i cookie Wix visti dal vivo
    (``ssr-caching`` ecc.) non sono nei dati persistiti e quel finding
    NON e' ricostruibile da quei JSON — va onestamente omesso, non inventato.
    """

    hf = _d(data.get("http_fingerprint"))
    if not hf.get("status_code"):
        return []
    findings: list[Finding] = []
    mentions = find_company_mentions(_visible_text_from_fingerprint(data))
    if not mentions.get("names") and not mentions.get("ids"):
        findings.append(
            Finding(
                "ENT_NO_ENTITY",
                "high",
                "medium-high",
                "fact",
                "entity",
                "Testo del sito",
                {},
            )
        )
    headers = {
        str(key).lower(): value for key, value in _d(hf.get("all_headers")).items()
    }
    missing = [
        label
        for header, label in SECURITY_HEADERS.items()
        if header not in headers
    ]
    if len(missing) >= 3:
        findings.append(
            Finding(
                "WEB_HEADERS_MISSING",
                "low",
                "high",
                "fact",
                "web",
                "Header HTTP",
                {"missing": ", ".join(missing)},
            )
        )
    persisted_cookies = hf.get("cookies")
    if isinstance(persisted_cookies, list) and persisted_cookies:
        cookies = [str(item) for item in persisted_cookies if str(item).strip()]
    else:
        set_cookie = headers.get("set-cookie")
        if isinstance(set_cookie, list):
            cookies = [str(item) for item in set_cookie]
        elif isinstance(set_cookie, str) and set_cookie:
            cookies = [set_cookie]
        else:
            cookies = []
    issues = _cookie_issues(cookies)
    if issues:
        findings.append(
            Finding(
                "WEB_COOKIES",
                "low",
                "high",
                "fact",
                "web",
                "Header HTTP",
                {"cookies": "; ".join(issues[:4])},
            )
        )
    return findings


def _persisted_site_findings(data: dict) -> list[Finding]:
    """Finding live persistiti nel JSON (``site_findings``), se presenti.

    Sono i finding del caso forense costruito dal vivo (analisi di sito,
    JS, economica + INF_*), salvati nel JSON del target da ``case_from_scan``
    + riscrittura del chiamante: sono autoritativi e hanno precedenza sui
    finding derivati, che vengono usati solo per i codici non gia' coperti.
    """

    findings: list[Finding] = []
    for item in _l(data.get("site_findings")):
        try:
            findings.append(Finding.from_dict(_d(item)))
        except (KeyError, TypeError, ValueError):
            continue
    return findings


def case_from_scan_offline(
    data: dict, *, lang: str = "it", meta: Optional[dict] = None
) -> dict:
    """Adapt an already persisted scan without invoking any source."""

    if not isinstance(data, dict) or data.get("type") != "domain":
        raise ValueError(
            "il rapporto PDF forense è disponibile solo per i target di tipo dominio"
        )
    target = data.get("target_normalized") or data.get("target") or "target"
    meta = dict(meta or {})
    meta.update(
        {
            "target": target,
            "target_url": f"https://{target}",
            "analysis_date": str(data.get("scanned_at", ""))[:10]
            or datetime.now(timezone.utc).date().isoformat(),
            "timezone": "UTC",
            "lang": lang,
            "report_version": "1.0",
        }
    )
    wallets = [
        {
            "label": "Indirizzo trovato nella scansione",
            "role": "scan",
            "address": addr,
            "snapshot": None,
            "reading": "Dati on-chain non interrogati durante la rigenerazione offline",
        }
        for addr in collect_crypto(data)
    ]
    case: dict[str, Any] = {
        "meta": meta,
        "findings": [],
        "manual_findings": [],
        "wallets": wallets,
        "flow": None,
        "victim_tx": None,
        "site": None,
        "domain": None,
        "entity": None,
        "evidence": [],
        "sources_used": ["Dati persistiti di scansione osintr (rigenerazione offline)"],
        "source_status": data.get("source_status", {}),
        "errors": data.get("errors", []),
        "extra_sections": extra_sections(data, lang),
        "scan_scanned_at": data.get("scanned_at"),
        "scan_data": data,
    }
    # Entità dal registro (la nota nel rapporto di rete mostra il nome della
    # società, non il CNPJ nudo) e finding ricostruibili dai dati persistiti:
    # sito (header/cookie/menzioni) e costituzione societaria vs registrazione
    # del dominio. La data di riferimento è quella della scansione, così la
    # rigenerazione è stabile nel tempo.
    comp = company_from_scan(data)
    if comp:
        case["entity"] = {
            "name": comp.get("company"),
            "query": {"vat": comp.get("vat")},
        }
    scanned_at = str(data.get("scanned_at", ""))[:10]
    try:
        now = date.fromisoformat(scanned_at)
    except ValueError:
        now = None
    # Finding live persistiti (autoritativi, se la scansione li ha salvati)
    # + finding derivati dai dati grezzi per i codici non gia' coperti.
    # Senza ``site_findings`` i finding live-only (cookie visti dal vivo,
    # analisi JS/economica) non sono ricostruibili dai JSON legacy e restano
    # onestamente assenti: non vengono inventati.
    persisted = _persisted_site_findings(data)
    seen = {f.code for f in persisted}
    derived = offline_site_findings(data, lang)
    if comp:
        derived += incorporation_findings(
            comp.get("incorporated"), _whois_created(data), now=now
        )
    derived += scan_findings(data, lang)
    findings = persisted + [f for f in derived if f.code not in seen]
    return finalize_case(case, findings)
