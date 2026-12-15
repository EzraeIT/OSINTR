"""Build a complete, serializable forensic case from injected adapters.

Port of the legacy ``osintr_ext.case.build_case``: passive site analysis, domain
and company checks, victim-transaction decoding and tracing, on-chain snapshots
and sanctions/blocklist screening.  Every external lookup goes through an
injected adapter; failures are recorded in ``source_status``/``errors`` and are
never presented as clean results.
"""

from __future__ import annotations

import os
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Optional

from .. import VERSION
from ..analysis.addresses import classify_address, find_addresses
from ..analysis.chains import interpret_snapshot, list_findings
from ..analysis.entities import domain_findings, incorporation_findings
from ..analysis.formatting import fmt_num, sha256_file, short
from ..analysis.web import site_findings
from ..domain.cases import CaseDocument
from ..domain.findings import Finding, assess
from ..ports.http import HttpClient
from ..sources.blockchain import EVM_CHAINS, BlockchainSources
from ..sources.geocoding import GeocodingSources
from ..sources.registries import RegistrySources, country_from_domain
from ..sources.sanctions import SanctionsCache
from .entity_lookup import lookup_entity
from .site_scan import scan_site


def _domain_of(url: str) -> str:
    host = urllib.parse.urlparse(
        url if "://" in url else "https://" + url
    ).netloc.lower()
    return host.removeprefix("www.")


def _wallet_entry(
    label: str, role: str, addr: str, snap: Optional[dict], reading: str = ""
) -> dict:
    return {
        "label": label,
        "role": role,
        "address": addr,
        "snapshot": snap,
        "reading": reading,
    }


def _reading(snap: Optional[dict], lang: str = "it") -> str:
    if not snap:
        return ""

    def t(it: str, en: str) -> str:
        return it if lang == "it" else en

    if snap["chain"] in EVM_CHAINS:
        if snap["type"] == "contract":
            return t("Smart contract (non EOA)", "Smart contract (not an EOA)")
        n, tok = snap["nonce"], sum(snap["tokens"].values())
        if n >= 1000:
            return t(
                "Indirizzo ad altissima attività, compatibile con collector/pass-through",
                "Very high-activity address, consistent with collector/pass-through",
            )
        if n <= 10 and tok < 1:
            return t(
                "Wallet di transito svuotato / poco usato",
                "Drained or lightly used transit wallet",
            )
        return t("EOA con attività moderata", "EOA with moderate activity")
    if snap["chain"] in ("btc", "ltc", "doge"):
        return t(f"{snap['tx_count']} transazioni", f"{snap['tx_count']} transactions")
    if snap["chain"] == "sol":
        n = snap.get("tx_sampled", 0)
        suffix = "+" if snap.get("sig_cap_hit") else ""
        return t(f"{n}{suffix} firme recenti", f"{n}{suffix} recent signatures")
    return ""


def all_findings(case: Mapping[str, Any]) -> list[Finding]:
    """Automatic + manual findings with stable IDs ``F01..`` / ``M01..``."""

    auto = [Finding.from_dict(d) for d in case.get("findings", [])]
    manual = [Finding.from_dict(d) for d in case.get("manual_findings", [])]
    out: list[Finding] = []
    for prefix, items in (("F", auto), ("M", manual)):
        for index, item in enumerate(items, 1):
            out.append(
                item
                if item.id
                else Finding(**{**item.to_dict(), "id": f"{prefix}{index:02d}"})
            )
    return out


@dataclass
class ForensicCase:
    blockchain: BlockchainSources | None = None
    sanctions: SanctionsCache | None = None
    registries: RegistrySources | None = None
    geocoding: GeocodingSources | None = None
    http: HttpClient | None = None
    keys: Mapping[str, str] = field(default_factory=dict)
    max_addresses: int = 8

    def build(
        self,
        *,
        target: str = "target",
        url: Optional[str] = None,
        evidence_text: str = "",
        addresses: tuple[str, ...] = (),
        tx: Optional[str] = None,
        tx_chain: str = "bsc",
        company: Optional[str] = None,
        country: Optional[str] = None,
        vat: Optional[str] = None,
        incorporated: Optional[str] = None,
        evidence: tuple[str, ...] = (),
        meta: Optional[dict[str, Any]] = None,
        etherscan_key: Optional[str] = None,
        save_dir: Optional[str] = None,
        now: Optional[datetime] = None,
        lang: str = "it",
        discover: bool = True,
        progress: Optional[Callable[[str], None]] = None,
        attachments: tuple[Mapping[str, Any], ...] = (),
    ) -> CaseDocument:
        now = now or datetime.now(timezone.utc)
        say = progress or (lambda _msg: None)
        meta = dict(meta or {})
        findings: list[Finding] = []
        sources: list[str] = []
        statuses: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, Any]] = []
        case: dict[str, Any] = {
            "wallets": [],
            "flow": None,
            "victim_tx": None,
            "site": None,
            "domain": None,
            "entity": None,
            "evidence": [],
        }
        if self.sanctions is not None:
            statuses["ofac"] = dict(
                self.sanctions.source_status.get(
                    "ofac",
                    {"status": "skipped", "reason": "controllo OFAC non richiesto"},
                )
            )
        else:
            statuses["ofac"] = {
                "status": "skipped",
                "reason": "controllo OFAC non richiesto",
            }

        def note(source_id: str, status: Mapping[str, Any]) -> None:
            statuses[source_id] = dict(status)
            if status.get("status") == "error":
                errors.append({"source": source_id, "message": status.get("error", "")})

        domain = _domain_of(url) if url else ""
        meta.setdefault(
            "target",
            domain or company or (addresses[0] if addresses else target),
        )
        meta.update(
            {
                "target_url": url or "",
                "analysis_date": now.date().isoformat(),
                "timezone": "UTC",
                "tool_version": VERSION,
                "lang": lang,
            }
        )

        # ---- site
        found_addrs: list[dict[str, Any]] = []
        declared_name = None
        country_inferred = False
        if url:
            if self.http is None:
                note(
                    "site_scan",
                    {"status": "skipped", "reason": "HttpClient non configurato"},
                )
            else:
                say(
                    "Analisi del sito e ricerca degli endpoint citati dal codice (può richiedere qualche minuto)..."
                    if lang == "it"
                    else "Analysing the site and the endpoints it references (this can take a few minutes)..."
                )
                scan = scan_site(
                    self.http,
                    url,
                    save_dir=save_dir,
                    now=now,
                    discover_enabled=discover,
                    progress=say,
                )
                case["site"] = scan
                if scan.get("error") and not scan.get("status"):
                    note("site_scan", {"status": "error", "error": scan["error"]})
                else:
                    note("site_scan", {"status": "ok"})
                sources.append(
                    "Analisi statica passiva del frontend pubblico (HTML, JavaScript, header HTTP)"
                )
                findings += site_findings(scan)
                found_addrs = scan.get("addresses", [])
                names = scan.get("company_mentions", {}).get("names", [])
                declared_name = names[0] if names else None
                ids = scan.get("company_mentions", {}).get("ids", [])
                if not vat and ids:
                    vat = next((i for i in ids if i[:2].isalpha()), None)
                    if not vat and ids:
                        vat = ids[0]
                        if not country:
                            hint = scan.get("locale_hint")
                            if hint:
                                country, country_inferred = hint["country"], True
            if self.registries is not None:
                rdap = self.registries.rdap_domain(domain, now)
                note(rdap.source_id, rdap.status.to_dict())
                case["domain"] = rdap.data
                sources.append("RDAP (data di registrazione del dominio)")
                if rdap.data is not None and rdap.status.status == "ok":
                    findings += domain_findings(rdap.data)
            else:
                note(
                    "rdap",
                    {"status": "skipped", "reason": "RegistrySources non configurato"},
                )

        # ---- entity
        if not country and not vat and domain:
            country = country_from_domain(domain) or None
        if (company or vat or declared_name or country) and self.registries is not None:
            say(
                "Verifica società (registri ufficiali) e dell'indirizzo dichiarato..."
                if lang == "it"
                else "Checking the company against official registries and verifying the declared address..."
            )
            ent, efs, estatus = lookup_entity(
                self.registries,
                self.geocoding,
                name=company or declared_name,
                country=country,
                vat=vat,
                declared_name=declared_name,
                keys=self.keys,
            )
            for source_id, status in estatus.items():
                note(source_id, status)
            if ent and country_inferred:
                ent["country_inferred_from"] = (
                    "Lingua/URL del sito (indizio debole, non dichiarazione esplicita)"
                )
            case["entity"] = ent
            findings += efs
            if ent["sources"]:
                sources.append(
                    f"Registri/anagrafiche aperte: {', '.join(ent['sources'])}"
                )
        findings += incorporation_findings(
            incorporated, (case["domain"] or {}).get("registered"), now.date()
        )

        # ---- victim transaction + forward tracing
        deposit_addrs: list[str] = []
        if tx and self.blockchain is not None:
            say(
                "Decodifica della transazione e tracciamento dei fondi..."
                if lang == "it"
                else "Decoding the transaction and tracing the funds..."
            )
            decoded = self.blockchain.decode_transfer_tx(tx_chain, tx)
            note(f"decode_tx_{tx_chain}", decoded.status.to_dict())
            sources.append(
                f"JSON-RPC {tx_chain.upper()} (receipt, log ERC-20, saldi, nonce, bytecode)"
            )
            d = decoded.data
            if d:
                case["victim_tx"] = d
                deposit_addrs.append(d["to"])
                hops: list[dict[str, Any]] = []
                if etherscan_key:
                    traced = self.blockchain.trace_forward(
                        tx_chain,
                        d["to"],
                        d["token"],
                        etherscan_key,
                        d["amount"],
                        d.get("timestamp") or 0,
                    )
                    note("trace_forward", traced.status.to_dict())
                    hops = traced.data or []
                    sources.append(
                        "API explorer compatibile Etherscan v2 (trasferimenti token)"
                    )
                nodes = [
                    {
                        "label": "ORIGINE" if lang == "it" else "SOURCE",
                        "role": "exchange / wallet",
                        "address": d["from"],
                    },
                    {
                        "label": "WALLET A",
                        "role": "destinatario" if lang == "it" else "recipient",
                        "address": d["to"],
                    },
                ]
                edges = [{"amount": d["amount"], "token": d["token"], "delay_s": None}]
                for i, h in enumerate(hops):
                    nodes.append(
                        {
                            "label": f"WALLET {chr(66 + i)}",
                            "role": "",
                            "address": h["to"],
                        }
                    )
                    edges.append(
                        {
                            "amount": h["amount"],
                            "token": h["token"],
                            "delay_s": h["delay_s"],
                        }
                    )
                    deposit_addrs.append(h["to"])
                case["flow"] = {
                    "nodes": nodes,
                    "edges": edges,
                    "hops": hops,
                    "traced": bool(etherscan_key),
                }
                if hops and all(
                    h.get("matched_amount") and h.get("to_type") == "EOA" for h in hops
                ):
                    total_min = round(sum(h["delay_s"] or 0 for h in hops) / 60)
                    findings.append(
                        Finding(
                            "ONC_PASSTHROUGH_FLOW",
                            "critical",
                            "high",
                            "fact",
                            "onchain",
                            "Ledger " + tx_chain.upper(),
                            {
                                "amount": fmt_num(d["amount"], 2, lang),
                                "token": d["token"],
                                "hops": len(hops),
                                "minutes": total_min,
                            },
                        )
                    )

        # ---- addresses
        todo: list[tuple[str, str, list[str]]] = []
        seen: set[str] = set()
        for deposit in deposit_addrs:
            todo.append((deposit, "evm", [tx_chain]))
        for given in addresses:
            fam = classify_address(given)
            if fam:
                todo.append((given, fam, []))
        for item in found_addrs:
            todo.append((item["address"], item["family"], item.get("hints", [])))
        for item_text in [evidence_text] if evidence_text else []:
            for found in find_addresses(item_text, "evidence"):
                todo.append((found.address, found.family, list(found.hints)))
        uniq: list[tuple[str, str, list[str]]] = []
        for a, fam, hints in todo:
            k = a.lower()
            if k not in seen:
                seen.add(k)
                uniq.append((a, fam, hints))
        if found_addrs:
            fams = sorted({a["family"] for a in found_addrs})
            findings.append(
                Finding(
                    "ONC_ADDR_FOUND",
                    "info",
                    "high",
                    "fact",
                    "onchain",
                    "Frontend del sito",
                    {"count": len(found_addrs), "families": ", ".join(fams)},
                )
            )
        via = [
            a
            for a in found_addrs
            if str(a.get("source", "")).startswith(("endpoint:", "page:"))
        ]
        if via:
            where = sorted({a["source"].split(":", 1)[1] for a in via})
            findings.append(
                Finding(
                    "ONC_ADDR_FROM_ENDPOINT",
                    "info",
                    "high",
                    "fact",
                    "onchain",
                    "Endpoint e pagine citati dal sito (solo GET)",
                    {"count": len(via), "where": ", ".join(where[:4])},
                )
            )
        if uniq:
            sources.append(
                "Snapshot on-chain: JSON-RPC EVM e Solana, mempool.space (BTC/LTC), BlockCypher (DOGE), TronGrid (TRON)"
            )
        if self.sanctions is not None and self.sanctions.sets:
            sources.append(
                "Liste di indirizzi sanzionati/segnalati: "
                + ", ".join(sorted(self.sanctions.sets))
            )

        flow_labels = {
            n["address"].lower(): n for n in (case["flow"] or {}).get("nodes", [])
        }
        if uniq:
            say(
                f"Controllo on-chain di {min(len(uniq), self.max_addresses)} indirizzo/i..."
                if lang == "it"
                else f"Checking {min(len(uniq), self.max_addresses)} address(es) on-chain..."
            )
        for addr, fam, hints in uniq[: self.max_addresses]:
            snaps: list[dict[str, Any]] = []
            failed: list[str] = []
            if self.blockchain is not None:
                for result in self.blockchain.snapshot(fam, addr, hints):
                    note(result.source_id, result.status.to_dict())
                    if result.data is not None and result.status.status == "ok":
                        snaps.append(dict(result.data))
                    elif result.status.status == "error":
                        failed.append(result.status.error or result.source_id)
            node = flow_labels.get(addr.lower())
            label = node["label"].title() if node else short(addr)
            role = node["role"] if node else ("sito" if lang == "it" else "site")
            if not snaps:
                state = {"chain": fam, "type": "unavailable" if failed else "n/d"}
                if failed:
                    state["error"] = "; ".join(failed[:2])
                case["wallets"].append(_wallet_entry(label, role, addr, state, ""))
            for snap in snaps:
                case["wallets"].append(
                    _wallet_entry(label, role, addr, snap, _reading(snap, lang))
                )
                findings += interpret_snapshot(
                    addr, snap, f"Snapshot {snap['chain'].upper()}", lang
                )
            if self.sanctions is not None:
                findings += list_findings(addr, self.sanctions.match(addr), "Blocklist")

        # ---- evidence
        for path in evidence:
            case["evidence"].append(
                {"name": os.path.basename(path), "sha256": sha256_file(path)}
            )
        site = case["site"] or {}
        if site.get("html_sha256"):
            case["evidence"].append(
                {"name": "index.html (acquisito)", "sha256": site["html_sha256"]}
            )
        for js in site.get("js_files", []):
            case["evidence"].append(
                {
                    "name": js["url"].rsplit("/", 1)[-1] or js["url"],
                    "sha256": js["sha256"],
                }
            )

        numbered = tuple(
            Finding(**{**f.to_dict(), "id": f"F{i:02d}"})
            for i, f in enumerate(findings, 1)
        )
        document = CaseDocument(
            meta=meta,
            findings=numbered,
            wallets=tuple(case["wallets"]),
            flow=case["flow"],
            victim_tx=case["victim_tx"],
            site=case["site"],
            domain=case["domain"],
            entity=case["entity"],
            evidence=tuple(case["evidence"]),
            sources_used=tuple(sources),
            source_status=statuses,
            errors=tuple(errors),
            extra={"schema_version": "1.0"},
        )
        level, score = assess(all_findings(document.to_dict()))
        result = CaseDocument(
            **{
                **{f: getattr(document, f) for f in document.__dataclass_fields__},
                "assessment": {"level": level, "score": score},
            }
        )
        if attachments:
            # Import locale: forensic_integration importa all_findings da
            # questo modulo (ciclo se importato in testa).
            from .forensic_integration import attach_many

            attached = attach_many(result, attachments, lang=lang)
            assert isinstance(attached, CaseDocument)
            return attached
        return result


def finalize_case(case: dict[str, Any], findings: list[Finding]) -> dict[str, Any]:
    """Assign stable F01.. ids, store findings and compute the assessment."""

    numbered = [
        Finding(**{**f.to_dict(), "id": f"F{i:02d}"}) for i, f in enumerate(findings, 1)
    ]
    case["findings"] = [f.to_dict() for f in numbered]
    level, score = assess(all_findings(case))
    case["assessment"] = {"level": level, "score": score}
    return case
