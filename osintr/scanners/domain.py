"""Passive domain scanner using the T18 infrastructure and web adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
import copy
import math
import queue
import threading
import time
from urllib.parse import urlparse
from typing import Any, Callable, cast

from ..analysis.content import merge_site_findings
from ..domain.targets import Target
from ._common import (
    ScannerConfig,
    ScannerServices,
    SourceResult,
    collect_source,
    collect_web_sources,
    empty_source,
    finish_result,
    maybe_analyze,
    process_source,
    safe_call,
)
from .pivots import company_pivot, contact_pivot, crypto_pivot, social_pivot


def _parse_theharvester(value: dict[str, Any], domain: str) -> dict[str, Any]:
    """Estrae email e host dall'output testuale di theHarvester.

    Solo le email del dominio cercato (o di un suo sottodominio)
    contano: l'output di theHarvester contiene anche l'email
    dell'autore nel banner (es. autore@altro-dominio.example per
    qualsiasi dominio), che NON e' un riscontro per il dominio
    (verificato live 2026-12-11 su example.com).
    """
    import re

    raw = str(value.get("raw_output", ""))
    wanted = domain.lower()
    suffix = "." + wanted
    emails = sorted(
        {
            match.lower()
            for match in re.findall(
                r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", raw
            )
            if (host := match.rsplit("@", 1)[-1].lower()) == wanted
            or host.endswith(suffix)
        }
    )
    hosts: set[str] = set()
    for line in raw.splitlines():
        token = line.strip().lower().split()[0] if line.strip() else ""
        token = token.strip("*,[]()")
        if token.endswith(suffix) and len(token) > len(suffix):
            hosts.add(token)
    return {
        "emails": emails,
        "email_count": len(emails),
        "hosts": sorted(hosts),
        "host_count": len(hosts),
        "raw_output": raw[:3000],
    }


def _method(owner: Any, name: str, source_id: str) -> Callable[..., Any]:
    """Return an adapter method, or a ``skipped`` source when it is absent."""

    method = getattr(owner, name, None)
    if callable(method):
        return cast(Callable[..., Any], method)

    def unsupported(*args: Any) -> Any:
        return empty_source(source_id, f"adapter senza {name}")

    return unsupported


def _hostname(value: str) -> str:
    try:
        parsed = urlparse(value if "://" in value else f"//{value}")
        host = parsed.hostname
    except ValueError:
        return value.rstrip(".").lower()
    return (host or value).rstrip(".").lower()


@dataclass
class DomainScanner:
    services: ScannerServices
    config: ScannerConfig = field(default_factory=ScannerConfig)

    def scan(self, target: Target, do_analyze: bool = False) -> dict[str, Any]:
        domain = _hostname(target.normalized)
        data: dict[str, Any] = {}
        statuses: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, Any]] = []
        raw_sources: dict[str, Any] = {}
        findings: list[dict[str, Any]] = []
        infra = self.services.infrastructure

        started = time.monotonic()
        timings: dict[str, float] = {}
        pending: dict[str, float] = {}
        pending_lock = threading.Lock()
        progress_lock = threading.Lock()
        skipped_fast_sources: list[str] = []
        def snapshot(source_id: str) -> None:
            elapsed = time.monotonic() - started
            if self.services.progress is not None:
                with progress_lock:
                    self.services.progress(f"[{domain}] fonte {source_id} completata ({elapsed:.0f}s)")
            if self.services.partial_snapshot is not None:
                try:
                    snap_data = copy.deepcopy(data)
                    snap_data["performance"] = {"mode": "fast" if self.config.fast else "full", "elapsed_seconds": round(time.monotonic()-started,2), "source_seconds": dict(timings), "slowest_sources": sorted(timings.items(), key=lambda x:-x[1])[:5], "pending_sources": sorted(list(pending)), "skipped_sources": list(skipped_fast_sources), "comparable_to_full": not self.config.fast}
                    partial = finish_result(target, snap_data, copy.deepcopy(statuses), copy.deepcopy(errors), copy.deepcopy(raw_sources), copy.deepcopy(findings), self.services.clock)
                    partial["partial"] = True; partial["scan_complete"] = False
                    self.services.partial_snapshot(partial)
                except Exception:
                    pass
        def collect(result: Any, key: str | None = None, elapsed: float | None = None) -> None:
            sid = str(getattr(result, "source_id", key or "fonte"))
            if elapsed is not None:
                timings[sid] = round(elapsed, 2)
            collect_source(target, data, statuses, errors, raw_sources, result, key=key, findings=findings)
            if elapsed is not None and sid in statuses:
                statuses[sid]["elapsed_seconds"] = round(elapsed, 2)
            snapshot(sid)
        def run_group(tasks: list[tuple[str, str, Callable[[], Any]]], timeout: float | None = None) -> dict[str, Any]:
            """Fonti indipendenti in parallelo (thread daemon iSH-safe).

            Timeout per fonte dall'avvio reale (non dall'inizio del
            gruppo: una fonte in coda non e' lenta), deadline scansione
            complessiva e cancellazione cooperativa: dopo il timeout i
            task non ancora partiti non partono piu' a vuoto.
            """
            raw_limit = timeout if timeout is not None else self.config.source_timeout
            try:
                limit = float(raw_limit)
            except (TypeError, ValueError, OverflowError):
                limit = 60.0
            if not math.isfinite(limit) or limit <= 0:
                limit = 60.0
            results: dict[str, Any] = {}
            if not tasks:
                return results
            from ..analysis.concurrency import clamp_workers

            workers = min(clamp_workers(self.config.workers), len(tasks), 6)
            work: queue.Queue = queue.Queue()
            done_q: queue.Queue = queue.Queue()
            for index, task in enumerate(tasks):
                work.put((index, *task))
            cancelled = threading.Event()
            state_lock = threading.Lock()
            started_at: dict[int, float] = {}
            abandoned: set[int] = set()

            def scan_deadline_at() -> float | None:
                if not self.config.scan_deadline:
                    return None
                try:
                    value = float(self.config.scan_deadline)
                except (TypeError, ValueError, OverflowError):
                    return None
                return started + value if math.isfinite(value) and value > 0 else None

            def worker() -> None:
                while True:
                    try:
                        index, sid, key, fn = work.get_nowait()
                    except queue.Empty:
                        return
                    with state_lock:
                        skip = cancelled.is_set() or index in abandoned
                    if skip:
                        continue
                    t0 = time.monotonic()
                    with state_lock:
                        started_at[index] = t0
                    with pending_lock:
                        pending[sid] = t0
                    if self.services.progress is not None:
                        with progress_lock:
                            self.services.progress(f"[{domain}] fonte {sid} in corso (timeout {limit:.0f}s)")
                    try:
                        result = fn()
                        status = getattr(getattr(result, "status", None), "status", "")
                        message = str(getattr(getattr(result, "status", None), "error", "") or "").lower()
                        metadata = getattr(result, "metadata", None) or {}
                        http_status = metadata.get("http_status")
                        retry_after = metadata.get("retry_after_seconds")
                        quota_blocked = (
                            http_status in (401, 403, 429)
                            or any(x in message for x in (
                                "429", "quota", "rate limit", "limite di richieste",
                                "chiave non valida", "non autorizzat",
                            ))
                            or (isinstance(retry_after, (int, float))
                                and not isinstance(retry_after, bool)
                                and math.isfinite(float(retry_after))
                                and retry_after > 5)
                        )
                        transient = any(x in message for x in (
                            "timeout", "503", "unreachable", "tempor",
                        )) or http_status in (408, 425, 502, 503, 504)
                        deadline = scan_deadline_at()
                        source_deadline = t0 + limit
                        if deadline is not None:
                            source_deadline = min(source_deadline, deadline)
                        if (
                            status == "error" and transient and not quota_blocked
                            and not cancelled.is_set()
                            and time.monotonic() < source_deadline
                        ):
                            wait = 1.0
                            if isinstance(retry_after, (int, float)) and retry_after > 0:
                                wait = max(wait, float(retry_after))
                            wait = min(wait, max(0.0, source_deadline - time.monotonic()))
                            if wait > 0:
                                if self.services.progress is not None:
                                    with progress_lock:
                                        self.services.progress(f"[{domain}] fonte {sid}: errore transitorio, un retry prudente")
                                time.sleep(wait)
                                if not cancelled.is_set():
                                    result = fn()
                    except Exception as exc:
                        from ._common import failed_source
                        result = failed_source(sid, exc)
                    with pending_lock:
                        pending.pop(sid, None)
                    done_q.put((index, sid, key, result, time.monotonic() - t0))

            threads = [threading.Thread(target=worker, daemon=True, name="osintr-source") for _ in range(workers)]
            for t in threads:
                t.start()
            remaining: dict[int, tuple[str, str]] = {
                index: (sid, key) for index, (sid, key, _) in enumerate(tasks)
            }
            group_started = time.monotonic()
            while remaining:
                now = time.monotonic()
                deadlines: list[float] = []
                with state_lock:
                    started_copy = dict(started_at)
                for index in remaining:
                    wave = index // workers + 1
                    # Coda: allowance per ondata; avviata: timeout pieno
                    # dal suo avvio reale.
                    deadlines.append(group_started + limit * wave)
                    if index in started_copy:
                        deadlines.append(started_copy[index] + limit)
                scan_deadline = scan_deadline_at()
                if scan_deadline is not None:
                    deadlines.append(scan_deadline)
                wait = max(0.0, min(deadlines) - now) if deadlines else 0.0
                try:
                    index, sid, key, result, elapsed = done_q.get(
                        timeout=min(wait, 0.25) if wait else 0
                    )
                except queue.Empty:
                    now = time.monotonic()
                    expired = []
                    with state_lock:
                        started_copy = dict(started_at)
                    for idx in list(remaining):
                        wave_deadline = group_started + limit * (idx // workers + 1)
                        own_deadline = (
                            started_copy[idx] + limit
                            if idx in started_copy else wave_deadline
                        )
                        effective = max(wave_deadline, own_deadline)
                        if scan_deadline is not None:
                            effective = min(effective, scan_deadline)
                        if now >= effective:
                            expired.append(idx)
                    if not expired:
                        continue
                    from ..sources._common import error_result
                    for idx in expired:
                        sid, key = remaining.pop(idx)
                        with state_lock:
                            abandoned.add(idx)
                        with pending_lock:
                            pending.pop(sid, None)
                        if scan_deadline is not None and now >= scan_deadline:
                            reason = f"deadline scansione {self.config.scan_deadline:.0f}s raggiunta durante {sid}: fonte lenta abbandonata"
                        elif idx not in started_copy:
                            reason = f"timeout fonte {limit:.0f}s in coda: marcata lenta e abbandonata, altre fonti proseguono"
                        else:
                            reason = f"timeout fonte {limit:.0f}s: marcata lenta e abbandonata, altre fonti proseguono"
                        result = error_result(sid, reason)
                        results[sid] = result
                        collect(result, key, now - group_started)
                    continue
                if index not in remaining:
                    continue
                remaining.pop(index)
                results[sid] = result
                collect(result, key, elapsed)
            cancelled.set()
            return results
        def skip_fast(source_id: str, key: str | None = None) -> None:
            if source_id not in skipped_fast_sources:
                skipped_fast_sources.append(source_id)
            collect(empty_source(source_id, "saltata in modalita' --fast; verdetto non confrontabile con scansione full"), key or source_id, 0.0)

        def aggregate(
            source_id: str, key: str, payload: Any, problems: list[str]
        ) -> None:
            data[key] = payload
            if problems:
                statuses[source_id] = {
                    "status": "error",
                    "error": "; ".join(problems[:3]),
                }
                errors.append({"source": source_id, "message": "; ".join(problems[:3])})
            else:
                statuses[source_id] = {"status": "ok"}
            snapshot(source_id)

        if infra is None:
            for source in (
                "whois",
                "dns",
                "certificate_transparency",
                "wayback",
                "ip_info",
                "tls",
            ):
                collect(empty_source(source, "InfrastructureSources non configurato"))
            return finish_result(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                findings,
                self.services.clock,
            )

        # PRIORITA' iPhone: homepage/red flag, favicon, regolatori e
        # varianti simili PRIMA delle decine di fonti lente, in parallelo
        # prudente (max 4). Cosi' snapshot parziale e verdetto hanno
        # subito i finding sito e le entita' pivot, anche se il resto
        # va in timeout. Collect in ordine di completamento.
        _early = [
            ("http_fingerprint", "http_fingerprint", lambda: safe_call("http_fingerprint", cast(Any, _method(infra, "http_fingerprint", "http_fingerprint")), domain)),
            ("favicon", "favicon", lambda: safe_call("favicon", cast(Any, infra.favicon), domain)),
            ("regulators", "regulators", lambda: safe_call("regulators", cast(Any, _method(infra, "regulators", "regulators")), domain)),
            ("domain_permutations", "similar_domains", lambda: safe_call("domain_permutations", cast(Any, _method(infra, "domain_permutations", "domain_permutations")), domain)),
            ("robots_sitemap", "robots_sitemap", lambda: safe_call("robots_sitemap", cast(Any, _method(infra, "robots_sitemap", "robots_sitemap")), domain)),
            ("whois", "whois", lambda: safe_call("whois", cast(Any, infra.whois), domain)),
            ("dns", "dns", lambda: safe_call("dns", cast(Any, infra.dns), domain)),
            ("certificate_transparency", "subdomains", lambda: safe_call("certificate_transparency", cast(Any, infra.certificate_transparency), domain)),
            ("wayback", "wayback", lambda: safe_call("wayback", cast(Any, infra.wayback), domain)),
        ]
        snapshot("inizio")
        early_results = run_group(_early)
        fingerprint = early_results.get("http_fingerprint")
        homepage: dict[str, Any] = fingerprint.data if fingerprint is not None and isinstance(fingerprint.data, dict) else {}
        # Fallback archiviato immediato se diretto timeout/bloccato:
        # snapshot pubblico esistente, dichiarato e a peso ridotto nel
        # verdetto. Mai evasione Cloudflare, mai nuova scansione.
        direct_status = fingerprint.status.status if fingerprint is not None else "error"
        direct_http = int(homepage.get("status_code") or 0)
        if direct_status != "ok" or direct_http in (401, 403, 429, 503):
            run_group([("archived_homepage", "archived_homepage", lambda: safe_call("archived_homepage", cast(Any, _method(infra, "archived_homepage", "archived_homepage")), domain))])

        # Chiusura rapida DNS (0.18.39): nome che non risolve in modo
        # definitivo (DNS ok ma nessun record A/AAAA/CNAME/NS/SOA e
        # homepage in errore DNS) non deve consumare minuti in fonti
        # dipendenti dal sito vivo (crawl, JS, surface, exposures,
        # theHarvester, dorking). Restano le fonti passive storiche/
        # reputazione gia' raccolte o rapide; le saltate sono dichiarate
        # skipped con motivo, mai errori ne' assenze provate.
        _dns_now = data.get("dns") if isinstance(data.get("dns"), dict) else {}
        _dns_empty = bool(_dns_now) and all(
            not _dns_now.get(kind)
            for kind in ("A", "AAAA", "CNAME", "NS", "SOA")
        )
        _http_error = str(
            (statuses.get("http_fingerprint") or {}).get("error") or ""
        ).casefold()
        _dns_unresolved = (
            _dns_empty
            and (statuses.get("dns") or {}).get("status") == "ok"
            and any(
                marker in _http_error
                for marker in (
                    "errore dns", "non si risolve", "does not resolve",
                    "name or service not known", "nxdomain",
                )
            )
        )
        if _dns_unresolved:
            data["dns_resolution"] = "non_risolve"
            data["quick_close"] = {
                "reason": (
                    "nome DNS non risolve: chiusura rapida, fonti "
                    "dipendenti dal sito vivo saltate con motivo"
                ),
                "elapsed_seconds": round(time.monotonic() - started, 2),
            }
            _quick_reason = (
                "saltata per chiusura rapida: nome DNS non risolve, "
                "fonte dipendente dal sito vivo"
            )
            def skip_quick(source_id: str, key: str | None = None) -> None:
                collect(empty_source(source_id, _quick_reason),
                        key or source_id, 0.0)
            skip_quick("dns_zone_transfer")
            for _sid, _key in (
                ("ip_info", "ip_info"), ("reverse_dns", "reverse_dns"),
                ("reverse_ip", "reverse_ip"), ("abuseipdb", "abuseipdb"),
                ("greynoise", "greynoise"), ("ripestat", "ripestat"),
                ("hackertarget_reverse_ip", "hackertarget_reverse_ip"),
                ("shodan_internetdb", "exposed_ports"),
                ("additional_scan_engines", "additional_scan_engines"),
                ("tls", "ssl"),
            ):
                skip_quick(_sid, _key)
            # Reputazione passiva rapida: puo' avere storia anche se
            # il nome oggi non risolve.
            run_group([
                ("virustotal", "virustotal", lambda: safe_call("virustotal", cast(Any, infra.virustotal), domain)),
                ("otx", "otx", lambda: safe_call("otx", cast(Any, infra.otx), domain)),
                ("urlscan_search", "urlscan_search", lambda: safe_call("urlscan_search", cast(Any, infra.urlscan_search), domain)),
                ("abusech", "abusech", lambda: safe_call("abusech", cast(Any, infra.abusech), domain)),
                ("email_auth", "email_auth", lambda: safe_call("email_auth", cast(Any, _method(infra, "email_auth", "email_auth")), domain)),
                ("hudsonrock", "hudsonrock", lambda: safe_call("hudsonrock", cast(Any, infra.hudsonrock_domain), domain)),
                ("hunter", "hunter", lambda: safe_call("hunter", cast(Any, infra.hunter), domain)),
            ])
            from ..sources.email_auth import email_auth_finding
            _auth_finding = email_auth_finding(data.get("email_auth"))
            if _auth_finding:
                findings.append(_auth_finding)
            for _sid, _key in (
                ("spf_analysis", "spf_analysis"),
                ("securitytrails", "securitytrails"),
                ("hackertarget_host_search", "hackertarget_host_search"),
                ("historical_urls", "historical_urls"),
                ("js_analysis", "js_analysis"),
                ("nvd", "known_vulnerabilities"),
                ("kev", "kev"),
                ("additional_pages", "additional_pages"),
                ("media_analysis", "media_analysis"),
                ("discovered_contacts_analysis", "discovered_contacts_analysis"),
                ("discovered_crypto_analysis", "discovered_crypto_analysis"),
                ("discovered_company_analysis", "discovered_company_analysis"),
                ("social_profile_pivot", "social_profile_pivot"),
                ("domain_surface", "domain_surface"),
                ("exposures", "exposures"),
                ("theharvester", "theharvester"),
                ("web_search", "dorking"),
                ("telegram", "telegram"),
                ("intelligence_x", "darkweb"),
            ):
                skip_quick(_sid, _key)
            data["social_profiles_found"] = []
            data["performance"] = {
                "mode": "quick_close_dns",
                "elapsed_seconds": round(time.monotonic() - started, 2),
                "source_seconds": dict(timings),
                "slowest_sources": sorted(timings.items(), key=lambda x: -x[1])[:5],
                "pending_sources": sorted(pending),
                "skipped_sources": [
                    sid for sid, st in statuses.items()
                    if st.get("status") == "skipped"
                ],
                "comparable_to_full": False,
            }
            if self.services.progress is not None:
                with progress_lock:
                    self.services.progress(
                        f"[{domain}] nome DNS non risolve: chiusura rapida "
                        "con fonti passive, resto saltato con motivo"
                    )
            return finish_result(
                target, data, statuses, errors, raw_sources, findings,
                self.services.clock,
            )

        if self.config.fast:
            skip_fast("dns_zone_transfer")
        else:
            run_group([("dns_zone_transfer", "dns_zone_transfer", lambda: safe_call("dns_zone_transfer", cast(Any, _method(infra, "zone_transfer", "dns_zone_transfer")), domain))])
        dns_value = data.get("dns")
        dns: dict[str, Any] = dns_value if isinstance(dns_value, dict) else {}
        addresses = list(dns.get("A", [])) + list(dns.get("AAAA", []))
        ip: str | None = addresses[0] if addresses else None
        if ip is None:
            resolver = getattr(infra, "host_resolver", None)
            try:
                ip = str(resolver(domain)) if callable(resolver) else None
            except Exception:
                ip = None
        dependent: list[tuple[str, Callable[..., Any], str]] = [
            ("ip_info", infra.ip_info, "ip_info"),
            ("reverse_dns", infra.reverse_dns, "reverse_dns"),
            ("reverse_ip", infra.reverse_ip, "reverse_ip"),
            ("abuseipdb", infra.reputation, "abuseipdb"),
            ("greynoise", infra.greynoise, "greynoise"),
            ("ripestat", infra.ripestat, "ripestat"),
            (
                "hackertarget_reverse_ip",
                infra.hackertarget_reverse_ip,
                "hackertarget_reverse_ip",
            ),
            ("shodan_internetdb", infra.shodan_internetdb, "exposed_ports"),
            (
                "additional_scan_engines",
                _method(infra, "additional_scan_engines", "additional_scan_engines"),
                "additional_scan_engines",
            ),
        ]
        if self.config.fast:
            dependent = [d for d in dependent if d[0] in ("ip_info", "reverse_dns", "abuseipdb", "greynoise", "shodan_internetdb")]
            for sid in ("reverse_ip", "ripestat", "hackertarget_reverse_ip", "additional_scan_engines"):
                skip_fast(sid, {"shodan_internetdb":"exposed_ports"}.get(sid, sid))
        run_group([
            (sid, key, (lambda m=method, s=sid: safe_call(s, cast(Any, m), ip)) if ip is not None else (lambda s=sid: empty_source(s, "nessun indirizzo pubblico DNS disponibile")))
            for sid, method, key in dependent
        ])
        txt = [str(value) for value in dns.get("TXT", [])]
        reputation = [
            ("tls", "ssl", lambda: safe_call("tls", cast(Any, infra.tls), domain)),
            ("virustotal", "virustotal", lambda: safe_call("virustotal", cast(Any, infra.virustotal), domain)),
            ("otx", "otx", lambda: safe_call("otx", cast(Any, infra.otx), domain)),
            ("urlscan_search", "urlscan_search", lambda: safe_call("urlscan_search", cast(Any, infra.urlscan_search), domain)),
            ("abusech", "abusech", lambda: safe_call("abusech", cast(Any, infra.abusech), domain)),
            ("email_auth", "email_auth", lambda: safe_call("email_auth", cast(Any, _method(infra, "email_auth", "email_auth")), domain)),
        ]
        if self.config.fast:
            skip_fast("spf_analysis"); skip_fast("securitytrails")
        else:
            reputation += [
                ("spf_analysis", "spf_analysis", lambda: safe_call("spf_analysis", cast(Any, _method(infra, "spf_analysis", "spf_analysis")), txt, ip)),
                ("securitytrails", "securitytrails", lambda: safe_call("securitytrails", cast(Any, infra.securitytrails), domain)),
            ]
        run_group(reputation)
        from ..sources.email_auth import email_auth_finding
        _auth_finding = email_auth_finding(data.get("email_auth"))
        if _auth_finding:
            findings.append(_auth_finding)
        if self.config.fast:
            skip_fast("hackertarget_host_search"); skip_fast("hunter")
            run_group([("hudsonrock", "hudsonrock", lambda: safe_call("hudsonrock", cast(Any, infra.hudsonrock_domain), domain))])
        else:
            run_group([
                ("hackertarget_host_search", "hackertarget_host_search", lambda: safe_call("hackertarget_host_search", cast(Any, infra.hackertarget_host_search), domain)),
                ("hudsonrock", "hudsonrock", lambda: safe_call("hudsonrock", cast(Any, infra.hudsonrock_domain), domain)),
                ("hunter", "hunter", lambda: safe_call("hunter", cast(Any, infra.hunter), domain)),
            ])
        if self.config.fast:
            for sid in ("historical_urls","js_analysis","nvd","kev","additional_pages","media_analysis","discovered_contacts_analysis","discovered_crypto_analysis","discovered_company_analysis","social_profile_pivot","domain_surface","exposures","theharvester"):
                skip_fast(sid, "known_vulnerabilities" if sid=="nvd" else sid)
            merged = merge_site_findings(homepage, {})
            data["social_profiles_found"] = merged["social"]
            data["performance"] = {"mode":"fast","elapsed_seconds":round(time.monotonic()-started,2),"source_seconds":dict(timings),"slowest_sources":sorted(timings.items(),key=lambda x:-x[1])[:5],"pending_sources":sorted(pending),"skipped_sources":list(skipped_fast_sources),"comparable_to_full":False}
            return finish_result(target, data, statuses, errors, raw_sources, findings, self.services.clock)
        # Registri regolatori ESMA/CONSOB: CASP autorizzati e entita'
        # non conformi (decisioni CONSOB incluse), senza chiave.
        # URL storici passivi (Wayback/Common Crawl/OTX/urlscan) e
        # crawl statico JS (endpoint + segreti solo redatti): fonti
        # indipendenti in parallelo, degradate senza rete/chiavi.
        http = self.services.http
        if http is None:
            collect(empty_source("historical_urls", "client HTTP non configurato"))
            collect(empty_source("js_analysis", "client HTTP non configurato"))
        else:
            from ..sources.historical import historical_urls
            from ..sources.js_crawl import js_analysis

            infra_config = getattr(infra, "config", None)
            _hist_js = run_group([
                ("historical_urls", "historical_urls", lambda: safe_call("historical_urls", historical_urls, http, domain, otx_api_key=getattr(infra_config, "otx_api_key", None), urlscan_api_key=getattr(infra_config, "urlscan_api_key", None), workers=self.config.workers)),
                ("js_analysis", "js_analysis", lambda: safe_call("js_analysis", js_analysis, http, domain, workers=self.config.workers)),
            ], timeout=max(self.config.source_timeout, 120.0))
            historical = _hist_js["historical_urls"]
            js_result = _hist_js["js_analysis"]
            # Finding persistiti (verdetto ricalcolabile offline):
            # segreto esposto in JS pubblico e percorsi sensibili
            # storici. Pesi documentati in VERDICT_RULES.md.
            js_data = js_result.data if isinstance(js_result.data, dict) else {}
            exposed = int(js_data.get("exposed_secret_count") or 0)
            if exposed:
                findings.append(
                    {
                        "code": "WEB_SECRET_EXPOSED",
                        "severity": "high",
                        "confidence": "high",
                        "kind": "fact",
                        "area": "domain",
                        "basis": "js_analysis",
                        "title": "Segreto esposto nel codice JS pubblico",
                        "detail": (
                            f"{exposed} segreto/i non pubblicabile/i nel JS "
                            "pubblico (riportati solo redatti: tipo, maschera, "
                            "hash; mai in chiaro, mai verificati dal vivo). "
                            "Prova di negligenza grave o sito non professionale."
                        ),
                    }
                )
            hist_data = (
                historical.data if isinstance(historical.data, dict) else {}
            )
            sensitive = hist_data.get("sensitive_paths") or []
            if sensitive:
                findings.append(
                    {
                        "code": "WEB_HISTORICAL_SENSITIVE",
                        "severity": "low",
                        "confidence": "medium",
                        "kind": "fact",
                        "area": "domain",
                        "basis": "historical_urls",
                        "title": "Percorsi sensibili negli URL storici",
                        "detail": (
                            f"{len(sensitive)} URL storici con percorsi "
                            "sensibili (backup/config/.env/.sql/.git) negli "
                            "archivi pubblici: da verificare se ancora "
                            "esposti; un URL storico da solo non e' rischio."
                        ),
                    }
                )
        exposed = data.get("exposed_ports")
        collect(
            safe_call(
                "nvd",
                _method(infra, "known_vulnerabilities", "nvd"),
                homepage,
                exposed if isinstance(exposed, dict) else {},
            ),
            "known_vulnerabilities",
        )
        # CISA KEV + EPSS sulle CVE gia' trovate (NVD + InternetDB):
        # catalogo scaricato solo se c'e' almeno una CVE da controllare.
        cve_ids: list[str] = []
        nvd_data = data.get("known_vulnerabilities")
        if isinstance(nvd_data, dict):
            for detail in nvd_data.get("details") or []:
                if isinstance(detail, dict):
                    for cve in detail.get("cves") or []:
                        if isinstance(cve, dict) and cve.get("id"):
                            cve_ids.append(str(cve["id"]))
        if isinstance(exposed, dict):
            cve_ids.extend(
                str(v) for v in exposed.get("known_vulnerabilities") or []
            )
        if cve_ids:
            collect(
                safe_call(
                    "kev",
                    _method(infra, "kev_check", "kev"),
                    cve_ids,
                ),
                "kev",
            )
        else:
            collect(
                empty_source(
                    "kev", "nessuna CVE trovata da controllare in KEV/EPSS"
                )
            )

        content = self.services.web_content
        if content is None:
            collect(
                empty_source("additional_pages", "WebContentSources non configurato")
            )
            collect(empty_source("media_analysis", "WebContentSources non configurato"))
            pages: dict[str, Any] = {}
        else:
            crawl = safe_call(
                "additional_pages", content.crawl_additional_pages, domain
            )
            collect(crawl)
            pages = crawl.data if isinstance(crawl.data, dict) else {}
            collect(safe_call("media_analysis", content.media_analysis, pages))

        merged = merge_site_findings(homepage, pages)
        payload, problems = contact_pivot(
            self.services, self.config_for_pivots(), merged["emails"], merged["phones"]
        )
        aggregate(
            "discovered_contacts_analysis",
            "discovered_contacts_analysis",
            payload,
            problems,
        )
        payload, problems = crypto_pivot(
            self.services, self.config_for_pivots(), merged["crypto"]
        )
        aggregate(
            "discovered_crypto_analysis",
            "discovered_crypto_analysis",
            payload,
            problems,
        )
        payload, problems = company_pivot(
            self.services, self.config_for_pivots(), merged["company_ids"]
        )
        aggregate(
            "discovered_company_analysis",
            "discovered_company_analysis",
            payload,
            problems,
        )
        data["social_profiles_found"] = merged["social"]
        payload, problems = social_pivot(
            self.services, self.config_for_pivots(), merged["social"]
        )
        aggregate("social_profile_pivot", "social_profile_pivot", payload, problems)

        # Superficie dominio completa (aggregazione passiva multi-fonte
        # + permutazioni DNS con filtro wildcard) e check esposizioni
        # mirati (percorsi noti redatti, takeover, bucket existence-only,
        # fingerprint analytics/favicon). Solo ricognizione leggera.
        if http is None:
            collect(empty_source("domain_surface", "client HTTP non configurato"))
            collect(empty_source("exposures", "client HTTP non configurato"))
        else:
            from ..sources.exposures import exposures as run_exposures
            from ..sources.surface import domain_surface

            ip_info = data.get("ip_info") if isinstance(data.get("ip_info"), dict) else {}
            surface = safe_call(
                "domain_surface",
                domain_surface,
                domain,
                data,
                dns_resolver=getattr(infra, "dns_resolver", None),
                main_ip=ip,
                main_asn=str(ip_info.get("asn") or ip_info.get("org") or "") or None,
            )
            collect(surface, "domain_surface")
            surface_data = surface.data if isinstance(surface.data, dict) else {}
            exposure_result = safe_call(
                "exposures",
                run_exposures,
                http,
                domain,
                surface_hosts=surface_data.get("hosts") or [],
            )
            collect(exposure_result, "exposures")
            exp_data = (
                exposure_result.data
                if isinstance(exposure_result.data, dict) else {}
            )
            _exposure_titles = {
                "WEB_ENV_EXPOSED": "File .env pubblico",
                "WEB_GIT_EXPOSED": "Repository .git pubblico",
                "WEB_BACKUP_EXPOSED": "Backup/config pubblico",
                "WEB_PHPINFO_EXPOSED": "phpinfo pubblico",
                "WEB_DIR_LISTING": "Elenco directory pubblico",
                "WEB_DS_STORE": "File .DS_Store pubblico",
                "WEB_SERVER_STATUS": "server-status pubblico",
                "WEB_ADMIN_PANEL": "Pannello admin raggiungibile",
            }
            seen_codes: set[str] = set()
            for path_entry in exp_data.get("exposed_paths") or []:
                code = str(path_entry.get("finding_code") or "")
                if not code or code in seen_codes:
                    continue
                seen_codes.add(code)
                findings.append({
                    "code": code,
                    "severity": "high" if path_entry.get("strength") == "forte"
                    else "medium" if path_entry.get("strength") == "media"
                    else "low",
                    "confidence": "high",
                    "kind": "fact",
                    "area": "domain",
                    "basis": "exposures",
                    "title": _exposure_titles.get(code, code),
                    "detail": (
                        f"{path_entry.get('path')} risponde HTTP "
                        f"{path_entry.get('status')} (prova: "
                        f"{path_entry.get('evidence_masked', '')}, hash "
                        f"{str(path_entry.get('sha256') or '')[:16]}...). "
                        "Contenuto segreto non scaricato ne' mostrato."
                    ),
                })
            if int(exp_data.get("takeover_risk_count") or 0):
                hosts_risk = [
                    str(t.get("host")) for t in exp_data.get("takeover") or []
                    if isinstance(t, dict) and t.get("takeover_risk")
                ]
                findings.append({
                    "code": "WEB_TAKEOVER_RISK", "severity": "high",
                    "confidence": "medium", "kind": "fact", "area": "domain",
                    "basis": "exposures",
                    "title": "Sottodominio con rischio takeover",
                    "detail": (
                        f"{', '.join(hosts_risk)}: CNAME verso servizio "
                        "noto con risposta 'non rivendicato'. Rischio da "
                        "verificare; nessuna rivendicazione tentata."
                    ),
                })
            if int(exp_data.get("public_bucket_count") or 0):
                buckets = [
                    f"{b.get('provider')}:{b.get('bucket')}"
                    for b in exp_data.get("buckets") or []
                    if isinstance(b, dict) and b.get("public_listing")
                ]
                findings.append({
                    "code": "WEB_PUBLIC_BUCKET", "severity": "high",
                    "confidence": "medium", "kind": "fact", "area": "domain",
                    "basis": "exposures",
                    "title": "Bucket cloud con listing pubblico",
                    "detail": (
                        f"{', '.join(buckets)}: listing pubblico rilevato "
                        "existence-only, contenuto non scaricato. Nome "
                        "derivato dal dominio: collegamento da confermare."
                    ),
                })
        # theHarvester: email e host del dominio da fonti pubbliche.
        # Strumento esterno (pip): se non installato salta, non fallisce.
        harvester = process_source(
            self.services.process_runner,
            "theharvester",
            ["theHarvester", "-d", domain, "-b", "all"],
            self.config.theharvester_timeout,
            label=f"{self.config.process_label_prefix}:theharvester",
        )
        if harvester.data is not None:
            harvester = SourceResult(
                harvester.source_id,
                _parse_theharvester(harvester.data, domain),
                harvester.status,
                harvester.raw,
                harvester.metadata,
            )
        collect(harvester)

        web = self.services.public_web
        collect_web_sources(
            target,
            web,
            (domain, domain, domain),
            data,
            statuses,
            errors,
            raw_sources,
            findings,
        )
        maybe_analyze(
            target, self.services, do_analyze, data, statuses, errors, raw_sources
        )
        data["performance"] = {"mode":"full","elapsed_seconds":round(time.monotonic()-started,2),"source_seconds":dict(timings),"slowest_sources":sorted(timings.items(),key=lambda x:-x[1])[:5],"pending_sources":sorted(pending),"skipped_sources":[],"comparable_to_full":True}
        return finish_result(
            target, data, statuses, errors, raw_sources, findings, self.services.clock
        )

    def config_for_pivots(self) -> ScannerConfig:
        return self.config


def scan_domain(
    target: Target,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    return DomainScanner(services or ScannerServices()).scan(target, do_analyze)
