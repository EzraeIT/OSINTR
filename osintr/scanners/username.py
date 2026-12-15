"""Username scanner with process-group-safe Sherlock/socialscan execution."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..analysis.content import extract_profile_urls, strip_ansi
from ..domain.targets import Target, TargetType
from ..sources._common import SourceResult
from ._common import (
    ScannerConfig,
    ScannerServices,
    collect_source,
    collect_web_sources,
    empty_source,
    finish_result,
    maybe_analyze,
    process_source,
    safe_call,
)


def _parse_maigret(value: dict[str, Any]) -> dict[str, Any]:
    """Estrae siti trovati e alias dall'output testuale di Maigret.

    Maigret stampa ``[+] Sito: URL`` per i riscontri (come Sherlock) e
    puo' segnalare alias scoperti ("username ... is linked to ...").
    Il punteggio di affidabilita' per sito non e' nell'output testuale
    breve: i riscontri qui sono informativi e vanno incrociati.
    Attenzione (verificato live 2026-12-11): Maigret stampa anche
    righe di servizio che iniziano con ``[+]`` ma non sono riscontri
    ("[+] DB auto-update: ...", "[+] MAIGRET 0.6.7 - ...", "[+] Using
    sites database: ..."): si contano solo le righe con un URL.
    """
    lines = str(value.get("raw_output", "")).splitlines()
    found = [
        line[3:].strip()
        for line in lines
        if line.strip().startswith("[+]") and "http" in line
    ]
    aliases = sorted(
        {
            line.split(":", 1)[1].strip()
            for line in lines
            if "alias" in line.lower() and ":" in line
        }
    )
    return {
        "found_on": found,
        "found_count": len(found),
        "aliases": aliases,
        "raw_output": value.get("raw_output", ""),
    }


def _parse_sherlock(value: dict[str, Any]) -> dict[str, Any]:
    lines = str(value.get("raw_output", "")).splitlines()
    found = [line[3:].strip() for line in lines if line.strip().startswith("[+]")]
    return {
        "found_on": found,
        "found_count": len(found),
        "raw_output": value.get("raw_output", ""),
    }


def _parse_socialscan(value: dict[str, Any]) -> dict[str, Any]:
    taken: list[str] = []
    available: list[str] = []
    unknown: list[str] = []
    for line in str(value.get("raw_output", "")).splitlines():
        clean = line.strip()
        if not clean or clean.lower().startswith(("platform", "-")):
            continue
        if "taken" in clean.lower():
            taken.append(clean)
        elif "available" in clean.lower():
            available.append(clean)
        else:
            unknown.append(clean)
    return {
        "taken_on": taken,
        "available_on": available,
        "unclear_or_errors": unknown,
        "raw_output": value.get("raw_output", "")[:3000],
    }


def _reshape(result: SourceResult[Any], parser: Any) -> SourceResult[Any]:
    if result.data is None:
        return result
    return SourceResult(
        result.source_id,
        parser(result.data),
        result.status,
        result.raw,
        result.metadata,
    )


def _toutatis_data(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "raw_output": strip_ansi(str(value.get("raw_output", "")))[:2000],
        "_note": "email/telefono, se presenti nell'output, sono parzialmente mascherati da Instagram stesso (es. 'a***o@gmail.com')",
    }


@dataclass
class UsernameScanner:
    services: ScannerServices
    config: ScannerConfig = field(default_factory=ScannerConfig)

    def footprint(
        self,
        target: Target,
        username: str,
        data: dict[str, Any],
        statuses: dict[str, dict[str, Any]],
        errors: list[dict[str, Any]],
        raw_sources: dict[str, Any],
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Sherlock + Maigret + socialscan with the legacy HTTP fallback; returns the
        combined ``username_footprint`` payload and stores per-source status."""

        sherlock = _reshape(
            process_source(
                self.services.process_runner,
                "sherlock",
                [
                    "sherlock",
                    username,
                    "--timeout",
                    "15",
                    "--print-found",
                    "--no-color",
                ],
                self.config.sherlock_timeout,
                label=f"{self.config.process_label_prefix}:sherlock",
            ),
            _parse_sherlock,
        )
        # Maigret: migliaia di siti con punteggio di affidabilita' e
        # scoperta di alias. --top-sites limita il controllo ai 500 siti
        # piu' rilevanti (il controllo completo richiede molti minuti);
        # se lo strumento non e' installato salta, non fallisce.
        # Nota (verificato live 2026-12-11): maigret 0.6.7 NON ha
        # --print-found (stampa i trovati di default, ha solo
        # --print-not-found / --print-errors): non aggiungerlo.
        maigret = _reshape(
            process_source(
                self.services.process_runner,
                "maigret",
                [
                    "maigret",
                    username,
                    "--top-sites",
                    "500",
                    "--timeout",
                    "10",
                    "--no-color",
                    "--no-progressbar",
                ],
                self.config.maigret_timeout,
                label=f"{self.config.process_label_prefix}:maigret",
            ),
            _parse_maigret,
        )
        social = _reshape(
            process_source(
                self.services.process_runner,
                "socialscan",
                ["socialscan", username],
                self.config.socialscan_timeout,
                label=f"{self.config.process_label_prefix}:socialscan",
            ),
            _parse_socialscan,
        )
        for result in (sherlock, maigret, social):
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                result,
                key=result.source_id,
                findings=findings,
            )
        footprint: dict[str, Any] = {}
        available = [r for r in (sherlock, maigret, social) if r.status.status != "skipped"]
        if not available:
            content = self.services.web_content
            if content is None:
                fallback = empty_source(
                    "basic_username_check", "WebContentSources non configurato"
                )
            else:
                fallback = safe_call(
                    "basic_username_check", content.basic_username_check, username
                )
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                fallback,
                key="basic_username_check",
                findings=findings,
            )
            footprint = {"engine": "fallback_basic", **(fallback.data or {})}
        else:
            for result in available:
                footprint[result.source_id] = result.data
            footprint["engine"] = "+".join(r.source_id for r in available)
        data["username_footprint"] = footprint
        return footprint

    def contacts_and_instagram(
        self,
        target: Target,
        username: str,
        footprint: dict[str, Any],
        data: dict[str, Any],
        statuses: dict[str, dict[str, Any]],
        errors: list[dict[str, Any]],
        raw_sources: dict[str, Any],
        findings: list[dict[str, Any]],
    ) -> None:
        urls = extract_profile_urls(footprint)
        content = self.services.web_content
        contacts: list[dict[str, Any]] = []
        failed: list[str] = []
        for url in urls:
            if content is None:
                break
            result = safe_call("profile_contacts", content.profile_contacts, url)
            if result.status.status == "error":
                failed.append(f"{url}: {result.status.error}")
            elif result.data:
                contacts.append(result.data)
        data["contact_discovery"] = {
            "profiles_checked": len(urls),
            "contacts_found": contacts,
            "_note": "email/nomi trovati solo se pubblicati volontariamente in bio dal titolare del profilo - non è una violazione di privacy, sono dati già pubblici sulla pagina stessa",
        }
        if failed:
            data["contact_discovery"]["_errors"] = failed
            statuses["contact_discovery"] = {
                "status": "error",
                "error": "; ".join(failed[:3]),
            }
            errors.append(
                {"source": "contact_discovery", "message": "; ".join(failed[:3])}
            )
        else:
            statuses["contact_discovery"] = {"status": "ok"}
        session = self.config.instagram_session_id
        if not session:
            toutatis = empty_source(
                "toutatis",
                "Instagram disabilitato per scelta dell'utente (modulo spento: nessuna verifica Instagram eseguita)",
            )
        else:
            toutatis = _reshape(
                process_source(
                    self.services.process_runner,
                    "toutatis",
                    ["toutatis", "-u", username, "-s", session],
                    self.config.toutatis_timeout,
                    label=f"{self.config.process_label_prefix}:toutatis",
                ),
                _toutatis_data,
            )
        collect_source(
            target,
            data,
            statuses,
            errors,
            raw_sources,
            toutatis,
            key="instagram_toutatis",
            findings=findings,
        )

    def pivot(self, username: str) -> dict[str, Any]:
        """Full username pivot used for official social handles found on sites."""

        target = Target(username, username, TargetType.USERNAME)
        data: dict[str, Any] = {}
        statuses: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, Any]] = []
        raw_sources: dict[str, Any] = {}
        findings: list[dict[str, Any]] = []
        footprint = self.footprint(
            target, username, data, statuses, errors, raw_sources, findings
        )
        self.contacts_and_instagram(
            target, username, footprint, data, statuses, errors, raw_sources, findings
        )
        return {
            "username_footprint": data["username_footprint"],
            "contact_discovery": data["contact_discovery"],
            "instagram_toutatis": data["instagram_toutatis"],
            "source_status": statuses,
            "errors": errors,
        }

    def scan(self, target: Target, do_analyze: bool = False) -> dict[str, Any]:
        username = target.normalized
        data: dict[str, Any] = {}
        statuses: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, Any]] = []
        raw_sources: dict[str, Any] = {}
        findings: list[dict[str, Any]] = []
        footprint = self.footprint(
            target, username, data, statuses, errors, raw_sources, findings
        )
        self.contacts_and_instagram(
            target, username, footprint, data, statuses, errors, raw_sources, findings
        )
        # Arctic Shift (archivio Reddit pubblico) e Hudson Rock
        # (username nei log infostealer): senza chiave.
        infra = self.services.infrastructure
        for source_id, key, method in (
            ("arcticshift", "arcticshift", "arcticshift"),
            ("hudsonrock", "hudsonrock", "hudsonrock_username"),
        ):
            fn = getattr(infra, method, None) if infra is not None else None
            if fn is None:
                result = empty_source(
                    source_id, "InfrastructureSources non configurato"
                )
            else:
                result = safe_call(source_id, fn, username)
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
        collect_web_sources(
            target,
            self.services.public_web,
            (f'"{username}"', username, f'"{username}"'),
            data,
            statuses,
            errors,
            raw_sources,
            findings,
        )
        maybe_analyze(
            target, self.services, do_analyze, data, statuses, errors, raw_sources
        )
        return finish_result(
            target, data, statuses, errors, raw_sources, findings, self.services.clock
        )


def scan_username(
    target: Target,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    return UsernameScanner(services or ScannerServices()).scan(target, do_analyze)
