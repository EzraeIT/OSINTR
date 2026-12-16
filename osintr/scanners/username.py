"""Username scanner with process-group-safe Sherlock/socialscan execution."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..analysis.content import extract_profile_urls, strip_ansi
from ..analysis.social_match import assess_social_profiles, normalize_platform_name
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


_PROFILE_LINE_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_ALIAS_PATTERNS = (
    re.compile(r"(?i)\balias(?:es)?\s*(?:found|discovered)?\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9._-]{1,63})"),
    re.compile(r"(?i)\busername\s+([A-Za-z0-9][A-Za-z0-9._-]{1,63})\s+is linked to\b"),
    re.compile(r"(?i)\blinked username\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9._-]{1,63})"),
)


def _found_profile_lines(raw: Any) -> list[str]:
    """Solo righe ``[+]`` con URL profilo, deduplicate per URL canonico."""
    found: list[str] = []
    seen: set[str] = set()
    for raw_line in strip_ansi(str(raw or "")).splitlines():
        line = raw_line.strip()
        if not line.startswith("[+]"):
            continue
        match = _PROFILE_LINE_RE.search(line)
        if not match:
            continue
        url = match.group(0).rstrip(".,;:!?")
        key = url.casefold().rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        found.append(line[3:].strip())
    return found


def _parse_maigret(value: dict[str, Any]) -> dict[str, Any]:
    """Estrae siti trovati e alias dall'output testuale di Maigret.

    Maigret stampa ``[+] Sito: URL`` per i riscontri (come Sherlock) e
    puo' segnalare alias scoperti. Il punteggio di affidabilita' per
    sito non e' nell'output testuale breve: i riscontri sono esistenza
    del profilo, non prova che appartenga alla stessa persona.
    Attenzione (verificato live 2026-12-11): Maigret stampa anche
    righe di servizio che iniziano con ``[+]`` ma non sono riscontri
    ("[+] DB auto-update: ...", "[+] MAIGRET 0.6.7 - ...", "[+] Using
    sites database: ..."): si contano solo le righe con un URL.
    """
    raw = value.get("raw_output", "")
    found = _found_profile_lines(raw)
    aliases: list[str] = []
    seen_aliases: set[str] = set()
    for line in strip_ansi(str(raw or "")).splitlines():
        for pattern in _ALIAS_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            alias = match.group(1).strip(" .,;:)")
            key = alias.casefold()
            if (
                key not in seen_aliases
                and ".." not in alias
                and key not in {"http", "https", "www"}
                and not line[match.end(1):].lstrip().startswith("://")
            ):
                seen_aliases.add(key)
                aliases.append(alias)
    return {
        "found_on": found,
        "found_count": len(found),
        "aliases": sorted(aliases, key=str.casefold),
        "raw_output": raw,
        "_note": "stesso handle su piu' siti = possibile omonimia finche' non c'e' una corroborazione indipendente",
    }


def _parse_sherlock(value: dict[str, Any]) -> dict[str, Any]:
    raw = value.get("raw_output", "")
    found = _found_profile_lines(raw)
    return {
        "found_on": found,
        "found_count": len(found),
        "raw_output": raw,
        "_note": "stesso handle su piu' siti = possibile omonimia finche' non c'e' una corroborazione indipendente",
    }


def _parse_socialscan(value: dict[str, Any]) -> dict[str, Any]:
    taken: list[str] = []
    available: list[str] = []
    unknown: list[str] = []
    seen: set[tuple[str, str]] = set()
    for raw_line in strip_ansi(str(value.get("raw_output", ""))).splitlines():
        clean = raw_line.strip()
        lowered = clean.casefold()
        if not clean or lowered.startswith(("platform", "-", "[*]", "checking")):
            continue
        # Ordine essenziale: "not available"/"unavailable" contengono
        # "available" ma significano profilo presente o esito ambiguo,
        # mai disponibilita' confermata.
        if any(marker in lowered for marker in (
            "not available", "already taken", "username taken", ": taken",
            " taken", "registered",
        )):
            bucket_name, bucket = "taken", taken
        elif any(marker in lowered for marker in (
            "unavailable", "error", "timeout", "rate limit", "429",
            "blocked", "captcha", "unknown", "failed",
        )):
            bucket_name, bucket = "unknown", unknown
        elif "available" in lowered or "not taken" in lowered:
            bucket_name, bucket = "available", available
        else:
            bucket_name, bucket = "unknown", unknown
        key = (bucket_name, lowered)
        if key not in seen:
            seen.add(key)
            bucket.append(clean)
    return {
        "taken_on": taken,
        "available_on": available,
        "unclear_or_errors": unknown,
        "raw_output": str(value.get("raw_output", ""))[:3000],
        "_note": "taken prova esistenza dell'handle, non identita' della persona",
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


def _social_matching(
    username: str,
    footprint: Mapping[str, Any],
    contacts: list[dict[str, Any]],
    context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Classifica i profili trovati senza attribuire identita'.

    Sherlock/Maigret/socialscan provano esistenza dell'handle, non che
    i profili appartengano alla stessa persona. Solo un contesto con
    link ufficiale/reciproco o identificatori condivisi corrobora.
    """
    profiles: list[dict[str, Any]] = []
    for source in ("sherlock", "maigret"):
        payload = footprint.get(source)
        if not isinstance(payload, Mapping):
            continue
        for line in payload.get("found_on", []) or []:
            text = str(line)
            match = _PROFILE_LINE_RE.search(text)
            platform = text.split(":", 1)[0].strip() if ":" in text else ""
            profiles.append({
                "source": source,
                "platform": platform,
                "handle": username,
                "url": match.group(0).rstrip(".,;:!?") if match else "",
                "status": "found",
            })
        for alias in payload.get("aliases", []) or []:
            profiles.append({
                "source": source, "platform": "", "handle": str(alias),
                "status": "found",
            })
    socialscan = footprint.get("socialscan")
    if isinstance(socialscan, Mapping):
        for key, status in (
            ("taken_on", "found"),
            ("available_on", "not_found"),
            ("unclear_or_errors", "unavailable"),
        ):
            for line in socialscan.get(key, []) or []:
                text = str(line).strip()
                platform = re.split(r"[:\s]", text, maxsplit=1)[0] if text else ""
                profiles.append({
                    "source": "socialscan", "platform": platform,
                    "handle": username, "status": status,
                })
    platforms = footprint.get("platforms")
    if isinstance(platforms, Mapping):
        for platform, info in platforms.items():
            if isinstance(info, Mapping):
                profiles.append({
                    "source": "basic_username_check",
                    "platform": str(platform),
                    "handle": username,
                    "url": str(info.get("url") or ""),
                    "status": str(info.get("status") or (
                        "found" if info.get("likely_exists") else "not_found"
                    )),
                })
    for contact in contacts:
        if isinstance(contact, Mapping):
            profiles.append({
                "source": "profile_contacts",
                "platform": str(contact.get("platform") or ""),
                "handle": str(contact.get("handle") or username),
                "url": str(contact.get("url") or ""),
                "status": "found",
                "display_name": contact.get("possible_display_name"),
                "emails_found": contact.get("emails_found") or [],
                "website": contact.get("website") or contact.get("external_url"),
            })
    return assess_social_profiles(username, profiles, context=context)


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
        context: Mapping[str, Any] | None = None,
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
        matching = _social_matching(username, footprint, contacts, context)
        by_url = {
            str(url).casefold().rstrip("/"): profile
            for profile in matching.get("profiles", [])
            for url in profile.get("urls", [])
        }
        by_platform_handle = {
            (
                normalize_platform_name(profile.get("platform")),
                str(profile.get("handle") or "").casefold(),
            ): profile
            for profile in matching.get("profiles", [])
        }
        for contact in contacts:
            profile = by_url.get(str(contact.get("url") or "").casefold().rstrip("/"))
            if profile is None:
                profile = by_platform_handle.get((
                    normalize_platform_name(contact.get("platform")),
                    str(contact.get("handle") or username).casefold(),
                ))
            if profile is not None:
                contact["match_status"] = profile["match_status"]
                contact["match_confidence"] = profile["confidence"]
                contact["identity_assertion"] = False
        data["social_matching"] = matching
        data["contact_discovery"] = {
            "profiles_checked": len(urls),
            "contacts_found": contacts,
            "_note": "email/nomi pubblici in bio; se match_status e' possibile_omonimia possono appartenere a un omonimo e non vanno attribuiti al seed senza corroborazione",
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

    def pivot(self, username: str, context: Mapping[str, Any] | None = None) -> dict[str, Any]:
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
            target, username, footprint, data, statuses, errors, raw_sources,
            findings, context=context,
        )
        return {
            "username_footprint": data["username_footprint"],
            "social_matching": data["social_matching"],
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
