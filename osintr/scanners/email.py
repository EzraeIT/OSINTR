"""Email scanner using bounded local tools plus passive public-web sources."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..analysis.content import parse_holehe
from ..domain.targets import Target
from ..sources._common import SourceResult
from ..validation.email import FREE_PROVIDERS, analyze_email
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
from .registry_pivot import attach_registry_pivot, whois_organization


@dataclass
class EmailScanner:
    services: ScannerServices
    config: ScannerConfig = field(default_factory=ScannerConfig)

    def scan(self, target: Target, do_analyze: bool = False) -> dict[str, Any]:
        email = target.normalized.lower()
        data: dict[str, Any] = {}
        statuses: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, Any]] = []
        raw_sources: dict[str, Any] = {}
        findings: list[dict[str, Any]] = []
        # Analisi tecnica locale (disposable/free/TLD/pattern): segnale
        # dichiarato, mai prova di frode; prima esisteva ma lo scanner
        # non la raccoglieva.
        try:
            local_risk = analyze_email(email)
            data["email_local_analysis"] = local_risk.to_dict()
            statuses["email_local_analysis"] = {"status": "ok"}
            if local_risk.is_disposable:
                findings.append({
                    "code": "EMAIL_DISPOSABLE", "severity": "low",
                    "confidence": "high", "kind": "fact", "area": "email",
                    "basis": "email_local_analysis",
                    "title": "Dominio email temporaneo noto",
                    "detail": "Il dominio e' nella lista nota dei servizi di posta temporanea: identita' debole, non prova di frode.",
                })
        except ValueError as exc:
            data["email_local_analysis"] = {"error": str(exc)}
            statuses["email_local_analysis"] = {"status": "error", "error": str(exc)}
            errors.append({"source": "email_local_analysis", "message": str(exc)})
        for source_id, command, timeout, key in (
            ("holehe", ["holehe", email], self.config.holehe_timeout, "holehe"),
            (
                "socialscan",
                ["socialscan", email],
                self.config.socialscan_timeout,
                "socialscan",
            ),
        ):
            result = process_source(
                self.services.process_runner,
                source_id,
                command,
                timeout,
                label=f"{self.config.process_label_prefix}:{source_id}",
            )
            if source_id == "holehe" and result.data is not None:
                result = SourceResult(
                    result.source_id,
                    {
                        **parse_holehe(str(result.data.get("raw_output", ""))),
                        "raw_output": result.data.get("raw_output", ""),
                    },
                    result.status,
                    result.raw,
                    result.metadata,
                )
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
            (f'"{email}"', email, f'"{email}"'),
            data,
            statuses,
            errors,
            raw_sources,
            findings,
        )
        content = self.services.web_content
        modern: dict[str, Any] = {}
        for source_id, key, method in (
            ("gravatar", "gravatar", "gravatar"),
            ("github_email", "github", "github_email"),
            ("breaches", "breaches", "breaches"),
        ):
            if content is None:
                result = empty_source(source_id, "WebContentSources non configurato")
            else:
                result = safe_call(source_id, getattr(content, method), email)
            scratch: dict[str, Any] = {}
            collect_source(
                target,
                scratch,
                statuses,
                errors,
                raw_sources,
                result,
                key=key,
                findings=findings,
            )
            modern[key] = (
                result.data
                if result.data is not None
                else {result.status.status: result.status.error or result.status.reason}
            )
        # LeakCheck (fonti breach datate + campi esposti) e Hudson Rock
        # (email nei log infostealer): complementari a XposedOrNot.
        infra = self.services.infrastructure
        for source_id, key, method in (
            ("leakcheck", "leakcheck", "leakcheck"),
            ("hudsonrock", "hudsonrock", "hudsonrock_email"),
        ):
            fn = getattr(infra, method, None) if infra is not None else None
            if fn is None:
                result = empty_source(
                    source_id, "InfrastructureSources non configurato"
                )
            else:
                result = safe_call(source_id, fn, email)
            scratch = {}
            collect_source(
                target,
                scratch,
                statuses,
                errors,
                raw_sources,
                result,
                key=key,
                findings=findings,
            )
            modern[key] = (
                result.data
                if result.data is not None
                else {result.status.status: result.status.error or result.status.reason}
            )
        data["modern_checks"] = modern
        # Pivot email -> dominio: a differenza del telefono, per il dominio
        # esistono fonti pubbliche reali (WHOIS + reputazione). Il dominio
        # dichiara una società solo se il WHOIS ne riporta
        # l'organizzazione, o se il dominio è già stato scansionato in
        # precedenza con società collegata (pivot sui report raccolti).
        # Non esiste invece un lookup inverso email -> CNPJ/società.
        domain = email.rsplit("@", 1)[1] if "@" in email else ""
        if domain:
            self._domain_pivot(
                target, domain, data, statuses, errors, raw_sources, findings
            )
            # Collegamenti con i dati di registro già raccolti (email e/o
            # dominio presenti in report precedenti della stessa cartella).
            attach_registry_pivot(
                target,
                data,
                statuses,
                errors,
                findings,
                self.services,
                extra_domain=domain,
            )
        else:
            data["domain_pivot"] = {
                "domain": "",
                "_note": "indirizzo senza dominio: nessun pivot sul dominio",
            }
            statuses["domain_pivot"] = {
                "status": "skipped",
                "reason": "nessun dominio nell'indirizzo",
            }
            attach_registry_pivot(
                target, data, statuses, errors, findings, self.services
            )
        maybe_analyze(
            target, self.services, do_analyze, data, statuses, errors, raw_sources
        )
        return finish_result(
            target, data, statuses, errors, raw_sources, findings, self.services.clock
        )

    def _domain_pivot(
        self,
        target: Target,
        domain: str,
        data: dict[str, Any],
        statuses: dict[str, dict[str, Any]],
        errors: list[dict[str, Any]],
        raw_sources: dict[str, Any],
        findings: list[dict[str, Any]],
    ) -> None:
        """WHOIS + reputazione del dominio + eventuale società dichiarata."""

        infra = self.services.infrastructure
        pivot: dict[str, Any] = {
            "domain": domain,
            "free_provider": domain in FREE_PROVIDERS,
        }
        problems: list[str] = []
        if domain in FREE_PROVIDERS:
            pivot["_note"] = (
                "dominio di un provider di posta gratuito: il dominio non "
                "identifica una società e il WHOIS/reputazione riguardano "
                "il provider, non il titolare dell'indirizzo"
            )
        for source_id, method, key in (
            ("whois", "whois", "domain_whois"),
            ("virustotal", "virustotal", "domain_virustotal"),
            ("otx", "otx", "domain_otx"),
            ("urlscan_search", "urlscan_search", "domain_urlscan_search"),
            ("email_auth", "email_auth", "domain_email_auth"),
        ):
            if infra is None:
                result = empty_source(
                    source_id, "InfrastructureSources non configurato"
                )
            elif not callable(getattr(infra, method, None)):
                result = empty_source(source_id, f"adapter senza {method}")
            else:
                result = safe_call(source_id, getattr(infra, method), domain)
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
            if result.status.status == "error":
                problems.append(f"{source_id}: {result.status.error}")
        from ..sources.email_auth import email_auth_finding
        auth_finding = email_auth_finding(data.get("domain_email_auth"))
        if auth_finding and domain not in FREE_PROVIDERS:
            findings.append(auth_finding)
        whois_data = data.get("domain_whois")
        organization = whois_organization(
            whois_data if isinstance(whois_data, dict) else None
        )
        pivot["declares_company"] = organization
        if organization:
            pivot["_note"] = (
                f"il WHOIS del dominio dichiara l'organizzazione "
                f"'{organization}' (da verificare: il registrante non è "
                f"necessariamente il titolare dell'indirizzo)"
            )
        elif statuses.get("domain_whois", {}).get("status") == "ok":
            pivot["_note"] = (
                "il WHOIS del dominio non dichiara un'organizzazione "
                "leggibile: nessuna società collegabile dal solo dominio"
            )
        data["domain_pivot"] = pivot
        if problems:
            # Gli errori delle singole fonti sono già in "errors" via
            # collect_source; qui resta solo lo stato aggregato del pivot.
            statuses["domain_pivot"] = {
                "status": "error",
                "error": "; ".join(problems[:3]),
            }
        else:
            statuses["domain_pivot"] = {"status": "ok"}


def scan_email(
    target: Target,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    return EmailScanner(services or ScannerServices()).scan(target, do_analyze)
