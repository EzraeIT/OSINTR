"""Shared orchestration helpers for target scanners.

The helpers in this module deliberately know only source contracts and domain
models.  They turn one ``SourceResult`` into the legacy-compatible result
shape while retaining the diagnostic status and raw provider payload.
"""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass, field
from datetime import timezone
from typing import Any, Callable, Mapping, Protocol

from ..analysis.content import build_dork_queries
from ..analysis.verdict import compute_verdict
from ..domain.findings import Finding
from ..domain.results import SourceStatus, build_result
from ..domain.targets import Target
from ..ports.clock import Clock, SystemClock
from ..ports.http import HttpClient
from ..ports.processes import ProcessResult, ProcessRunner
from ..sources._common import (
    SourceResult,
    error_result,
    ok_result,
    skipped_result,
)
from ..sources.infrastructure import InfrastructureSources
from ..sources.process_runner import sanitized_subprocess_env
from ..sources.public_web import PublicWebSources
from ..sources.registries import RegistrySources
from ..sources.blockchain import BlockchainSources
from ..sources.sanctions import SanctionsCache
from ..sources.gemini import GeminiSource
from ..sources.ai_chain import AIChain
from ..sources.web_content import WebContentSources


class SourceCallable(Protocol):
    def __call__(self, *args: Any) -> SourceResult[Any]: ...


@dataclass
class ScannerServices:
    """Explicit dependencies shared by scanners.

    ``http`` is retained for callers that provide a lightweight scanner setup;
    source adapters remain the only components allowed to use it directly.
    """

    infrastructure: InfrastructureSources | None = None
    public_web: PublicWebSources | None = None
    registries: RegistrySources | None = None
    process_runner: ProcessRunner | None = None
    http: HttpClient | None = None
    clock: Clock = field(default_factory=SystemClock)
    blockchain: BlockchainSources | None = None
    sanctions: SanctionsCache | None = None
    web_content: WebContentSources | None = None
    gemini: GeminiSource | None = None
    # Catena di fallback AI (Gemini -> Groq -> OpenRouter). Se presente,
    # ``maybe_analyze`` la usa al posto di ``gemini``; altrimenti resta
    # il comportamento storico (solo Gemini).
    ai_chain: AIChain | None = None
    # Cartella di output con i report già raccolti: se impostata, gli
    # scanner telefono/email/persona vi cercano collegamenti con i dati di
    # registro precedenti (pivot, vedi scanners/registry_pivot.py).
    # ``None`` = pivot disattivato con motivo esplicito.
    prior_reports_dir: str | None = None
    progress: Callable[[str], None] | None = None
    partial_snapshot: Callable[[Mapping[str, Any]], None] | None = None

    def content_or_none(self) -> WebContentSources | None:
        return self.web_content


@dataclass(frozen=True)
class ScannerConfig:
    """Bounded scanner settings; no environment or global configuration."""

    sherlock_timeout: float = 120.0
    socialscan_timeout: float = 90.0
    holehe_timeout: float = 120.0
    toutatis_timeout: float = 30.0
    maigret_timeout: float = 180.0
    theharvester_timeout: float = 180.0
    instagram_session_id: str | None = None
    pivot_max_emails: int = 3
    pivot_max_phones: int = 2
    pivot_max_addresses: int = 2
    pivot_max_company_ids: int = 2
    pivot_max_handles: int = 2
    process_label_prefix: str = "osintr"
    # Worker per provider indipendenti/fetch JS (default iSH-safe).
    workers: int = 4
    fast: bool = False
    source_timeout: float = 180.0
    scan_deadline: float = 0.0  # 0=nessuna deadline rigida


def timestamp(clock: Clock) -> str:
    value = clock.now()
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def empty_source(source_id: str, reason: str) -> SourceResult[Any]:
    return skipped_result(source_id, reason)


def failed_source(source_id: str, exc: Exception) -> SourceResult[Any]:
    return error_result(source_id, f"{type(exc).__name__}: {exc}")


def collect_source(
    target: Target,
    data: dict[str, Any],
    statuses: dict[str, dict[str, Any]],
    errors: list[dict[str, Any]],
    raw_sources: dict[str, Any],
    result: SourceResult[Any],
    *,
    key: str | None = None,
    finding_area: str | None = None,
    findings: list[dict[str, Any]] | None = None,
) -> None:
    """Store a source result without converting errors into empty data."""

    source_id = result.source_id
    output_key = key or source_id
    data[output_key] = result.data
    statuses[source_id] = result.status.to_dict()
    if result.raw is not None:
        raw_sources[source_id] = result.raw
    if result.status.status == "error":
        item = {
            "source": source_id,
            "message": result.status.error or "errore fonte non specificato",
        }
        if item not in errors:
            errors.append(item)
    if findings is not None and _has_evidence(result.data):
        area = finding_area or target.type
        finding = Finding(
            code=f"SRC_{source_id.upper()}_EVIDENCE",
            severity="info",
            confidence="weak" if target.type == "person" else "medium",
            kind="fact",
            area=area,
            basis=source_id,
            params={"source": source_id, "target": target.normalized},
            title=f"Evidenza da {source_id}",
            detail="La fonte ha restituito dati utilizzabili; la presenza non prova da sola l'identità.",
        )
        findings.append(finding.to_dict())


def _has_evidence(value: Any) -> bool:
    if isinstance(value, list):
        return bool(value)
    if not isinstance(value, Mapping):
        return value is not None and value != ""
    if value.get("found") is True or value.get("page_found") is True:
        return True
    for key in ("count", "found_count", "match_count", "cve_count"):
        if isinstance(value.get(key), int) and value[key] > 0:
            return True
    for key in ("results", "records", "subdomains", "co_hosted_domains", "matches"):
        if isinstance(value.get(key), list) and value[key]:
            return True
    return False


def finish_result(
    target: Target,
    data: dict[str, Any],
    statuses: dict[str, dict[str, Any]],
    errors: list[dict[str, Any]],
    raw_sources: dict[str, Any],
    findings: list[dict[str, Any]],
    clock: Clock,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target": target.normalized,
        "type": target.type,
        "scanned_at": timestamp(clock),
        "target_raw": target.raw,
        "target_normalized": target.normalized,
        "findings": findings,
        "errors": list(
            {
                (str(item.get("source")), str(item.get("message"))): item
                for item in errors
                if isinstance(item, Mapping)
            }.values()
        ),
        "source_status": statuses,
    }
    payload.update(data)
    if raw_sources:
        payload["raw_sources"] = raw_sources
    # Verdetto sul solo dato raccolto (mai su dati inventati): ogni
    # scansione di singolo target lo porta nel JSON e nei report.
    payload["verdict"] = compute_verdict(payload)
    return build_result(
        payload,
        raw=target.raw,
        normalized=target.normalized,
        target_class=target.type,
    )


def _resolve_tool(command: list[str]) -> list[str]:
    """Trova l'eseguibile: prima sul PATH, poi accanto all'interprete Python.

    Gli strumenti del venv (holehe, socialscan) vivono in ``.venv/bin``,
    che di solito non e' nel PATH quando si lancia ``python -m osintr``:
    senza questa risoluzione lo scanner li segnalerebbe come "non
    installati" anche quando ci sono.
    """
    name = command[0]
    if shutil.which(name):
        return command
    candidate = os.path.join(os.path.dirname(sys.executable), name)
    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
        return [candidate, *command[1:]]
    return command


def process_source(
    runner: ProcessRunner | None,
    source_id: str,
    command: list[str],
    timeout: float,
    *,
    label: str,
) -> SourceResult[dict[str, Any]]:
    if runner is None:
        return skipped_result(source_id, "ProcessRunner non configurato")
    command = _resolve_tool(command)
    try:
        result: ProcessResult = runner.run(
            command,
            timeout=timeout,
            label=label,
            env=sanitized_subprocess_env(),
        )
    except Exception as exc:
        return failed_source(source_id, exc)
    if result.error and "FileNotFoundError" in result.error:
        return skipped_result(source_id, f"{command[0]} non installato")
    if result.timed_out:
        return error_result(
            source_id,
            f"{command[0]} timeout ({timeout:g}s superati)",
            data={"status": "timeout", "error": result.stderr.strip()},
            metadata={"process_status": result.status},
        )
    if result.error:
        return error_result(source_id, result.error)
    if not result.ok:
        return error_result(
            source_id,
            result.stderr.strip() or f"{command[0]} exit {result.returncode}",
            data={"status": "failed", "raw_output": result.stdout[:3000]},
            metadata={"process_status": result.status},
        )
    return SourceResult(
        source_id,
        {"raw_output": result.stdout[:5000]},
        status=SourceStatus("ok"),
        raw={"stdout": result.stdout, "stderr": result.stderr},
    )


def no_network_result(target: Target, reason: str, clock: Clock) -> dict[str, Any]:
    statuses = {"scanner": {"status": "skipped", "reason": reason}}
    return finish_result(
        target,
        {"_note": reason},
        statuses,
        [],
        {},
        [],
        clock,
    )


def safe_call(
    source_id: str,
    callback: Callable[..., SourceResult[Any]],
    *args: Any,
    **kwargs: Any,
) -> SourceResult[Any]:
    try:
        return callback(*args, **kwargs)
    except Exception as exc:  # provider boundaries must become explicit errors
        return failed_source(source_id, exc)


def run_dorking(
    web: PublicWebSources, value: str, kind: str
) -> tuple[dict[str, Any], list[str]]:
    """Run the legacy dork set for ``kind``; returns ``(query -> result, errors)``."""

    output: dict[str, Any] = {}
    problems: list[str] = []
    for query in build_dork_queries(value, kind):
        result = safe_call("web_search", web.search, query)
        output[query] = (
            result.data
            if result.data is not None
            else {result.status.status: result.status.error or result.status.reason}
        )
        if result.status.status == "error":
            problems.append(f"{query}: {result.status.error}")
    return output, problems


def collect_web_sources(
    target: Target,
    web: PublicWebSources | None,
    queries: tuple[str, str, str],
    data: dict[str, Any],
    statuses: dict[str, dict[str, Any]],
    errors: list[dict[str, Any]],
    raw_sources: dict[str, Any],
    findings: list[dict[str, Any]],
    kind: str | None = None,
) -> None:
    """Dorking set, Telegram and IntelligenceX with explicit per-source status.

    ``queries`` is ``(dork target, telegram query, IntelligenceX query)``;
    ``kind`` selects the legacy dork set (domain/email/phone/username).
    ``data['dorking']`` maps each query to its result, as in the legacy JSON.
    """

    if web is None:
        for source, key in (
            ("web_search", "dorking"),
            ("telegram", "telegram"),
            ("intelligence_x", "darkweb"),
        ):
            collect_source(
                target,
                data,
                statuses,
                errors,
                raw_sources,
                empty_source(source, "PublicWebSources non configurato"),
                key=key,
                findings=findings,
            )
        return
    search_target, telegram_query, intelx_query = queries
    dorking: dict[str, Any] = {}
    status: dict[str, Any] | None = None
    for query in build_dork_queries(search_target, kind or target.type):
        result = safe_call("web_search", web.search, query)
        dorking[query] = (
            result.data
            if result.data is not None
            else {result.status.status: result.status.error or result.status.reason}
        )
        if result.raw is not None:
            raw_sources[f"web_search:{query}"] = result.raw
        current = result.status.to_dict()
        if result.status.status == "error":
            errors.append(
                {"source": "web_search", "message": result.status.error or "errore"}
            )
        if status is None or status.get("status") != "error":
            status = current
        if _has_evidence(result.data) and findings is not None:
            findings.append(
                Finding(
                    code="SRC_WEB_SEARCH_EVIDENCE",
                    severity="info",
                    confidence="weak" if target.type == "person" else "medium",
                    kind="fact",
                    area=target.type,
                    basis="web_search",
                    params={"source": "web_search", "target": target.normalized},
                    title="Evidenza da web_search",
                    detail="La fonte ha restituito dati utilizzabili; la presenza non prova da sola l'identità.",
                ).to_dict()
            )
    data["dorking"] = dorking
    statuses["web_search"] = status or {"status": "ok"}
    for source_id, result, key in (
        ("telegram", safe_call("telegram", web.telegram, telegram_query), "telegram"),
        (
            "intelligence_x",
            safe_call("intelligence_x", web.intelligence_x, intelx_query),
            "darkweb",
        ),
    ):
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


def maybe_analyze(
    target: Target,
    services: ScannerServices,
    do_analyze: bool,
    data: dict[str, Any],
    statuses: dict[str, dict[str, Any]],
    errors: list[dict[str, Any]],
    raw_sources: dict[str, Any],
) -> None:
    """Sintesi AI facoltativa; assenza di chiavi/provider e' uno skip esplicito.

    Con la catena di fallback (Gemini -> Groq -> OpenRouter) si prova ogni
    provider configurato finche' uno restituisce l'analisi; senza catena
    resta il comportamento storico (solo Gemini).
    """

    if not do_analyze:
        return
    analyzer = services.ai_chain if services.ai_chain is not None else services.gemini
    if analyzer is None:
        result = empty_source("gemini_analysis", "Sintesi AI non configurata")
    else:
        def cited_analysis() -> SourceResult[dict[str, Any]]:
            # Mai report grezzo/testo libero al provider: snapshot minimo,
            # evidenze redatte e affermazioni con citazioni validate.
            from ..analysis.ai_insights import explain_verdict

            snapshot = {
                "target": target.normalized,
                "type": target.type,
                "verdict": data.get("verdict") or {},
                "findings": data.get("findings") or [],
                "source_status": statuses,
                "correlations": data.get("correlations") or [],
            }
            outcome = explain_verdict(analyzer, snapshot)
            if outcome.get("status") == "ok":
                return ok_result("gemini_analysis", {
                    "analysis": outcome.get("text") or "",
                    "affermazioni": outcome.get("affermazioni") or [],
                    "limiti": outcome.get("limiti") or [],
                    "prossimi_passi": outcome.get("prossimi_passi") or [],
                    "citazioni_inventate_rimosse": outcome.get(
                        "citazioni_inventate_rimosse", 0
                    ),
                    "affermazioni_scartate": outcome.get(
                        "affermazioni_scartate", 0
                    ),
                    "provider": outcome.get("provider"),
                    "model_used": outcome.get("model_used"),
                    "provider_tentati": outcome.get("provider_tentati") or [],
                    "note": outcome.get("note"),
                })
            if outcome.get("status") == "skipped":
                return skipped_result(
                    "gemini_analysis",
                    str(outcome.get("error") or "Sintesi AI saltata."),
                )
            return error_result(
                "gemini_analysis",
                str(outcome.get("error") or "Sintesi AI non disponibile."),
            )

        result = safe_call("gemini_analysis", cited_analysis)
    collect_source(
        target, data, statuses, errors, raw_sources, result, key="gemini_analysis"
    )
