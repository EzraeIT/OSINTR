"""Phone scanner with deterministic local metadata and public-web sources."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from ..analysis.content import analyze_phone
from ..domain.targets import Target
from ..validation.phone import (
    analyze_number_type,
    parse_phone_number,
    phone_metadata,
)
from ._common import (
    ScannerConfig,
    ScannerServices,
    collect_web_sources,
    finish_result,
    maybe_analyze,
)
from .registry_pivot import attach_registry_pivot


@dataclass
class PhoneScanner:
    services: ScannerServices
    config: ScannerConfig = field(default_factory=ScannerConfig)

    def scan(self, target: Target, do_analyze: bool = False) -> dict[str, Any]:
        number = target.normalized
        digits = re.sub(r"[^0-9]", "", number)
        analysis = analyze_phone(number)
        local = {
            "possible": 6 <= len(digits) <= 15,
            "normalized_digits": digits,
            "e164_format": f"+{digits}" if number.strip().startswith("+") else None,
        }
        errors: list[dict[str, Any]] = []
        # Validazione stdlib sempre, anche con phonenumbers: confronto
        # indipendente e fallback se la libreria dice invalido.
        stdlib_validation: dict[str, Any]
        try:
            parsed_std = parse_phone_number(number)
            stdlib_validation = {
                **parsed_std.to_dict(),
                **phone_metadata(parsed_std).to_dict(),
                **analyze_number_type(parsed_std),
                "method": "validazione stdlib E.164 (tabella prefissi parziale, nessuna verifica di rete)",
            }
            stdlib_status = {"status": "ok"}
        except ValueError as exc:
            stdlib_validation = {"error": str(exc)}
            stdlib_status = {"status": "error", "error": str(exc)}
        if "error" in analysis:
            # Library missing or number not parseable: keep local metadata, but
            # surface the failure instead of presenting it as a clean analysis.
            data: dict[str, Any] = {"phone_analysis": {**local, **analysis}}
            statuses: dict[str, dict[str, Any]] = {
                "phone_analysis": {"status": "error", "error": analysis["error"]}
            }
            errors.append({"source": "phone_analysis", "message": analysis["error"]})
            data["phone_validation"] = stdlib_validation
            statuses["phone_validation"] = stdlib_status
            if stdlib_status["status"] == "error":
                errors.append({"source": "phone_validation", "message": stdlib_status["error"]})
        else:
            if analysis.get("valid") is False:
                analysis = {**analysis, "_note": "phonenumbers: numero possibile ma non valido secondo il piano di numerazione: non trattarlo come utenza reale"}
            data = {"phone_analysis": analysis, "phone_validation": stdlib_validation}
            statuses = {"phone_analysis": {"status": "ok"}, "phone_validation": stdlib_status}
            if stdlib_status["status"] == "error":
                # Tabella stdlib parziale: un prefisso fuori tabella non
                # e' un errore del numero se phonenumbers lo valida.
                statuses["phone_validation"] = {"status": "skipped", "reason": stdlib_status["error"] + " (tabella stdlib parziale)"}
        raw_sources: dict[str, Any] = {}
        findings: list[dict[str, Any]] = []
        collect_web_sources(
            target,
            self.services.public_web,
            (f'"{number}"', number, f'"{number}"'),
            data,
            statuses,
            errors,
            raw_sources,
            findings,
        )
        # Pivot dai registri: il telefono da solo non interroga mai i
        # registri; il collegamento con le società esiste solo nei dati di
        # registro già raccolti nella stessa cartella di output (es. il
        # telefono registrato di un CNPJ scansionato in precedenza). Non
        # esiste un lookup inverso pubblico telefono -> CNPJ.
        attach_registry_pivot(
            target, data, statuses, errors, findings, self.services
        )
        maybe_analyze(
            target, self.services, do_analyze, data, statuses, errors, raw_sources
        )
        return finish_result(
            target, data, statuses, errors, raw_sources, findings, self.services.clock
        )


def scan_phone(
    target: Target,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    return PhoneScanner(services or ScannerServices()).scan(target, do_analyze)
