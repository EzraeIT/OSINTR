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
        if "error" in analysis:
            # Library missing or number not parseable: keep local metadata, but
            # surface the failure instead of presenting it as a clean analysis.
            data: dict[str, Any] = {"phone_analysis": {**local, **analysis}}
            statuses: dict[str, dict[str, Any]] = {
                "phone_analysis": {"status": "error", "error": analysis["error"]}
            }
            errors.append({"source": "phone_analysis", "message": analysis["error"]})
            # Fallback senza dipendenze: la validazione stdlib (E.164,
            # metadati tecnici, tipo di linea per IT/ES/BR) non richiede
            # 'phonenumbers' e resta disponibile quando la libreria manca.
            try:
                parsed = parse_phone_number(number)
                data["phone_validation"] = {
                    **parsed.to_dict(),
                    **phone_metadata(parsed).to_dict(),
                    **analyze_number_type(parsed),
                    "method": (
                        "validazione stdlib (phonenumbers non disponibile: "
                        "nessuna verifica di validità sulla rete)"
                    ),
                }
                statuses["phone_validation"] = {"status": "ok"}
            except ValueError as exc:
                data["phone_validation"] = {"error": str(exc)}
                statuses["phone_validation"] = {"status": "error", "error": str(exc)}
        else:
            data = {"phone_analysis": analysis}
            statuses = {"phone_analysis": {"status": "ok"}}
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
