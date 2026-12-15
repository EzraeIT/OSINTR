"""Typed dispatch from a classified target to exactly one scanner."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from ..domain.targets import Target, TargetType
from ..scanners._common import ScannerConfig, ScannerServices, no_network_result
from ..scanners.company import CompanyScanner
from ..scanners.domain import DomainScanner
from ..scanners.email import EmailScanner
from ..scanners.person import CompanyNameScanner, PersonScanner
from ..scanners.phone import PhoneScanner
from ..scanners.username import UsernameScanner
from ..scanners.wallet import WalletScanner


class Scanner(Protocol):
    def scan(self, target: Target, do_analyze: bool = False) -> dict[str, Any]: ...


@dataclass
class ScanDispatcher:
    """Composition root for T19 scanners, with injectable scanner doubles."""

    scanners: Mapping[str, Scanner]
    services: ScannerServices

    @classmethod
    def from_services(
        cls, services: ScannerServices, config: ScannerConfig | None = None
    ) -> "ScanDispatcher":
        chosen = config or ScannerConfig()
        return cls(
            scanners={
                TargetType.DOMAIN.value: DomainScanner(services, chosen),
                TargetType.EMAIL.value: EmailScanner(services),
                TargetType.PHONE.value: PhoneScanner(services),
                TargetType.USERNAME.value: UsernameScanner(services),
                TargetType.PERSON.value: PersonScanner(services),
                TargetType.COMPANY_NAME.value: CompanyNameScanner(services),
                TargetType.CNPJ.value: CompanyScanner(services),
                TargetType.PIVA.value: CompanyScanner(services),
                TargetType.NIF_PT.value: CompanyScanner(services),
                TargetType.WALLET_TRON.value: WalletScanner(services),
                TargetType.WALLET_BLOCKCHAIN.value: WalletScanner(services),
            },
            services=services,
        )

    def scan(self, target: Target, do_analyze: bool = False) -> dict[str, Any]:
        scanner = self.scanners.get(target.type)
        if scanner is not None:
            return scanner.scan(target, do_analyze)
        if target.type == TargetType.IBAN.value:
            return no_network_result(
                target,
                "IBAN riconosciuto; nessun controllo di rete previsto da T19",
                self.services.clock,
            )
        if target.type in {TargetType.MALFORMED.value, TargetType.UNKNOWN.value}:
            return no_network_result(
                target,
                "nessuna scansione di rete avviata per target malformato o sconosciuto",
                self.services.clock,
            )
        return no_network_result(
            target,
            f"scanner non configurato per il tipo {target.type}",
            self.services.clock,
        )


def scan_target(
    target: Target, services: ScannerServices, do_analyze: bool = False
) -> dict[str, Any]:
    """Scan one already-classified domain target through explicit services."""

    return ScanDispatcher.from_services(services).scan(target, do_analyze)


def dispatch_scan(
    target: Target,
    scanners: Mapping[str, Scanner] | None = None,
    *,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    """Dispatch one classified target; fake scanner maps make tests offline."""

    chosen_services = services or ScannerServices()
    dispatcher = ScanDispatcher(
        scanners or ScanDispatcher.from_services(chosen_services).scanners,
        chosen_services,
    )
    return dispatcher.scan(target, do_analyze)
