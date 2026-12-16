"""Wallet scanner boundary; on-chain and OFAC work belongs to T20."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..domain.targets import Target
from ..analysis.addresses import classify_address
from ._common import ScannerConfig, ScannerServices, no_network_result


@dataclass
class WalletScanner:
    services: ScannerServices
    config: ScannerConfig = field(default_factory=ScannerConfig)

    def scan(self, target: Target, do_analyze: bool = False) -> dict[str, Any]:
        family = classify_address(target.normalized)
        statuses: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, Any]] = []
        snapshots: list[dict[str, Any]] = []
        if self.services.blockchain is None:
            return no_network_result(
                target, "adapter blockchain non configurato", self.services.clock
            )
        for result in self.services.blockchain.snapshot(
            family or "evm", target.normalized
        ):
            statuses[result.source_id] = result.status.to_dict()
            if result.data is not None:
                snapshots.append(result.data)
            if result.status.status == "error":
                errors.append(
                    {"source": result.source_id, "message": result.status.error}
                )
        # Explorer con chiave (BscScan via Etherscan V2 per indirizzi EVM, Tronscan per
        # Tron): saldo e token. Disabilitati senza chiave, la scansione
        # continua senza questi dati; l'attivita' on-chain e' informativa
        # e non muove il verdetto da sola.
        infra = self.services.infrastructure
        explorer_result = None
        if infra is not None:
            if family == "tron":
                explorer_result = infra.tronscan(target.normalized)
            elif family == "btc":
                # mempool.space: saldo + transazioni recenti (senza chiave).
                explorer_result = infra.bitcoin(target.normalized)
            elif family in ("evm", "eth"):
                explorer_result = infra.bscscan(target.normalized)
            # xrp/xlm/ltc/doge/sol: snapshot pubblico gia' raccolto,
            # nessun explorer con chiave applicabile (mai BscScan a vuoto).
        if explorer_result is not None:
            statuses[explorer_result.source_id] = explorer_result.status.to_dict()
            if explorer_result.data is not None:
                snapshots.append(explorer_result.data)
            if explorer_result.status.status == "error":
                errors.append(
                    {
                        "source": explorer_result.source_id,
                        "message": explorer_result.status.error,
                    }
                )
        ofac_matches: list[str] = []
        if self.services.sanctions is not None:
            ofac_matches = self.services.sanctions.match(target.normalized)
            statuses["ofac"] = dict(
                self.services.sanctions.source_status.get(
                    "ofac", {"status": "unavailable"}
                )
            )
        else:
            statuses["ofac"] = {
                "status": "skipped",
                "reason": "cache sanzioni non configurata",
            }
        findings = []
        if ofac_matches:
            findings.append(
                {
                    "code": "ONC_SANCTIONED",
                    "severity": "critical",
                    "confidence": "high",
                    "kind": "fact",
                    "area": "onchain",
                    "basis": "OFAC SDN",
                    "params": {"address": target.normalized, "lists": ofac_matches},
                }
            )
        # Crypto euristico trasparente (0.13.0): controparti, pattern di
        # flusso, cluster co-spend, esposizione sanzioni/mixer solo da
        # liste gia' integrate o label locali documentate. Mai
        # attribuzione di identita'. Mai bloccante.
        crypto_heuristic: dict[str, Any] = {}
        try:
            from ..analysis.crypto_heuristic import (
                analyze_wallet_heuristics,
                load_local_labels,
                local_labels_path,
            )

            sanctions_match = (
                self.services.sanctions.match
                if self.services.sanctions is not None
                else None
            )
            crypto_heuristic = analyze_wallet_heuristics(
                target.normalized,
                snapshots,
                sanctions_match=sanctions_match,
                labels=load_local_labels(local_labels_path()),
            )
            statuses["crypto_heuristic"] = {"status": "ok"}
        except Exception as exc:  # euristica extra: mai bloccare lo scan
            statuses["crypto_heuristic"] = {
                "status": "error",
                "error": f"euristica crypto non riuscita: {type(exc).__name__}",
            }
            errors.append(
                {"source": "crypto_heuristic", "message": str(exc)}
            )
        from ._common import finish_result

        return finish_result(
            target,
            {
                "wallet_family": family,
                "wallet_snapshots": snapshots,
                "ofac_matches": ofac_matches,
                "crypto_heuristic": crypto_heuristic,
            },
            statuses,
            errors,
            {},
            findings,
            self.services.clock,
        )


def scan_wallet(
    target: Target,
    services: ScannerServices | None = None,
    do_analyze: bool = False,
) -> dict[str, Any]:
    return WalletScanner(services or ScannerServices()).scan(target, do_analyze)
