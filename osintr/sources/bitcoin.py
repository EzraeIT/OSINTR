"""Client mempool.space per indirizzi Bitcoin (senza chiave).

mempool.space e' un explorer Bitcoin pubblico e gratuito: l'API REST
non richiede chiave. Restituisce saldo, totale ricevuto/inviato, numero
di transazioni e le transazioni piu' recenti di un indirizzo.

Limiti onesti: i dati sono on-chain pubblici; un saldo o un flusso non
attribuiscono un'identita' al titolare e non provano da soli un illecito.
L'attivita' on-chain e' informativa per il verdetto (0 punti), come per
BscScan/Tronscan: conta solo una corrispondenza OFAC/sanzioni.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    response_status,
)

SOURCE_ID = "bitcoin"
API_BASE = "https://mempool.space/api"
MAX_TXS = 10


@dataclass
class BitcoinConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_txs: int = MAX_TXS


@dataclass
class BitcoinSource:
    """Client mempool.space dietro il port HTTP iniettato."""

    http: HttpClient
    config: BitcoinConfig = field(default_factory=BitcoinConfig)

    def address(self, address: str) -> SourceResult[dict[str, Any]]:
        """Saldo e transazioni recenti di un indirizzo BTC."""
        address = (address or "").strip()
        if not address:
            return error_result(SOURCE_ID, "indirizzo Bitcoin non valido")
        response = get_response(self.http, f"{API_BASE}/address/{address}")
        if response_status(response) == 400:
            return error_result(
                SOURCE_ID,
                "mempool.space rifiuta l'indirizzo (400): formato Bitcoin "
                "non riconosciuto",
            )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta mempool.space non valida")
        chain = payload.get("chain_stats") or {}
        mempool = payload.get("mempool_stats") or {}
        received_sat = int(chain.get("funded_txo_sum") or 0) + int(
            mempool.get("funded_txo_sum") or 0
        )
        spent_sat = int(chain.get("spent_txo_sum") or 0) + int(
            mempool.get("spent_txo_sum") or 0
        )
        tx_count = int(chain.get("tx_count") or 0) + int(
            mempool.get("tx_count") or 0
        )
        txs = self._recent_txs(address)
        data: dict[str, Any] = {
            "chain": "btc",
            "address": address,
            "native_symbol": "BTC",
            "balance_btc": (received_sat - spent_sat) / 1e8,
            "received_btc": received_sat / 1e8,
            "spent_btc": spent_sat / 1e8,
            "tx_count": tx_count,
            "recent_txs": txs,
            "_source": "mempool.space (dati on-chain pubblici, senza chiave)",
            "_note": (
                "Saldo e flussi on-chain pubblici: non attribuiscono "
                "un'identita' al titolare e non provano da soli un illecito."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)

    def _recent_txs(self, address: str) -> list[dict[str, Any]]:
        """Transazioni recenti (best effort: [] se la chiamata fallisce)."""
        try:
            response = get_response(
                self.http, f"{API_BASE}/address/{address}/txs"
            )
            if response_status(response) != 200:
                return []
            payload = parse_json(response)
        except ValueError:
            return []
        if not isinstance(payload, list):
            return []
        txs: list[dict[str, Any]] = []
        for item in payload[: self.config.max_txs]:
            if not isinstance(item, Mapping):
                continue
            status = item.get("status") or {}
            txs.append(
                {
                    "txid": item.get("txid"),
                    "confirmed": bool(status.get("confirmed")),
                    "block_time": status.get("block_time"),
                    "fee_sat": item.get("fee"),
                }
            )
        return txs


def bitcoin_address(
    address: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: saldo e transazioni di un indirizzo BTC."""
    return BitcoinSource(http).address(address)


__all__ = ["BitcoinConfig", "BitcoinSource", "bitcoin_address"]
