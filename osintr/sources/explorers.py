"""Client explorer BscScan e Tronscan per OSINTR/GeoSintr.

Controlli wallet/token sulla BNB Chain e su Tron.

- BscScan usa l'API unificata Etherscan V2
  (``https://api.etherscan.io/v2/api?chainid=56&...``, param
  ``apikey``): la stessa ``ETHERSCAN_API_KEY`` di Ethereum copre
  anche la BNB Chain (chainid 56), quindi non esiste uno slot
  chiave separato. Saldo BNB e trasferimenti di token BEP-20.
- ``TRONSCAN_API_KEY`` (tronscan.org, header ``TRON-PRO-API-KEY``):
  saldo TRX, saldi TRC-20 e trasferimenti TRC-20 di un indirizzo.
  L'endpoint Tronscan risponde anche senza chiave con limiti piu'
  bassi; qui la chiave e' richiesta per coerenza con gli altri
  provider con chiave (senza chiave il modulo salta, non fallisce).

Regole seguite da questo modulo, come gli altri provider con chiave:
- senza chiave non parte alcuna richiesta di rete: il risultato e'
  ``skipped`` / ``disabilitato``, mai un errore;
- gli errori HTTP e gli errori di rete sono tradotti in italiano
  chiaro; il testo grezzo resta solo in ``dettaglio_tecnico``;
- l'attivita' on-chain (saldo, token, trasferimenti) e' informativa:
  non muove il verdetto da sola e non prova la proprieta' di un
  indirizzo da parte di una persona.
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
    skipped_result,
)

# BscScan non ha piu' un endpoint/chiave propri: API unificata
# Etherscan V2, BNB Chain = chainid 56, stessa ETHERSCAN_API_KEY.
ETHERSCAN_V2_API = "https://api.etherscan.io/v2/api"
BSC_CHAIN_ID = 56
TRONSCAN_ACCOUNT_API = "https://apilist.tronscanapi.com/api/account"
TRONSCAN_TRANSFERS_API = (
    "https://apilist.tronscanapi.com/api/token_trc20/transfers"
)

BSCSCAN_DISABLED_REASON = (
    "ETHERSCAN_API_KEY non impostata (chiave gratuita su "
    "etherscan.io/apis; la stessa chiave copre Ethereum e BNB Chain "
    "via API V2 chainid=56; inseriscila con osintr --setup): "
    "provider disabilitato, la scansione continua senza questi dati"
)
TRONSCAN_DISABLED_REASON = (
    "TRONSCAN_API_KEY non impostata (chiave gratuita su tronscan.org; "
    "inseriscila con osintr --setup): provider disabilitato, la "
    "scansione continua senza questi dati"
)


def _as_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _valid_evm_address(address: str) -> bool:
    value = (address or "").strip()
    return (
        len(value) == 42
        and value.startswith("0x")
        and all(c in "0123456789abcdefABCDEF" for c in value[2:])
    )


def _valid_tron_address(address: str) -> bool:
    value = (address or "").strip()
    return len(value) == 34 and value.startswith("T")


# ---------------------------------------------------------------------------
# BscScan
# ---------------------------------------------------------------------------


@dataclass
class BscScanConfig:
    """Impostazioni del provider; la chiave non viene mai letta da qui."""

    api_key: str | None = None


@dataclass
class BscScanSource:
    """Client BscScan (BNB Chain) via Etherscan V2, dietro il port HTTP."""

    http: HttpClient
    config: BscScanConfig = field(default_factory=BscScanConfig)

    def _get(self, params: Mapping[str, Any]):
        """GET Etherscan V2 chainid=56: (payload, failure) tradotta."""
        query = {"chainid": BSC_CHAIN_ID}
        query.update(params)
        query["apikey"] = self.config.api_key or ""
        response = get_response(self.http, ETHERSCAN_V2_API, params=query)
        failure = http_failure("bscscan", response)
        if failure is not None:
            return None, failure
        try:
            return parse_json(response), None
        except ValueError as exc:
            return None, error_result("bscscan", str(exc))

    def account(self, address: str) -> SourceResult[dict[str, Any]]:
        """Saldo BNB + ultimi trasferimenti BEP-20 di ``address``."""
        if not self.config.api_key:
            return skipped_result("bscscan", BSCSCAN_DISABLED_REASON)
        address = (address or "").strip()
        if not _valid_evm_address(address):
            return error_result("bscscan", "indirizzo BNB Chain non valido")
        payload, failure = self._get(
            {
                "module": "account",
                "action": "balance",
                "address": address,
                "tag": "latest",
            }
        )
        if failure is not None:
            return failure
        if not isinstance(payload, Mapping):
            return error_result("bscscan", "risposta BscScan non valida")
        if str(payload.get("status")) != "1":
            # Etherscan V2: message="NOTOK" e il dettaglio sta in result.
            detail = str(payload.get("result") or payload.get("message") or "")
            if "Free API access is not supported for this chain" in detail:
                # Verificato live il 12 dicembre 2026 (senza chiave e
                # confermato dalle fonti): la BNB Chain (chainid=56)
                # non e' nel piano gratuito Etherscan V2.
                detail = (
                    "la BNB Chain (chainid=56) non e' inclusa nel piano "
                    "gratuito Etherscan V2: serve un piano a pagamento "
                    "(la stessa chiave gratuita continua a funzionare "
                    "su Ethereum)"
                )
            elif "Missing/Invalid API Key" in detail:
                detail = "chiave Etherscan mancante o non valida"
            return error_result(
                "bscscan",
                f"BscScan (Etherscan V2): {detail or 'errore sconosciuto'}",
            )
        balance_wei = _as_float(payload.get("result")) or 0.0
        tx_payload, tx_failure = self._get(
            {
                "module": "account",
                "action": "tokentx",
                "address": address,
                "page": 1,
                "offset": 10,
                "sort": "desc",
            }
        )
        transfers: list[dict[str, Any]] = []
        if tx_failure is None and isinstance(tx_payload, Mapping):
            rows = tx_payload.get("result")
            if isinstance(rows, list):
                for row in rows:
                    if not isinstance(row, Mapping):
                        continue
                    decimals = _as_float(row.get("tokenDecimal")) or 0
                    value = _as_float(row.get("value")) or 0.0
                    transfers.append(
                        {
                            "token": row.get("tokenSymbol"),
                            "token_name": row.get("tokenName"),
                            "value": value / (10**decimals) if decimals else value,
                            "from": row.get("from"),
                            "to": row.get("to"),
                            "time": row.get("timeStamp"),
                            "hash": row.get("hash"),
                        }
                    )
        return ok_result(
            "bscscan",
            {
                "chain": "bsc",
                "address": address,
                "balance_bnb": balance_wei / 10**18,
                "token_transfers": transfers,
                "token_transfer_count": len(transfers),
                "tokens_seen": sorted(
                    {t["token"] for t in transfers if t.get("token")}
                ),
                "_note": (
                    "Attivita' on-chain informativa: non prova da sola "
                    "la proprieta' dell'indirizzo."
                ),
            },
            raw=payload,
        )


# ---------------------------------------------------------------------------
# Tronscan
# ---------------------------------------------------------------------------


@dataclass
class TronScanConfig:
    """Impostazioni del provider; la chiave non viene mai letta da qui."""

    api_key: str | None = None


@dataclass
class TronScanSource:
    """Client Tronscan (Tron) dietro il port HTTP iniettato."""

    http: HttpClient
    config: TronScanConfig = field(default_factory=TronScanConfig)

    def _headers(self) -> dict[str, str]:
        return {"TRON-PRO-API-KEY": self.config.api_key or ""}

    def account(self, address: str) -> SourceResult[dict[str, Any]]:
        """Saldo TRX + saldi TRC-20 + ultimi trasferimenti TRC-20."""
        if not self.config.api_key:
            return skipped_result("tronscan", TRONSCAN_DISABLED_REASON)
        address = (address or "").strip()
        if not _valid_tron_address(address):
            return error_result("tronscan", "indirizzo Tron non valido")
        response = get_response(
            self.http,
            TRONSCAN_ACCOUNT_API,
            headers=self._headers(),
            params={"address": address},
        )
        failure = http_failure("tronscan", response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result("tronscan", str(exc))
        if not isinstance(payload, Mapping):
            return error_result("tronscan", "risposta Tronscan non valida")
        balance_sun = _as_float(payload.get("balance")) or 0.0
        trc20: list[dict[str, Any]] = []
        raw_balances = payload.get("trc20token_balances")
        if isinstance(raw_balances, list):
            for row in raw_balances:
                if not isinstance(row, Mapping):
                    continue
                decimals = _as_float(row.get("tokenDecimal")) or 0
                balance = _as_float(row.get("balance")) or 0.0
                trc20.append(
                    {
                        "token": row.get("tokenAbbr") or row.get("tokenName"),
                        "token_id": row.get("tokenId"),
                        "balance": balance / (10**decimals) if decimals else balance,
                    }
                )
        transfers_response = get_response(
            self.http,
            TRONSCAN_TRANSFERS_API,
            headers=self._headers(),
            params={"address": address, "limit": 10, "start": 0},
        )
        transfers: list[dict[str, Any]] = []
        if http_failure("tronscan", transfers_response) is None:
            try:
                tx_payload = parse_json(transfers_response)
            except ValueError:
                tx_payload = None
            if isinstance(tx_payload, Mapping):
                rows = tx_payload.get("token_transfers")
                if isinstance(rows, list):
                    for row in rows:
                        if not isinstance(row, Mapping):
                            continue
                        decimals = _as_float(row.get("tokenInfo", {}).get("tokenDecimal")) if isinstance(row.get("tokenInfo"), Mapping) else 0
                        decimals = decimals or 0
                        value = _as_float(row.get("quant")) or 0.0
                        token_info = row.get("tokenInfo")
                        token_info = token_info if isinstance(token_info, Mapping) else {}
                        transfers.append(
                            {
                                "token": token_info.get("tokenAbbr"),
                                "value": value / (10**decimals) if decimals else value,
                                "from": row.get("from_address"),
                                "to": row.get("to_address"),
                                "time": row.get("block_ts"),
                                "hash": row.get("transaction_id"),
                            }
                        )
        return ok_result(
            "tronscan",
            {
                "chain": "tron",
                "address": address,
                "balance_trx": balance_sun / 10**6,
                "trc20_balances": trc20,
                "token_transfers": transfers,
                "token_transfer_count": len(transfers),
                "_note": (
                    "Attivita' on-chain informativa: non prova da sola "
                    "la proprieta' dell'indirizzo."
                ),
            },
            raw=payload,
        )


def bscscan_account(
    address: str, http: HttpClient, api_key: str | None
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: conto BscScan con chiave Etherscan esplicita."""
    return BscScanSource(http, BscScanConfig(api_key=api_key)).account(address)


def tronscan_account(
    address: str, http: HttpClient, api_key: str | None
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: conto Tronscan con chiave esplicita."""
    return TronScanSource(http, TronScanConfig(api_key=api_key)).account(address)


__all__ = [
    "BscScanConfig",
    "BscScanSource",
    "TronScanConfig",
    "TronScanSource",
    "bscscan_account",
    "tronscan_account",
]
