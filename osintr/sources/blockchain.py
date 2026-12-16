"""Read-only blockchain source adapters over the HTTP port.

Parity port of the legacy ``osintr_ext.chains`` on-chain checks: EVM RPC with
fallback endpoints, BTC/LTC/DOGE statistics, TRON balances and USDT flows,
Solana, ERC-20 transfer decoding and forward tracing.  Transport failures are
``error`` results, never "empty address".
"""

from __future__ import annotations

import json
from typing import Any

from ..ports.http import HttpClient
from ._common import SourceResult, error_result, ok_result

TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

EVM_CHAINS: dict[str, dict[str, Any]] = {
    "bsc": {
        "id": 56,
        "native": "BNB",
        "rpc": ["https://bsc-dataseed.binance.org", "https://bsc-rpc.publicnode.com"],
        "usdt": ("0x55d398326f99059fF775485246999027B3197955", 18),
        "usdc": ("0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", 18),
    },
    "eth": {
        "id": 1,
        "native": "ETH",
        "rpc": ["https://ethereum-rpc.publicnode.com"],
        "usdt": ("0xdAC17F958D2ee523a2206206994597C13D831ec7", 6),
        "usdc": ("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", 6),
    },
    "polygon": {
        "id": 137,
        "native": "POL",
        "rpc": ["https://polygon-bor-rpc.publicnode.com"],
        "usdt": ("0xc2132D05D31c914a87C6611C10748AEb04B58e8F", 6),
        "usdc": ("0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", 6),
    },
    "arbitrum": {
        "id": 42161,
        "native": "ETH",
        "rpc": ["https://arbitrum-one-rpc.publicnode.com"],
        "usdt": ("0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", 6),
        "usdc": ("0xaf88d065e77c8cC2239327C5EDb3A432268e5831", 6),
    },
    "base": {
        "id": 8453,
        "native": "ETH",
        "rpc": ["https://base-rpc.publicnode.com"],
        "usdc": ("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 6),
    },
    "optimism": {
        "id": 10,
        "native": "ETH",
        "rpc": ["https://optimism-rpc.publicnode.com"],
        "usdt": ("0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", 6),
        "usdc": ("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", 6),
    },
    "avalanche": {
        "id": 43114,
        "native": "AVAX",
        "rpc": ["https://avalanche-c-chain-rpc.publicnode.com"],
        "usdt": ("0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7", 6),
        "usdc": ("0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", 6),
    },
}
TRON_USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
BTC_API = "https://mempool.space"
LTC_API = "https://litecoinspace.org"
TRONGRID = "https://api.trongrid.io"
SOLANA_RPC: list[str] = [
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
]
SOL_USDT = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB"
SOL_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
DOGE_API = "https://api.blockcypher.com/v1/doge/main/addrs"
ETHERSCAN_V2 = "https://api.etherscan.io/v2/api"
# Verificati live 2026-12-15 con indirizzi sintetici checksum-validi:
# XRPL pubblico risponde actNotFound, Horizon 404 per conto inesistente.
XRPL_RPC = "https://xrplcluster.com/"
STELLAR_HORIZON = "https://horizon.stellar.org"

# Backwards-compatible aliases for the first RPC endpoint / UTXO base URLs.
UTXO_ENDPOINTS = {"btc": BTC_API + "/api/address/", "ltc": LTC_API + "/api/address/"}


def _hex_int(value: Any) -> int | None:
    try:
        return int(value, 16)
    except (TypeError, ValueError):
        return None


class _JsonClient:
    """JSON helpers over the port; ``None`` means the transport/parse failed."""

    def __init__(self, http: HttpClient) -> None:
        self.http = http

    def get_json(self, url: str) -> Any:
        try:
            response = self.http.get(url)
            if not (200 <= int(getattr(response, "status", 0) or 0) < 300):
                return None
            return response.json()
        except (TypeError, ValueError):
            return None

    def get_json_status(self, url: str) -> tuple[int, Any]:
        try:
            response = self.http.get(url)
            status = int(getattr(response, "status", 0) or 0)
            try:
                return status, response.json()
            except (TypeError, ValueError):
                return status, None
        except Exception:
            return 0, None

    def post_json(self, url: str, payload: dict[str, Any]) -> Any:
        try:
            response = self.http.post(
                url, json.dumps(payload).encode(), {"content-type": "application/json"}
            )
            if not (200 <= int(getattr(response, "status", 0) or 0) < 300):
                return None
            return response.json()
        except (TypeError, ValueError):
            return None

    def rpc(self, urls: list[str], method: str, params: list[Any]) -> Any:
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        for url in urls:
            data = self.post_json(url, payload)
            if isinstance(data, dict) and data.get("result") is not None:
                return data["result"]
        return None


class BlockchainSources:
    """One adapter for all supported chain families; no implicit chain choice."""

    def __init__(self, http: HttpClient) -> None:
        self.http = http
        self._json = _JsonClient(http)

    # -- EVM ----------------------------------------------------------
    def evm_snapshot(self, chain: str, address: str) -> SourceResult[dict[str, Any]]:
        config = EVM_CHAINS.get(chain)
        if config is None:
            return error_result("blockchain", f"rete EVM non supportata: {chain}")
        rpc = self._json.rpc
        urls = config["rpc"]
        code = rpc(urls, "eth_getCode", [address, "latest"])
        if code is None:
            return error_result(f"evm_{chain}", "RPC non disponibile")
        nonce = _hex_int(rpc(urls, "eth_getTransactionCount", [address, "latest"])) or 0
        balance = _hex_int(rpc(urls, "eth_getBalance", [address, "latest"])) or 0
        block = _hex_int(rpc(urls, "eth_blockNumber", []))
        tokens: dict[str, float] = {}
        for symbol in ("usdt", "usdc"):
            if symbol not in config:
                continue
            contract, decimals = config[symbol]
            data = "0x70a08231" + address[2:].lower().rjust(64, "0")
            value = _hex_int(
                rpc(urls, "eth_call", [{"to": contract, "data": data}, "latest"])
            )
            if value is not None:
                tokens[symbol.upper()] = value / 10**decimals
        return ok_result(
            f"evm_{chain}",
            {
                "chain": chain,
                "type": "contract" if code not in ("0x", "0x0") else "EOA",
                "nonce": nonce,
                "native": balance / 1e18,
                "native_symbol": config["native"],
                "tokens": tokens,
                "block": block,
            },
        )

    def evm_scan(
        self, address: str, hints: list[str] | None = None
    ) -> list[SourceResult[dict[str, Any]]]:
        """Query hinted chains (or all) and keep those with activity.

        A chain whose RPC failed is returned as an ``error`` result instead of
        being silently dropped, so an unreachable RPC is never read as "empty".
        """

        chains = [item for item in (hints or []) if item in EVM_CHAINS] or list(
            EVM_CHAINS
        )
        results: list[SourceResult[dict[str, Any]]] = []
        for chain in chains:
            result = self.evm_snapshot(chain, address)
            if result.status.status != "ok":
                results.append(result)
                continue
            data = result.data or {}
            if (
                data.get("type") == "contract"
                or data.get("nonce", 0) > 0
                or data.get("native", 0) > 0
                or any(value > 0 for value in data.get("tokens", {}).values())
            ):
                results.append(result)
        return results

    def decode_transfer_tx(
        self, chain: str, txhash: str
    ) -> SourceResult[dict[str, Any] | None]:
        config = EVM_CHAINS.get(chain)
        if config is None:
            return error_result("blockchain", f"rete EVM non supportata: {chain}")
        urls = config["rpc"]
        receipt = self._json.rpc(urls, "eth_getTransactionReceipt", [txhash])
        if not receipt:
            return error_result(f"evm_{chain}", "ricevuta non disponibile")
        for log in receipt.get("logs", []):
            topics = log.get("topics", [])
            if len(topics) >= 3 and topics[0].lower() == TRANSFER_TOPIC:
                contract = log["address"]
                decimals, symbol = 18, "TOKEN"
                for name in ("usdt", "usdc"):
                    if name in config and config[name][0].lower() == contract.lower():
                        decimals, symbol = config[name][1], name.upper()
                block = self._json.rpc(
                    urls, "eth_getBlockByNumber", [receipt["blockNumber"], False]
                )
                timestamp = _hex_int(block.get("timestamp")) if block else None
                return ok_result(
                    f"evm_{chain}",
                    {
                        "chain": chain,
                        "tx": txhash,
                        "from": "0x" + topics[1][-40:],
                        "to": "0x" + topics[2][-40:],
                        "token": symbol,
                        "contract": contract,
                        "amount": (_hex_int(log.get("data")) or 0) / 10**decimals,
                        "block": _hex_int(receipt.get("blockNumber")),
                        "timestamp": timestamp,
                        "status": "ok"
                        if _hex_int(receipt.get("status")) == 1
                        else "failed",
                    },
                )
        return ok_result(f"evm_{chain}", None)

    def explorer_tokentx(
        self, chain: str, address: str, contract: str, key: str
    ) -> SourceResult[list[dict[str, Any]]]:
        chain_id = EVM_CHAINS[chain]["id"]
        url = (
            f"{ETHERSCAN_V2}?chainid={chain_id}&module=account&action=tokentx"
            f"&address={address}&contractaddress={contract}&page=1&offset=200"
            f"&sort=asc&apikey={key}"
        )
        data = self._json.get_json(url)
        if data is None:
            return error_result("etherscan", "explorer non disponibile")
        if str(data.get("status")) != "1" or not isinstance(data.get("result"), list):
            return ok_result("etherscan", [])
        return ok_result("etherscan", data["result"])

    def trace_forward(
        self,
        chain: str,
        start: str,
        token_sym: str,
        key: str,
        first_amount: float,
        since_ts: int = 0,
        max_hops: int = 4,
    ) -> SourceResult[list[dict[str, Any]]]:
        """Follow ``first_amount`` forward from ``start`` (explicit failure state)."""

        contract, _ = EVM_CHAINS[chain][token_sym.lower()]
        hops: list[dict[str, Any]] = []
        current, amount, ts0 = start, first_amount, since_ts
        for _ in range(max_hops):
            listing = self.explorer_tokentx(chain, current, contract, key)
            if listing.status.status == "error":
                return error_result(
                    "etherscan", listing.status.error or "errore explorer", data=hops
                )
            outs: list[tuple[dict[str, Any], float]] = []
            for tx in listing.data or []:
                if (
                    str(tx.get("from", "")).lower() != current.lower()
                    or int(tx.get("timeStamp", 0)) < ts0
                ):
                    continue
                outs.append(
                    (tx, int(tx["value"]) / 10 ** int(tx.get("tokenDecimal", 18)))
                )
            match = [
                (tx, v) for tx, v in outs if amount and abs(v - amount) <= 0.01 * amount
            ]
            pick = (
                match[0] if match else (max(outs, key=lambda x: x[1]) if outs else None)
            )
            if not pick:
                break
            tx, value = pick
            timestamp = int(tx["timeStamp"])
            hops.append(
                {
                    "from": current,
                    "to": tx["to"],
                    "amount": value,
                    "token": token_sym.upper(),
                    "tx": tx["hash"],
                    "timestamp": timestamp,
                    "delay_s": (timestamp - ts0) if ts0 else None,
                    "matched_amount": bool(match),
                }
            )
            current, amount, ts0 = tx["to"], value, timestamp
            snap = self.evm_snapshot(chain, current).data
            if snap and snap["type"] == "contract":
                hops[-1]["to_type"] = "contract"
                break
            hops[-1]["to_type"] = "EOA"
            hops[-1]["to_nonce"] = snap["nonce"] if snap else None
        return ok_result("etherscan", hops)

    # -- TRON ---------------------------------------------------------
    def tron_snapshot(self, address: str) -> SourceResult[dict[str, Any]]:
        account = self._json.get_json(f"{TRONGRID}/v1/accounts/{address}")
        if not isinstance(account, dict):
            return error_result("tron", "risposta TronGrid non valida")
        accounts = account.get("data") or []
        item = accounts[0] if accounts else {}
        usdt = 0.0
        for token in item.get("trc20", []) or []:
            if TRON_USDT in token:
                usdt = int(token[TRON_USDT]) / 1e6
        flows = self._json.get_json(
            f"{TRONGRID}/v1/accounts/{address}/transactions/trc20?limit=200"
            f"&only_confirmed=true&contract_address={TRON_USDT}"
        )
        inflow = outflow = 0.0
        sampled = 0
        for row in (flows or {}).get("data", []):
            value = int(row.get("value", 0)) / 10 ** int(
                (row.get("token_info") or {}).get("decimals", 6)
            )
            sampled += 1
            if row.get("to") == address:
                inflow += value
            elif row.get("from") == address:
                outflow += value
        data = {
            "chain": "tron",
            "type": "account" if accounts else "not-activated",
            "native_symbol": "TRX",
            "native": (item.get("balance", 0) or 0) / 1e6,
            "tokens": {"USDT": usdt},
            "tx_sampled": sampled,
            "usdt_in": inflow,
            "usdt_out": outflow,
            "created": item.get("create_time"),
        }
        if flows is None:
            return error_result("tron", "flussi TRC20 non disponibili", data=data)
        return ok_result("tron", data)

    # -- UTXO / DOGE ----------------------------------------------------
    def utxo_snapshot(self, family: str, address: str) -> SourceResult[dict[str, Any]]:
        base = {"btc": BTC_API, "ltc": LTC_API}.get(family)
        if base is None:
            return error_result("blockchain", f"rete UTXO non supportata: {family}")
        data = self._json.get_json(f"{base}/api/address/{address}")
        if not isinstance(data, dict):
            return error_result(f"{family}_utxo", "risposta UTXO non valida")
        chain = data.get("chain_stats", {})
        mempool = data.get("mempool_stats", {})
        received = chain.get("funded_txo_sum", 0) + mempool.get("funded_txo_sum", 0)
        spent = chain.get("spent_txo_sum", 0) + mempool.get("spent_txo_sum", 0)
        return ok_result(
            f"{family}_utxo",
            {
                "chain": family,
                "type": "address",
                "native_symbol": family.upper(),
                "tx_count": chain.get("tx_count", 0) + mempool.get("tx_count", 0),
                "received": received / 1e8,
                "balance": (received - spent) / 1e8,
            },
        )

    def doge_snapshot(self, address: str) -> SourceResult[dict[str, Any]]:
        data = self._json.get_json(f"{DOGE_API}/{address}/balance")
        if not isinstance(data, dict) or "final_balance" not in data:
            return error_result("doge", "risposta Dogecoin non valida")
        return ok_result(
            "doge",
            {
                "chain": "doge",
                "type": "address",
                "native_symbol": "DOGE",
                "tx_count": data.get("final_n_tx", data.get("n_tx", 0)),
                "received": data.get("total_received", 0) / 1e8,
                "balance": data.get("final_balance", 0) / 1e8,
            },
        )

    # -- Solana ---------------------------------------------------------
    def solana_snapshot(self, address: str) -> SourceResult[dict[str, Any]]:
        rpc = self._json.rpc
        info = rpc(SOLANA_RPC, "getAccountInfo", [address, {"encoding": "base64"}])
        if info is None:
            return error_result("sol", "RPC Solana non disponibile")
        value = info.get("value")
        signatures = rpc(
            SOLANA_RPC, "getSignaturesForAddress", [address, {"limit": 1000}]
        )
        tokens: dict[str, float] = {}
        for symbol, mint in (("USDT", SOL_USDT), ("USDC", SOL_USDC)):
            result = rpc(
                SOLANA_RPC,
                "getTokenAccountsByOwner",
                [address, {"mint": mint}, {"encoding": "jsonParsed"}],
            )
            total = 0.0
            for account in (result or {}).get("value", []):
                try:
                    total += float(
                        account["account"]["data"]["parsed"]["info"]["tokenAmount"][
                            "uiAmount"
                        ]
                        or 0
                    )
                except (KeyError, TypeError, ValueError):
                    continue
            tokens[symbol] = total
        exists = value is not None
        kind = (
            "program"
            if exists and value.get("executable")
            else "account"
            if exists
            else "not-activated"
        )
        return ok_result(
            "sol",
            {
                "chain": "sol",
                "type": kind,
                "native_symbol": "SOL",
                "native": ((value or {}).get("lamports", 0) or 0) / 1e9,
                "tokens": tokens,
                "tx_sampled": len(signatures or []),
                "sig_cap_hit": len(signatures or []) >= 1000,
            },
        )

    # -- XRP / Stellar --------------------------------------------------
    def xrp_snapshot(self, address: str) -> SourceResult[dict[str, Any]]:
        data = self._json.post_json(XRPL_RPC, {"method": "account_info", "params": [{"account": address, "ledger_index": "validated"}]})
        result = data.get("result") if isinstance(data, dict) else None
        if not isinstance(result, dict):
            return error_result("xrp", "RPC XRPL non disponibile o risposta non valida")
        if result.get("error") == "actNotFound":
            return ok_result("xrp", {"chain": "xrp", "type": "not-activated", "native_symbol": "XRP", "native": 0.0, "tokens": {}, "_note": "conto non trovato sul ledger validato: non attivato o mai finanziato"})
        account = result.get("account_data")
        if result.get("status") != "success" or not isinstance(account, dict):
            return error_result("xrp", f"XRPL: {result.get('error_message') or result.get('error') or 'risposta inattesa'}")
        try: balance = int(account.get("Balance") or 0) / 1_000_000
        except (TypeError, ValueError): balance = 0.0
        lines = self._json.post_json(XRPL_RPC, {"method": "account_lines", "params": [{"account": address, "ledger_index": "validated", "limit": 200}]})
        line_rows = ((lines or {}).get("result") or {}).get("lines") if isinstance(lines, dict) else None
        tokens: dict[str, float] = {}
        if isinstance(line_rows, list):
            for row in line_rows:
                if isinstance(row, dict) and row.get("currency"):
                    try: tokens[str(row["currency"])] = tokens.get(str(row["currency"]), 0.0) + float(row.get("balance") or 0)
                    except (TypeError, ValueError): pass
        return ok_result("xrp", {"chain": "xrp", "type": "account", "native_symbol": "XRP", "native": balance, "tokens": tokens, "sequence": account.get("Sequence"), "owner_count": account.get("OwnerCount"), "previous_tx": account.get("PreviousTxnID"), "ledger_index": result.get("ledger_index"), "trust_lines_sampled": len(line_rows) if isinstance(line_rows, list) else None, "_note": "trust line campionate max 200; saldo XRP include riserva base/owner" if isinstance(line_rows, list) else "trust line non disponibili in questa lettura"})

    def xlm_snapshot(self, address: str) -> SourceResult[dict[str, Any]]:
        status, data = self._json.get_json_status(f"{STELLAR_HORIZON}/accounts/{address}")
        if status == 404:
            return ok_result("xlm", {"chain": "xlm", "type": "not-activated", "native_symbol": "XLM", "native": 0.0, "tokens": {}, "_note": "conto non trovato su Horizon: non attivato o mai finanziato"})
        if status != 200 or not isinstance(data, dict):
            return error_result("xlm", f"Horizon Stellar non disponibile (HTTP {status or 'rete'})")
        native = 0.0; tokens: dict[str, float] = {}
        for row in data.get("balances") or []:
            if not isinstance(row, dict): continue
            try: amount = float(row.get("balance") or 0)
            except (TypeError, ValueError): continue
            if row.get("asset_type") == "native": native = amount
            elif row.get("asset_code"): tokens[str(row["asset_code"])] = tokens.get(str(row["asset_code"]), 0.0) + amount
        return ok_result("xlm", {"chain": "xlm", "type": "account", "native_symbol": "XLM", "native": native, "tokens": tokens, "sequence": data.get("sequence"), "subentry_count": data.get("subentry_count"), "home_domain": data.get("home_domain"), "last_modified_ledger": data.get("last_modified_ledger")})


    def snapshot(
        self, family: str, address: str, hints: list[str] | None = None
    ) -> list[SourceResult[dict[str, Any]]]:
        if family == "tron":
            return [self.tron_snapshot(address)]
        if family == "evm":
            return self.evm_scan(address, hints)
        if family in {"btc", "ltc"}:
            return [self.utxo_snapshot(family, address)]
        if family == "doge":
            return [self.doge_snapshot(address)]
        if family == "sol":
            return [self.solana_snapshot(address)]
        if family == "xrp":
            return [self.xrp_snapshot(address)]
        if family == "xlm":
            return [self.xlm_snapshot(address)]
        return [
            error_result(
                f"blockchain_{family}", f"adapter {family} non ancora configurato"
            )
        ]
