"""Pure interpretation of on-chain snapshots into findings."""

from __future__ import annotations

from typing import Any

from ..domain.findings import Finding
from ..sources.blockchain import EVM_CHAINS
from .formatting import fmt_num, short


def _fmt_tokens(tokens: dict[str, Any], lang: str = "it") -> str:
    return (
        ", ".join(f"{fmt_num(v, 2, lang)} {k}" for k, v in tokens.items() if v) or "0"
    )


def interpret_snapshot(
    addr: str, snap: dict[str, Any], basis: str, lang: str = "it"
) -> list[Finding]:
    out: list[Finding] = []
    chain = snap["chain"]
    if chain in EVM_CHAINS and snap["type"] == "EOA":
        n = snap["nonce"]
        if n >= 1000:
            sev, conf = "high", "medium"
        elif n >= 100:
            sev, conf = "medium", "low"
        else:
            return out
        out.append(
            Finding(
                "ONC_COLLECTOR",
                sev,
                conf,
                "interpretation",
                "onchain",
                basis,
                {
                    "addr": short(addr),
                    "chain": chain,
                    "nonce": n,
                    "balance": _fmt_tokens(snap["tokens"], lang),
                },
            )
        )
    elif chain in ("btc", "ltc", "doge"):
        if (
            snap["tx_count"] >= 50
            and snap["received"] > 0
            and snap["balance"] < 0.05 * snap["received"]
        ):
            out.append(
                Finding(
                    "ONC_STATS_PASSTHROUGH",
                    "medium",
                    "low",
                    "interpretation",
                    "onchain",
                    basis,
                    {
                        "addr": short(addr),
                        "chain": chain,
                        "received": f"{snap['received']:.4f} {chain.upper()}",
                        "balance": f"{snap['balance']:.4f} {chain.upper()}",
                    },
                )
            )
    elif chain == "sol":
        if snap["type"] == "account" and snap.get("tx_sampled", 0) >= 500:
            out.append(
                Finding(
                    "ONC_COLLECTOR",
                    "medium",
                    "low",
                    "interpretation",
                    "onchain",
                    basis,
                    {
                        "addr": short(addr),
                        "chain": "sol",
                        "nonce": f"{snap['tx_sampled']}+ firme",
                        "balance": _fmt_tokens(snap["tokens"], lang),
                    },
                )
            )
    elif chain == "tron":
        if (
            snap.get("usdt_in", 0) > 0
            and snap["tx_sampled"] >= 50
            and snap["usdt_out"] >= 0.95 * snap["usdt_in"]
        ):
            out.append(
                Finding(
                    "ONC_STATS_PASSTHROUGH",
                    "medium",
                    "low",
                    "interpretation",
                    "onchain",
                    basis,
                    {
                        "addr": short(addr),
                        "chain": "tron",
                        "received": f"{fmt_num(snap['usdt_in'], 2, lang)} USDT",
                        "balance": f"{fmt_num(snap['tokens'].get('USDT', 0), 2, lang)} USDT",
                    },
                )
            )
    return out


def list_findings(addr: str, lists: list[str], basis: str) -> list[Finding]:
    if not lists:
        return []
    sanct = [x for x in lists if "OFAC" in x]
    out = []
    if sanct:
        out.append(
            Finding(
                "ONC_SANCTIONED",
                "critical",
                "high",
                "fact",
                "onchain",
                basis,
                {"addr": short(addr), "lists": ", ".join(sanct)},
            )
        )
    other = [x for x in lists if "OFAC" not in x]
    if other:
        out.append(
            Finding(
                "ONC_BLOCKLIST",
                "high",
                "medium-high",
                "fact",
                "onchain",
                basis,
                {"addr": short(addr), "lists": ", ".join(other)},
            )
        )
    return out
