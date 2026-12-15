"""Euristiche on-chain trasparenti su snapshot wallet gia' raccolti.

Analisi pura e offline: nessuna richiesta di rete, nessuna lista di
indirizzi incorporata nel codice. Le controparti sono aggregate dai
trasferimenti presenti negli snapshot (BscScan/Tronscan
``token_transfers``, transazioni generiche ``transactions`` con
input/output); gli snapshot Bitcoin con sole ``recent_txs`` non
contengono controparti ne' importi e vengono dichiarati nei limiti.

Le etichette mixer/bridge/exchange arrivano SOLO dal chiamante, da
liste pubbliche o locali documentate: mai etichette inventate o
hardcoded. Il dataset locale aggiornabile dall'utente (plugin/dataset
leggero, nessuna lista proprietaria incorporata) e' un file JSON in
``~/.osintr/crypto_labels.json`` (override: variabile d'ambiente
``OSINTR_CRYPTO_LABELS``), in uno di questi due formati::

    {"<indirizzo>": {"type": "mixer|bridge|exchange|altro",
                     "label": "<nome documentato>",
                     "source": "<provenienza documentata>"}}

    [{"address": "<indirizzo>", "type": "mixer|bridge|exchange|altro",
      "label": "<nome documentato>",
      "source": "<provenienza documentata>"}]

``label`` e ``source`` sono obbligatori: senza provenienza documentata
l'etichetta viene rifiutata da :func:`load_local_labels` e ignorata da
:func:`analyze_wallet_heuristics`.

I testi parlano solo di "controparte": nessuna attribuzione viene
fatta a partire da un indirizzo o da un flusso. I pattern sono
euristiche con soglie dichiarate nel campo ``detail``, non prove.
"""

from __future__ import annotations

import json
import math
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

ALLOWED_LABEL_TYPES = ("mixer", "bridge", "exchange", "altro")
MAX_COUNTERPARTIES = 25

# Soglie euristiche (dichiarate anche nei detail dei pattern).
PEEL_MIN_EXITS = 3
RAPID_WINDOW_SECONDS = 3600
RAPID_MIN_RATIO = 0.80
ROUND_MIN_TX = 4
ROUND_MIN_SHARE = 0.50
DEPOSIT_MIN_DEPOSITORS = 4
DEPOSIT_MAX_SINGLE_SHARE = 0.40
DEPOSIT_OUT_MIN_RATIO = 0.80
DEPOSIT_OUT_MAX_RATIO = 1.20

_ENV_LABELS = "OSINTR_CRYPTO_LABELS"
_NATIVE_BY_CHAIN = {
    "btc": "BTC",
    "bitcoin": "BTC",
    "tron": "TRX",
    "trx": "TRX",
    "bsc": "BNB",
    "bnb": "BNB",
    "eth": "ETH",
    "ethereum": "ETH",
    "evm": "ETH",
}
_CONF_RANK = {"bassa": 0, "media": 1, "alta": 2}


# ---------------------------------------------------------------------------
# Dataset locale di etichette documentate
# ---------------------------------------------------------------------------


def local_labels_path() -> Path:
    """Percorso del dataset locale di etichette crypto.

    Default ``~/.osintr/crypto_labels.json``; la variabile d'ambiente
    ``OSINTR_CRYPTO_LABELS`` lo sovrascrive. Il file e' creato e
    aggiornato dall'utente: questo modulo non lo crea ne' lo modifica.
    """
    override = (os.environ.get(_ENV_LABELS) or "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".osintr" / "crypto_labels.json"


def _validate_label_entry(
    address: Any, entry: Any, context: str
) -> tuple[str, dict[str, str]]:
    if not isinstance(address, str) or not address.strip():
        raise ValueError(
            f"label crypto non valida ({context}): indirizzo mancante"
        )
    address = address.strip()
    if any(ch.isspace() for ch in address):
        raise ValueError(
            f"label crypto non valida ({context}): "
            f"indirizzo con spazi: {address!r}"
        )
    if not isinstance(entry, Mapping):
        raise ValueError(
            f"label crypto non valida per {address}: "
            "atteso oggetto con type, label e source"
        )
    label_type = entry.get("type")
    if not isinstance(label_type, str) or (
        label_type.strip().lower() not in ALLOWED_LABEL_TYPES
    ):
        raise ValueError(
            f"label crypto non valida per {address}: type deve essere "
            f"uno di {', '.join(ALLOWED_LABEL_TYPES)}"
        )
    label = entry.get("label")
    if not isinstance(label, str) or not label.strip():
        raise ValueError(
            f"label crypto non valida per {address}: "
            "label obbligatoria (nome documentato)"
        )
    source = entry.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError(
            f"label crypto non valida per {address}: "
            "source obbligatoria (provenienza documentata)"
        )
    return address, {
        "type": label_type.strip().lower(),
        "label": label.strip(),
        "source": source.strip(),
    }


def load_local_labels(
    path: str | os.PathLike[str] | None = None,
) -> dict[str, dict[str, str]]:
    """Carica e valida il dataset locale di etichette documentate.

    Formati accettati: oggetto ``{indirizzo: {type, label, source}}``
    oppure lista ``[{address, type, label, source}]``. File assente:
    restituisce ``{}``. Qualsiasi contenuto malformato solleva
    ``ValueError`` con messaggio in italiano.
    """
    target = Path(path).expanduser() if path is not None else local_labels_path()
    try:
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(
            f"file label crypto non leggibile ({target}): {exc}"
        ) from exc
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise ValueError(
            f"file label crypto non valido ({target}): JSON non leggibile"
        ) from exc

    items: list[tuple[Any, Any, str]] = []
    if isinstance(payload, Mapping):
        items = [(addr, entry, "oggetto") for addr, entry in payload.items()]
    elif isinstance(payload, list):
        for index, entry in enumerate(payload):
            if not isinstance(entry, Mapping):
                raise ValueError(
                    f"label crypto non valida (elemento {index}): "
                    "atteso oggetto con address, type, label e source"
                )
            items.append((entry.get("address"), entry, f"elemento {index}"))
    else:
        raise ValueError(
            "file label crypto non valido: atteso oggetto "
            "{indirizzo: {type, label, source}} oppure lista di oggetti "
            "con address, type, label e source"
        )

    labels: dict[str, dict[str, str]] = {}
    seen: dict[str, str] = {}
    for address, entry, context in items:
        clean, validated = _validate_label_entry(address, entry, context)
        key = _norm_key(clean)
        if key in seen:
            raise ValueError(
                f"label crypto duplicata per {clean}: "
                f"gia' presente come {seen[key]}"
            )
        seen[key] = clean
        labels[clean] = validated
    return labels


# ---------------------------------------------------------------------------
# Normalizzazione di base
# ---------------------------------------------------------------------------


def _is_evm(address: str) -> bool:
    text = address.strip().lower()
    return (
        text.startswith("0x")
        and len(text) > 2
        and all(ch in "0123456789abcdef" for ch in text[2:])
    )


def _norm_key(address: str) -> str:
    """Chiave di confronto: EVM case-insensitive, altre chain esatte."""
    text = address.strip()
    return text.lower() if _is_evm(text) else text


def _clean_address(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or any(ch.isspace() for ch in text):
        return None
    return text


def _clean_text(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return None


def _parse_amount(value: Any) -> float:
    """Importo non negativo; valori malformati valgono 0, mai crash."""
    if isinstance(value, bool) or value is None:
        return 0.0
    try:
        amount = float(str(value).strip().replace(",", ".")) if isinstance(
            value, str
        ) else float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(amount) or amount < 0:
        return 0.0
    return amount


def _parse_epoch(value: Any) -> float | None:
    """Epoch secondi o millisecondi (o stringa ISO) -> secondi UTC."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            number = float(text)
        except ValueError:
            try:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                return None
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return _valid_epoch(parsed.timestamp())
        return _valid_epoch(_scale_epoch(number))
    if isinstance(value, (int, float)):
        return _valid_epoch(_scale_epoch(float(value)))
    return None


def _scale_epoch(number: float) -> float:
    # Sopra 1e10 non puo' essere epoch in secondi per date plausibili:
    # e' epoch in millisecondi (es. block_ts Tronscan).
    if abs(number) > 10_000_000_000:
        return number / 1000.0
    return number


def _valid_epoch(epoch: float) -> float | None:
    if not math.isfinite(epoch) or epoch <= 0 or epoch > 4_102_444_800:
        return None
    return epoch


def _iso(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    moment = datetime.fromtimestamp(epoch, tz=timezone.utc)
    if moment.microsecond:
        return moment.isoformat(timespec="milliseconds").replace(
            "+00:00", "Z"
        )
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def _round_amount(value: float) -> float:
    rounded = round(float(value), 8)
    return 0.0 if rounded == 0 else rounded


def _first(mapping: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if mapping.get(key) is not None:
            return mapping.get(key)
    return None


# ---------------------------------------------------------------------------
# Estrazione flussi dagli snapshot
# ---------------------------------------------------------------------------


def _snapshot_list(snapshots: Any) -> list[Mapping[str, Any]]:
    if snapshots is None:
        return []
    if isinstance(snapshots, Mapping):
        nested = snapshots.get("wallet_snapshots")
        if isinstance(nested, list):
            return [item for item in nested if isinstance(item, Mapping)]
        return [snapshots]
    if isinstance(snapshots, (str, bytes)):
        return []
    try:
        return [item for item in snapshots if isinstance(item, Mapping)]
    except TypeError:
        return []


def _native_token(snapshot: Mapping[str, Any], chain: str) -> str:
    token = _clean_text(
        _first(snapshot, "native_symbol", "token", "token_symbol", "symbol")
    )
    if token:
        return token
    return _NATIVE_BY_CHAIN.get(chain, chain.upper() if chain else "BTC")


class _Collector:
    """Accumula flussi normalizzati coinvolgenti l'indirizzo esaminato."""

    def __init__(self, address: str) -> None:
        self.address = address
        self.target_key = _norm_key(address)
        self.flows: list[dict[str, Any]] = []
        self.self_transfers: list[dict[str, Any]] = []
        self.co_spend: dict[str, str] = {}
        self.sample_transfers = 0
        self.recent_txs_count = 0
        self.generic_tx_seen = False
        self.allocated_inflows = False
        self.positive_balance = False

    def _add_flow(
        self,
        direction: str,
        counterparty: str,
        value: float,
        epoch: float | None,
        token: str,
        chain: str,
        tx_id: str | None,
        direct: bool,
    ) -> None:
        if direct and value > 0 and epoch is not None:
            quality = "alta"
        elif value == 0 and epoch is None:
            quality = "bassa"
        else:
            quality = "media"
        self.flows.append(
            {
                "direction": direction,
                "counterparty": counterparty,
                "counterparty_key": _norm_key(counterparty),
                "value": value,
                "epoch": epoch,
                "token": token,
                "chain": chain,
                "tx_id": tx_id,
                "direct": direct,
                "quality": quality,
            }
        )

    def add_snapshot(self, snapshot: Mapping[str, Any]) -> None:
        chain = (_clean_text(snapshot.get("chain")) or "").lower()
        native = _native_token(snapshot, chain)
        for key, value in snapshot.items():
            if str(key).startswith("balance") and _parse_amount(value) > 0:
                self.positive_balance = True
        recent = snapshot.get("recent_txs")
        if isinstance(recent, list):
            self.recent_txs_count += sum(
                1 for item in recent if isinstance(item, Mapping)
            )
        transfers = snapshot.get("token_transfers")
        if isinstance(transfers, list):
            for row in transfers:
                if isinstance(row, Mapping):
                    self._add_token_transfer(row, chain, native)
        transactions = snapshot.get("transactions")
        if isinstance(transactions, list):
            for row in transactions:
                if isinstance(row, Mapping):
                    self._add_generic_tx(row, chain, native)

    def _add_token_transfer(
        self, row: Mapping[str, Any], chain: str, native: str
    ) -> None:
        sender = _clean_address(
            _first(row, "from", "from_address", "sender")
        )
        recipient = _clean_address(_first(row, "to", "to_address", "recipient"))
        if sender is None or recipient is None:
            return
        sender_key, recipient_key = _norm_key(sender), _norm_key(recipient)
        if self.target_key not in (sender_key, recipient_key):
            return
        self.sample_transfers += 1
        value = _parse_amount(_first(row, "value", "amount"))
        epoch = _parse_epoch(
            _first(row, "time", "timestamp", "timeStamp", "block_ts", "block_time")
        )
        token = (
            _clean_text(_first(row, "token", "tokenSymbol", "symbol")) or native
        )
        tx_id = _clean_text(_first(row, "hash", "txid", "transaction_id"))
        if sender_key == self.target_key == recipient_key:
            self.self_transfers.append(
                {"value": value, "epoch": epoch, "token": token, "chain": chain}
            )
            return
        if sender_key == self.target_key:
            self._add_flow(
                "out", recipient, value, epoch, token, chain, tx_id, True
            )
        else:
            self._add_flow("in", sender, value, epoch, token, chain, tx_id, True)

    def _add_generic_tx(
        self, row: Mapping[str, Any], chain: str, native: str
    ) -> None:
        def aggregate(raw: Any) -> dict[str, dict[str, Any]]:
            grouped: dict[str, dict[str, Any]] = {}
            if not isinstance(raw, list):
                return grouped
            for item in raw:
                if not isinstance(item, Mapping):
                    continue
                addr = _clean_address(_first(item, "address", "addr"))
                if addr is None:
                    continue
                key = _norm_key(addr)
                entry = grouped.setdefault(
                    key, {"address": addr, "value": 0.0}
                )
                entry["value"] += _parse_amount(
                    _first(item, "value", "amount")
                )
            return grouped

        inputs = aggregate(_first(row, "inputs", "vin"))
        outputs = aggregate(_first(row, "outputs", "vout"))
        if not inputs and not outputs:
            return
        target_in_inputs = self.target_key in inputs
        target_in_outputs = self.target_key in outputs
        if not target_in_inputs and not target_in_outputs:
            return
        self.sample_transfers += 1
        self.generic_tx_seen = True
        epoch = _parse_epoch(
            _first(row, "time", "timestamp", "block_time", "block_ts")
        )
        tx_id = _clean_text(_first(row, "txid", "hash", "transaction_id"))
        token = _clean_text(_first(row, "token", "symbol")) or native

        if target_in_inputs:
            # Co-spend: gli altri input della stessa transazione sono
            # candidati cluster, non controparti di un flusso in entrata.
            for key, entry in inputs.items():
                if key != self.target_key:
                    self.co_spend.setdefault(key, entry["address"])
            # Uscite verso controparti; l'eventuale output verso lo
            # stesso indirizzo e' residuo/change, non una controparte.
            for key, entry in outputs.items():
                if key == self.target_key:
                    if entry["value"] > 0:
                        self.self_transfers.append(
                            {
                                "value": entry["value"],
                                "epoch": epoch,
                                "token": token,
                                "chain": chain,
                            }
                        )
                    continue
                self._add_flow(
                    "out",
                    entry["address"],
                    entry["value"],
                    epoch,
                    token,
                    chain,
                    tx_id,
                    True,
                )
        elif target_in_outputs:
            # Entrata attribuita in proporzione agli input: la somma
            # attribuita uguaglia quanto ricevuto dall'indirizzo.
            received = outputs[self.target_key]["value"]
            total_inputs = sum(entry["value"] for entry in inputs.values())
            if received <= 0 or total_inputs <= 0:
                return
            for key, entry in inputs.items():
                if key == self.target_key or entry["value"] <= 0:
                    continue
                share = received * entry["value"] / total_inputs
                self.allocated_inflows = True
                self._add_flow(
                    "in",
                    entry["address"],
                    share,
                    epoch,
                    token,
                    chain,
                    tx_id,
                    False,
                )


# ---------------------------------------------------------------------------
# Controparti, esposizione, finding di esposizione
# ---------------------------------------------------------------------------


def _validated_labels(
    labels: Mapping[str, Any] | None,
) -> dict[str, dict[str, str]]:
    """Solo etichette con type ammesso e label/source documentati."""
    validated: dict[str, dict[str, str]] = {}
    if not isinstance(labels, Mapping):
        return validated
    for address, entry in labels.items():
        clean = _clean_address(address)
        if clean is None:
            continue
        entries = entry if isinstance(entry, list) else [entry]
        for item in entries:
            if not isinstance(item, Mapping):
                continue
            label_type = item.get("type")
            label = item.get("label")
            source = item.get("source")
            if (
                isinstance(label_type, str)
                and label_type.strip().lower() in ALLOWED_LABEL_TYPES
                and isinstance(label, str)
                and label.strip()
                and isinstance(source, str)
                and source.strip()
            ):
                # Una sola etichetta per indirizzo nella forma attesa;
                # con liste si tiene la prima valida per tipo.
                key = _norm_key(clean)
                existing = validated.get(key)
                if existing is None or (
                    existing["type"] != "mixer"
                    and label_type.strip().lower() == "mixer"
                ):
                    validated[key] = {
                        "type": label_type.strip().lower(),
                        "label": label.strip(),
                        "source": source.strip(),
                    }
    return validated


def _aggregate_counterparties(
    flows: list[dict[str, Any]],
    label_map: Mapping[str, dict[str, str]],
) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for index, flow in enumerate(flows):
        key = flow["counterparty_key"]
        entry = grouped.setdefault(
            key,
            {
                "address": flow["counterparty"],
                "directions": set(),
                "tx_ids": set(),
                "total_in": 0.0,
                "total_out": 0.0,
                "tokens": set(),
                "epochs": [],
                "confidence": "bassa",
            },
        )
        entry["directions"].add(flow["direction"])
        entry["tx_ids"].add(flow["tx_id"] or f"__flow_{index}")
        if flow["direction"] == "in":
            entry["total_in"] += flow["value"]
        else:
            entry["total_out"] += flow["value"]
        if flow["token"]:
            entry["tokens"].add(flow["token"])
        if flow["epoch"] is not None:
            entry["epochs"].append(flow["epoch"])
        if _CONF_RANK[flow["quality"]] > _CONF_RANK[entry["confidence"]]:
            entry["confidence"] = flow["quality"]

    counterparties: list[dict[str, Any]] = []
    for key, entry in grouped.items():
        directions = entry["directions"]
        direction = (
            "both"
            if directions == {"in", "out"}
            else next(iter(directions))
        )
        label = label_map.get(key)
        counterparties.append(
            {
                "address": entry["address"],
                "direction": direction,
                "tx_count": len(entry["tx_ids"]),
                "total_in": _round_amount(entry["total_in"]),
                "total_out": _round_amount(entry["total_out"]),
                "tokens": sorted(entry["tokens"]),
                "first_seen": _iso(min(entry["epochs"]))
                if entry["epochs"]
                else None,
                "last_seen": _iso(max(entry["epochs"]))
                if entry["epochs"]
                else None,
                "labels": [dict(label)] if label else [],
                "confidence": entry["confidence"],
                "_key": key,
                "_volume": entry["total_in"] + entry["total_out"],
            }
        )
    counterparties.sort(
        key=lambda item: (-item["_volume"], -item["tx_count"], item["address"])
    )
    return counterparties


def _sanction_lists(
    sanctions_match: Callable[[str], Iterable[str]] | None,
    counterparties: list[dict[str, Any]],
) -> tuple[dict[str, list[str]], bool]:
    """Applica sanctions_match alle sole controparti, mai al target."""
    matches: dict[str, list[str]] = {}
    failed = False
    if sanctions_match is None:
        return matches, failed
    for counterparty in counterparties:
        try:
            result = sanctions_match(counterparty["address"])
        except Exception:
            failed = True
            continue
        if result is None:
            continue
        names = [result] if isinstance(result, str) else list(result)
        clean = []
        for name in names:
            text = _clean_text(name)
            if text and text not in clean:
                clean.append(text)
        if clean:
            matches[counterparty["_key"]] = clean
    return matches, failed


def _finding(
    code: str,
    severity: str,
    confidence: str,
    basis: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "confidence": confidence,
        "kind": "heuristic",
        "area": "onchain",
        "basis": basis,
        "params": params,
    }


# ---------------------------------------------------------------------------
# Pattern euristici
# ---------------------------------------------------------------------------


def _group_key(flow: Mapping[str, Any]) -> tuple[str, str]:
    return (str(flow["chain"]), str(flow["token"]).upper())


def _timed_flows(
    flows: list[dict[str, Any]], direction: str | None = None
) -> list[dict[str, Any]]:
    selected = [
        flow
        for flow in flows
        if flow["epoch"] is not None
        and flow["value"] > 0
        and (direction is None or flow["direction"] == direction)
    ]
    return sorted(
        selected,
        key=lambda flow: (
            flow["epoch"],
            0 if flow["direction"] == "in" else 1,
            flow["counterparty"],
        ),
    )


def _pattern_rapid(flows: list[dict[str, Any]]) -> dict[str, Any] | None:
    pairs: list[dict[str, Any]] = []
    inflows = _timed_flows(flows, "in")
    outflows = _timed_flows(flows, "out")
    for inflow in inflows:
        for outflow in outflows:
            if _group_key(inflow) != _group_key(outflow):
                continue
            delta = outflow["epoch"] - inflow["epoch"]
            if delta < 0 or delta > RAPID_WINDOW_SECONDS:
                continue
            ratio = outflow["value"] / inflow["value"]
            if ratio < RAPID_MIN_RATIO:
                continue
            pairs.append(
                {"in": inflow, "out": outflow, "delta": delta, "ratio": ratio}
            )
    if not pairs:
        return None
    pairs.sort(
        key=lambda pair: (
            pair["delta"],
            abs(pair["ratio"] - 1.0),
            pair["in"]["epoch"],
        )
    )
    best = pairs[0]
    inflow, outflow = best["in"], best["out"]
    evidence = {
        "token": inflow["token"],
        "chain": inflow["chain"],
        "in_counterparty": inflow["counterparty"],
        "in_amount": _round_amount(inflow["value"]),
        "in_time": _iso(inflow["epoch"]),
        "out_counterparty": outflow["counterparty"],
        "out_amount": _round_amount(outflow["value"]),
        "out_time": _iso(outflow["epoch"]),
        "delta_seconds": int(best["delta"]),
        "ratio_percent": round(best["ratio"] * 100, 1),
        "pairs_found": len(pairs),
        "thresholds": {
            "window_seconds": RAPID_WINDOW_SECONDS,
            "min_out_share_of_in_percent": int(RAPID_MIN_RATIO * 100),
        },
    }
    detail = (
        "Pass-through rapido: soglia uscita pari ad almeno l'80% "
        "dell'entrata entro 1 ora (stesso token). Osservata entrata di "
        f"{evidence['in_amount']} {inflow['token']} e uscita di "
        f"{evidence['out_amount']} {outflow['token']} dopo "
        f"{evidence['delta_seconds']} secondi "
        f"({evidence['ratio_percent']}% dell'entrata). Segnale "
        "euristico: puo' avere spiegazioni ordinarie, da solo non "
        "prova un illecito."
    )
    return {
        "code": "CRYPTO_RAPID_PASSTHROUGH",
        "label": "Pass-through rapido",
        "confidence": "media",
        "detail": detail,
        "evidence": evidence,
    }


def _peel_residual(
    run: list[dict[str, Any]],
    flows: list[dict[str, Any]],
    collector: _Collector,
) -> tuple[float | None, str] | None:
    group = _group_key(run[0])
    total_out = sum(flow["value"] for flow in run)
    prior_inflows = [
        flow
        for flow in flows
        if flow["direction"] == "in"
        and _group_key(flow) == group
        and flow["epoch"] is not None
        and flow["epoch"] <= run[0]["epoch"]
        and flow["value"] > total_out
    ]
    if prior_inflows:
        best = max(prior_inflows, key=lambda flow: flow["value"])
        return (
            _round_amount(best["value"] - total_out),
            "entrata precedente superiore alla somma delle uscite",
        )
    self_after = [
        item
        for item in collector.self_transfers
        if (item["chain"], str(item["token"]).upper()) == group
        and item["value"] > 0
        and (item["epoch"] is None or item["epoch"] >= run[0]["epoch"])
    ]
    if self_after:
        return (
            _round_amount(self_after[0]["value"]),
            "trasferimento verso lo stesso indirizzo nel campione "
            "(residuo/change osservato)",
        )
    later_outflows = [
        flow
        for flow in flows
        if flow["direction"] == "out"
        and _group_key(flow) == group
        and flow["epoch"] is not None
        and flow["epoch"] > run[-1]["epoch"]
        and flow["value"] > 0
    ]
    if later_outflows:
        return (None, "ulteriore uscita successiva alla sequenza")
    if collector.positive_balance:
        return (None, "saldo positivo nello snapshot")
    return None


def _pattern_peel(
    flows: list[dict[str, Any]], collector: _Collector
) -> dict[str, Any] | None:
    outflows = [
        flow for flow in _timed_flows(flows, "out") if flow["direct"]
    ]
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for flow in outflows:
        groups.setdefault(_group_key(flow), []).append(flow)

    candidates: list[tuple[list[dict[str, Any]], tuple[float | None, str]]] = []
    for group_flows in groups.values():
        run: list[dict[str, Any]] = []
        runs: list[list[dict[str, Any]]] = []
        for flow in group_flows:
            if (
                run
                and flow["value"] < run[-1]["value"]
                and flow["counterparty_key"]
                not in {item["counterparty_key"] for item in run}
            ):
                run.append(flow)
            else:
                if len(run) >= PEEL_MIN_EXITS:
                    runs.append(run)
                run = [flow]
        if len(run) >= PEEL_MIN_EXITS:
            runs.append(run)
        for candidate in runs:
            residual = _peel_residual(candidate, flows, collector)
            if residual is not None:
                candidates.append((candidate, residual))
    if not candidates:
        return None
    candidates.sort(
        key=lambda item: (
            -len(item[0]),
            -sum(flow["value"] for flow in item[0]),
            item[0][0]["epoch"],
        )
    )
    run, (residual_amount, residual_basis) = candidates[0]
    amounts = [_round_amount(flow["value"]) for flow in run]
    evidence = {
        "token": run[0]["token"],
        "chain": run[0]["chain"],
        "exits": [
            {
                "counterparty": flow["counterparty"],
                "amount": _round_amount(flow["value"]),
                "time": _iso(flow["epoch"]),
            }
            for flow in run
        ],
        "exit_count": len(run),
        "distinct_counterparties": len(
            {flow["counterparty_key"] for flow in run}
        ),
        "total_out": _round_amount(sum(amounts)),
        "residual_amount": residual_amount,
        "residual_basis": residual_basis,
        "thresholds": {"min_exits": PEEL_MIN_EXITS},
    }
    detail = (
        "Peel chain: soglia almeno 3 uscite verso controparti "
        "distinte con importi decrescenti nel tempo, piu' un residuo "
        f"osservato. Osservate {len(run)} uscite decrescenti "
        f"({', '.join(str(amount) for amount in amounts)} "
        f"{run[0]['token']}) verso controparti distinte, con residuo: "
        f"{residual_basis}. Segnale euristico debole: sequenze simili "
        "possono riflettere pagamenti ordinari."
    )
    return {
        "code": "CRYPTO_PEEL_CHAIN",
        "label": "Peel chain",
        "confidence": "bassa",
        "detail": detail,
        "evidence": evidence,
    }


def _is_round_amount(value: float) -> bool:
    """Importo tondo: definizione dichiarata nel detail del pattern."""
    if value <= 0:
        return False

    def multiple(step: float) -> bool:
        quotient = value / step
        return abs(quotient - round(quotient)) < 1e-6

    if value >= 100:
        return multiple(50)
    if value >= 10:
        return multiple(10)
    if value >= 1:
        return multiple(0.5)
    return multiple(0.1) or multiple(0.25)


def _pattern_round(flows: list[dict[str, Any]]) -> dict[str, Any] | None:
    direct = [
        flow for flow in flows if flow["direct"] and flow["value"] > 0
    ]
    if len(direct) < ROUND_MIN_TX:
        return None
    round_flows = [flow for flow in direct if _is_round_amount(flow["value"])]
    share = len(round_flows) / len(direct)
    if share < ROUND_MIN_SHARE:
        return None
    evidence = {
        "round_count": len(round_flows),
        "total_count": len(direct),
        "share_percent": round(share * 100, 1),
        "round_amounts": [
            _round_amount(flow["value"]) for flow in round_flows[:10]
        ],
        "thresholds": {
            "min_tx": ROUND_MIN_TX,
            "min_round_share_percent": int(ROUND_MIN_SHARE * 100),
        },
    }
    detail = (
        "Importi tondi: soglia almeno il 50% dei trasferimenti e "
        "almeno 4 trasferimenti. Importo tondo definito come multiplo "
        "di 50 da 100 in su, multiplo di 10 tra 10 e 100, intero o "
        "mezzo intero tra 1 e 10, multiplo di 0,1 o quarto sotto 1. "
        f"Osservati {len(round_flows)} importi tondi su "
        f"{len(direct)} trasferimenti ({evidence['share_percent']}%). "
        "Segnale euristico debole, comune anche in pagamenti ordinari."
    )
    return {
        "code": "CRYPTO_ROUND_AMOUNTS",
        "label": "Importi tondi frequenti",
        "confidence": "bassa",
        "detail": detail,
        "evidence": evidence,
    }


def _pattern_deposit(flows: list[dict[str, Any]]) -> dict[str, Any] | None:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for flow in _timed_flows(flows):
        groups.setdefault(_group_key(flow), []).append(flow)

    candidates: list[dict[str, Any]] = []
    for group_flows in groups.values():
        deposits: list[dict[str, Any]] = []
        for flow in group_flows:
            if flow["direction"] == "in":
                deposits.append(flow)
                continue
            distinct = {item["counterparty_key"] for item in deposits}
            total_in = sum(item["value"] for item in deposits)
            if (
                len(distinct) >= DEPOSIT_MIN_DEPOSITORS
                and total_in > 0
                and all(
                    item["value"] <= DEPOSIT_MAX_SINGLE_SHARE * flow["value"]
                    for item in deposits
                )
                and DEPOSIT_OUT_MIN_RATIO * total_in
                <= flow["value"]
                <= DEPOSIT_OUT_MAX_RATIO * total_in
            ):
                candidates.append(
                    {
                        "deposits": list(deposits),
                        "out": flow,
                        "total_in": total_in,
                        "distinct": len(distinct),
                    }
                )
            deposits = []
    if not candidates:
        return None
    candidates.sort(
        key=lambda item: (-item["distinct"], -item["total_in"])
    )
    best = candidates[0]
    outflow = best["out"]
    evidence = {
        "token": outflow["token"],
        "chain": outflow["chain"],
        "deposits": [
            {
                "counterparty": item["counterparty"],
                "amount": _round_amount(item["value"]),
                "time": _iso(item["epoch"]),
            }
            for item in best["deposits"]
        ],
        "distinct_counterparties": best["distinct"],
        "total_in": _round_amount(best["total_in"]),
        "out_counterparty": outflow["counterparty"],
        "out_amount": _round_amount(outflow["value"]),
        "out_time": _iso(outflow["epoch"]),
        "thresholds": {
            "min_distinct_counterparties": DEPOSIT_MIN_DEPOSITORS,
            "max_single_deposit_share_of_out_percent": int(
                DEPOSIT_MAX_SINGLE_SHARE * 100
            ),
            "out_share_of_total_in_percent": [
                int(DEPOSIT_OUT_MIN_RATIO * 100),
                int(DEPOSIT_OUT_MAX_RATIO * 100),
            ],
        },
    }
    detail = (
        "Pattern di deposito debole (confidence bassa): soglia almeno "
        "4 piccole entrate da controparti distinte (ciascuna al "
        "massimo il 40% dell'uscita) seguite da un'uscita unica tra "
        "l'80% e il 120% del totale entrato. Osservate "
        f"{len(best['deposits'])} entrate da {best['distinct']} "
        f"controparti distinte per {evidence['total_in']} "
        f"{outflow['token']}, poi uscita unica di "
        f"{evidence['out_amount']} {outflow['token']}. Segnale "
        "debole dichiarato: puo' riflettere un consolidamento "
        "ordinario e da solo non prova nulla."
    )
    return {
        "code": "CRYPTO_DEPOSIT_PATTERN",
        "label": "Depositi multipli e uscita unica (debole)",
        "confidence": "bassa",
        "detail": detail,
        "evidence": evidence,
    }


# ---------------------------------------------------------------------------
# Analisi principale
# ---------------------------------------------------------------------------


def analyze_wallet_heuristics(
    address: str,
    snapshots: Any,
    sanctions_match: Callable[[str], Iterable[str]] | None = None,
    labels: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Sezione ``crypto_heuristic`` per un indirizzo, dai suoi snapshot.

    ``snapshots`` e' la lista ``wallet_snapshots`` (o un singolo
    snapshot). ``sanctions_match`` e' una callable
    ``indirizzo -> nomi delle liste`` applicata alle sole controparti
    (il target e' gia' gestito altrove). ``labels`` mappa indirizzi a
    ``{type, label, source}`` documentati forniti dal chiamante.

    ``sample_transfers`` conta i trasferimenti validi coinvolgenti
    l'indirizzo effettivamente esaminati (token_transfers piu'
    transazioni generiche, queste una volta per transazione; le
    ``recent_txs`` Bitcoin senza controparti non sono contate).
    La confidence delle controparti riguarda l'attribuzione del
    flusso nel campione (alta: trasferimento diretto completo;
    media: flusso attribuito o dati parziali; bassa: importo e tempo
    assenti), non un'attribuzione oltre l'indirizzo.
    """
    clean_address = _clean_address(address) or (
        address.strip() if isinstance(address, str) else ""
    )
    collector = _Collector(clean_address)
    for snapshot in _snapshot_list(snapshots):
        collector.add_snapshot(snapshot)

    label_map = _validated_labels(labels)
    counterparties = _aggregate_counterparties(collector.flows, label_map)
    sanctioned, sanctions_failed = _sanction_lists(
        sanctions_match, counterparties
    )

    exposure: dict[str, list[dict[str, Any]]] = {
        "sanctioned": [],
        "mixer": [],
        "bridge": [],
        "exchange": [],
    }
    findings: list[dict[str, Any]] = []
    for counterparty in counterparties:
        key = counterparty["_key"]
        if key in sanctioned:
            exposure["sanctioned"].append(
                {
                    "address": counterparty["address"],
                    "lists": sanctioned[key],
                }
            )
            findings.append(
                _finding(
                    "CRYPTO_SANCTIONED_COUNTERPARTY",
                    "critical",
                    "high",
                    "controparte presente nelle liste sanzioni "
                    "fornite dal chiamante",
                    {
                        "address": counterparty["address"],
                        "lists": sanctioned[key],
                        "direction": counterparty["direction"],
                        "tx_count": counterparty["tx_count"],
                        "total_in": counterparty["total_in"],
                        "total_out": counterparty["total_out"],
                    },
                )
            )
        for label in counterparty["labels"]:
            if label["type"] in exposure:
                exposure[label["type"]].append(
                    {
                        "address": counterparty["address"],
                        "label": label["label"],
                        "source": label["source"],
                    }
                )
            if label["type"] == "mixer":
                findings.append(
                    _finding(
                        "CRYPTO_MIXER_EXPOSURE",
                        "high",
                        "medium",
                        "label mixer documentata fornita dal "
                        f"chiamante ({label['source']})",
                        {
                            "address": counterparty["address"],
                            "label": label["label"],
                            "source": label["source"],
                            "direction": counterparty["direction"],
                            "tx_count": counterparty["tx_count"],
                            "total_in": counterparty["total_in"],
                            "total_out": counterparty["total_out"],
                        },
                    )
                )

    patterns: list[dict[str, Any]] = []
    pattern_specs = [
        (
            _pattern_rapid(collector.flows),
            "CRYPTO_RAPID_PASSTHROUGH",
            "medium",
            "medium",
            "euristica rapid pass-through sui trasferimenti del campione",
        ),
        (
            _pattern_peel(collector.flows, collector),
            "CRYPTO_PEEL_CHAIN",
            "low",
            "low",
            "euristica peel chain sui trasferimenti del campione",
        ),
        (
            _pattern_round(collector.flows),
            "CRYPTO_ROUND_AMOUNTS",
            "low",
            "low",
            "euristica importi tondi sui trasferimenti del campione",
        ),
    ]
    for pattern, code, severity, confidence, basis in pattern_specs:
        if pattern is None:
            continue
        patterns.append(pattern)
        findings.append(
            _finding(code, severity, confidence, basis, dict(pattern["evidence"]))
        )
    deposit_pattern = _pattern_deposit(collector.flows)
    if deposit_pattern is not None:
        # Pattern debole dichiarato: nessun finding.
        patterns.append(deposit_pattern)

    co_spend_addresses = sorted(collector.co_spend.values())
    if co_spend_addresses:
        cluster_confidence = "media"
        cluster_note = (
            "Cluster probabile da co-spend: indirizzi presenti come "
            "input nella stessa transazione generica dell'indirizzo "
            "esaminato. Non e' una prova di controllo comune: "
            "transazioni collaborative tipo CoinJoin sono "
            "un'eccezione nota e possono unire indirizzi non collegati."
        )
    elif collector.generic_tx_seen:
        cluster_confidence = "media"
        cluster_note = (
            "Nessuna co-spend osservata nelle transazioni generiche "
            "del campione; fuori campione il cluster resta ignoto. "
            "Transazioni collaborative tipo CoinJoin restano "
            "un'eccezione nota al metodo co-spend."
        )
    else:
        cluster_confidence = "bassa"
        cluster_note = (
            "Dati input/output non disponibili negli snapshot: "
            "cluster co-spend non valutabile. Transazioni "
            "collaborative tipo CoinJoin sono un'eccezione nota al "
            "metodo co-spend."
        )
    cluster = {
        "co_spend_addresses": co_spend_addresses,
        "method": (
            "co-spend: indirizzi input nella stessa transazione generica"
        ),
        "confidence": cluster_confidence,
        "note": cluster_note,
    }

    limits = [
        (
            "Campione limitato: gli explorer forniscono solo i "
            f"trasferimenti recenti ({collector.sample_transfers} "
            "trasferimenti validi esaminati); l'assenza di un pattern "
            "nel campione non esclude attivita' fuori campione."
        ),
        (
            "Pattern euristici con soglie dichiarate, non prove: "
            "sequenze simili possono avere spiegazioni ordinarie."
        ),
        (
            "Etichette mixer/bridge/exchange solo da dataset "
            "documentati forniti dal chiamante o locali: nessuna "
            "lista incorporata; l'assenza di un'etichetta non "
            "significa assenza di esposizione."
        ),
        (
            "Cluster co-spend probabile, non certo: eccezioni "
            "CoinJoin e transazioni collaborative possono unire "
            "indirizzi non collegati."
        ),
    ]
    if sanctions_match is None:
        limits.append(
            "Controllo sanzioni sulle controparti non eseguito: "
            "funzione sanctions_match non fornita."
        )
    elif sanctions_failed:
        limits.append(
            "Controllo sanzioni sulle controparti fallito per almeno "
            "una controparte: esposizione sanzioni incompleta."
        )
    if not label_map:
        limits.append(
            "Nessuna etichetta documentata fornita: esposizione "
            "mixer/bridge/exchange non valutabile oltre le sanzioni."
        )
    if collector.recent_txs_count and not collector.flows:
        limits.append(
            "Snapshot Bitcoin con sole recent_txs "
            f"({collector.recent_txs_count} transazioni con txid e "
            "fee): controparti e importi non disponibili, analisi "
            "delle controparti non possibile da questi dati."
        )
    elif collector.recent_txs_count:
        limits.append(
            "Le recent_txs Bitcoin "
            f"({collector.recent_txs_count}) non contengono "
            "controparti ne' importi e non sono usate nei flussi."
        )
    if collector.sample_transfers == 0:
        limits.append(
            "Nessun trasferimento valido coinvolgente l'indirizzo "
            "nel campione: controparti e pattern non valutabili."
        )
    if collector.allocated_inflows:
        limits.append(
            "Entrate da transazioni generiche attribuite alle "
            "controparti in proporzione agli input: ripartizione "
            "euristica, non un flusso diretto osservato."
        )
    if any(flow["epoch"] is None for flow in collector.flows):
        limits.append(
            "Alcuni trasferimenti senza tempo valido: pattern "
            "temporali (pass-through, peel, depositi) incompleti."
        )
    tokens_seen = {flow["token"] for flow in collector.flows if flow["token"]}
    if len(tokens_seen) > 1:
        limits.append(
            "Totali controparte sommati numericamente su token "
            "diversi: confrontabili solo a parita' di token; i "
            "pattern sono calcolati per singolo token."
        )
    if len(counterparties) > MAX_COUNTERPARTIES:
        limits.append(
            f"Controparti mostrate: prime {MAX_COUNTERPARTIES} per "
            f"volume su {len(counterparties)}; esposizione e finding "
            "calcolati su tutte."
        )

    shown = [
        {key: value for key, value in item.items() if not key.startswith("_")}
        for item in counterparties[:MAX_COUNTERPARTIES]
    ]
    return {
        "address": clean_address,
        "sample_transfers": collector.sample_transfers,
        "counterparties": shown,
        "patterns": patterns,
        "findings": findings,
        "cluster": cluster,
        "exposure": exposure,
        "limits": limits,
    }


__all__ = [
    "ALLOWED_LABEL_TYPES",
    "MAX_COUNTERPARTIES",
    "analyze_wallet_heuristics",
    "load_local_labels",
    "local_labels_path",
]
