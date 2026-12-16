"""Dataset locale, aggiornabile e validato di etichette crypto documentate.

Questo modulo gestisce SOLO dati locali forniti esplicitamente
dall'utente (file locale, oppure URL HTTPS indicato esplicitamente in
una chiamata ad :func:`update_from_url`). Non scarica nulla in
automatico, non incorpora liste proprietarie e non inventa etichette:
ogni voce deve dichiarare provenienza (``source_url`` HTTPS), data di
recupero (``retrieved_at``) e confidenza.

Schema versionato (``schema_version: 1``), forma canonica JSON::

    {
      "schema_version": 1,
      "updated_at": "2026-12-13T00:00:00+00:00",
      "sources": [{"id": "...", "name": "...", "url": "https://..."}],
      "labels": [
        {"address": "0x...", "chain": "ethereum", "category": "mixer",
         "label": "nome documentato", "source_url": "https://...",
         "source_name": "OFAC", "retrieved_at": "2026-12-13",
         "confidence": 0.9}
      ]
    }

Campi obbligatori di ogni etichetta: ``address``, ``chain``,
``category``, ``source_url``, ``retrieved_at``, ``confidence``.
``label`` e ``source_name`` sono opzionali ma consigliati.

Le fonti pubbliche note (OFAC e simili) sono dichiarate in
:data:`PUBLIC_SOURCES` come soli metadati: servono a documentare da
dove l'utente puo' scaricare manualmente i dati. Nessuna di esse viene
mai contattata da questo modulo; i formati ufficiali (XML/CSV delle
liste sanzioni) vanno convertiti dall'utente nello schema qui sopra
prima dell'import, perche' una conversione automatica non verificata
produrrebbe etichette non controllate.

Il file di default e' ``~/.osintr/crypto_dataset.json`` (override:
variabile d'ambiente ``OSINTR_CRYPTO_DATASET``), scritto in modo
atomico con permessi 0600. :meth:`CryptoDataset.to_legacy_labels`
converte nel formato storico di
:mod:`osintr.analysis.crypto_heuristic` (``{address: {type, label,
source}}``) senza modificare quel modulo.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

SCHEMA_VERSION = 1
SUPPORTED_SCHEMA_VERSIONS = (1,)
_ENV_DATASET = "OSINTR_CRYPTO_DATASET"

#: Categorie ammesse. ``altro`` e' l'unica via di fuga, mai un default
#: silenzioso: va dichiarata esplicitamente nei dati.
CATEGORIES = (
    "mixer",
    "bridge",
    "exchange",
    "sanctioned",
    "scam",
    "phishing",
    "ransomware",
    "darknet_market",
    "gambling",
    "mining",
    "defi",
    "altro",
)

#: Alias di chain normalizzati verso il nome canonico.
CHAIN_ALIASES = {
    "btc": "bitcoin",
    "eth": "ethereum",
    "evm": "ethereum",
    "bnb": "bsc",
    "binance": "bsc",
    "trx": "tron",
    "sol": "solana",
    "ltc": "litecoin",
    "doge": "dogecoin",
    "matic": "polygon",
    "arb": "arbitrum",
    "op": "optimism",
    "avax": "avalanche",
    "ada": "cardano",
}

#: Chain per cui un indirizzo ``0x`` deve essere EVM (40 hex).
_EVM_CHAINS = frozenset(
    {"ethereum", "bsc", "polygon", "arbitrum", "optimism", "base", "avalanche"}
)

_CONFIDENCE_WORDS = {
    "alta": 0.9,
    "high": 0.9,
    "media": 0.6,
    "medium": 0.6,
    "bassa": 0.3,
    "low": 0.3,
}

_LABEL_FIELDS = frozenset(
    {
        "address",
        "chain",
        "category",
        "label",
        "source_url",
        "source_name",
        "retrieved_at",
        "confidence",
    }
)
# Alias accettati in import (formati storici/esterni), normalizzati.
_FIELD_ALIASES = {
    "type": "category",
    "source": "source_url",
    "url": "source_url",
    "name": "label",
    "date": "retrieved_at",
}

_ADDRESS_RE = re.compile(r"^[A-Za-z0-9:_-]{8,128}$")
_CHAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_TRON_ADDRESS_RE = re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

MAX_LABELS = 200_000
MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024
CSV_FIELDS = (
    "address",
    "chain",
    "category",
    "label",
    "source_url",
    "source_name",
    "retrieved_at",
    "confidence",
)


class CryptoDatasetError(ValueError):
    """Errore di validazione/IO del dataset, messaggio in italiano."""


@dataclass(frozen=True)
class PublicSource:
    """Metadati di una fonte pubblica nota. Mai scaricata in automatico."""

    id: str
    name: str
    publisher: str
    url: str
    format: str
    note: str
    auto_download: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "publisher": self.publisher,
            "url": self.url,
            "format": self.format,
            "note": self.note,
            "auto_download": self.auto_download,
        }


#: Fonti pubbliche dichiarate (soli metadati). L'utente scarica e
#: converte manualmente, oppure passa un URL esplicito a
#: :func:`update_from_url` puntando a un file gia' nello schema v1.
PUBLIC_SOURCES: tuple[PublicSource, ...] = (
    PublicSource(
        id="ofac-sdn",
        name="OFAC SDN List (Specially Designated Nationals)",
        publisher="U.S. Department of the Treasury, OFAC",
        url="https://sanctionslist.ofac.treas.gov/",
        format="XML/CSV ufficiale, da convertire nello schema v1",
        note=(
            "Contiene anche indirizzi crypto di soggetti sanzionati. "
            "Verificare sempre la lista ufficiale aggiornata: una copia "
            "locale vecchia non prova ne' esclude una sanzione attuale."
        ),
    ),
    PublicSource(
        id="ofac-consolidated",
        name="OFAC Consolidated Sanctions List",
        publisher="U.S. Department of the Treasury, OFAC",
        url="https://home.treasury.gov/policy-issues/financial-sanctions/sanctions-list-service",
        format="XML/CSV ufficiale, da convertire nello schema v1",
        note="Liste sanzioni USA non-SDN, stesso avviso di aggiornamento.",
    ),
    PublicSource(
        id="eu-sanctions",
        name="EU Sanctions Map / Financial Sanctions Database",
        publisher="Unione Europea",
        url="https://www.sanctionsmap.eu/",
        format="Download ufficiale, da convertire nello schema v1",
        note="Misure restrittive UE; gli indirizzi crypto non sono sempre presenti.",
    ),
    PublicSource(
        id="uk-ofsi",
        name="UK OFSI Consolidated List of Financial Sanctions Targets",
        publisher="HM Treasury, OFSI",
        url="https://www.gov.uk/government/publications/financial-sanctions-consolidated-list-of-targets",
        format="CSV/ODS ufficiale, da convertire nello schema v1",
        note="Lista consolidata UK; conversione manuale richiesta.",
    ),
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def default_dataset_path() -> Path:
    """Percorso del dataset locale (default ``~/.osintr/crypto_dataset.json``)."""
    override = (os.environ.get(_ENV_DATASET) or "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".osintr" / "crypto_dataset.json"


def normalize_chain(value: Any, context: str = "etichetta") -> str:
    if not isinstance(value, str) or not value.strip():
        raise CryptoDatasetError(f"{context}: chain obbligatoria")
    chain = value.strip().lower()
    chain = CHAIN_ALIASES.get(chain, chain)
    if not _CHAIN_RE.match(chain):
        raise CryptoDatasetError(
            f"{context}: chain non valida: {value!r} "
            "(atteso slug minuscolo, es. bitcoin, ethereum, tron)"
        )
    return chain


def normalize_address(address: Any, chain: str, context: str = "etichetta") -> str:
    if not isinstance(address, str) or not address.strip():
        raise CryptoDatasetError(f"{context}: address obbligatorio")
    text = address.strip()
    if any(ch.isspace() for ch in text):
        raise CryptoDatasetError(
            f"{context}: address non valido: {address!r} (niente spazi)"
        )
    if text.lower().startswith("0x"):
        if not _EVM_ADDRESS_RE.match(text):
            raise CryptoDatasetError(
                f"{context}: address EVM non valido: {text!r} "
                "(atteso 0x seguito da 40 cifre esadecimali)"
            )
        return text.lower()
    if not _ADDRESS_RE.match(text):
        raise CryptoDatasetError(
            f"{context}: address non valido: {address!r} "
            "(8-128 caratteri alfanumerici e :_-)"
        )
    if chain in _EVM_CHAINS:
        raise CryptoDatasetError(
            f"{context}: address non EVM per chain {chain}: {text!r}"
        )
    if chain == "tron" and not _TRON_ADDRESS_RE.match(text):
        raise CryptoDatasetError(
            f"{context}: address Tron non valido: {text!r} "
            "(atteso T seguito da 33 caratteri base58)"
        )
    return text


def _address_key(address: str, chain: str) -> tuple[str, str]:
    # EVM case-insensitive; altre chain (base58/bech32) esatte, salvo
    # bech32 tutto minuscolo che resta comunque esatto in confronto.
    if address.lower().startswith("0x"):
        return (chain, address.lower())
    return (chain, address)


def _validate_source_url(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CryptoDatasetError(
            f"{context}: source_url obbligatoria "
            "(provenienza documentata, niente etichette senza fonte)"
        )
    url = value.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise CryptoDatasetError(
            f"{context}: source_url deve essere un URL https valido: {value!r}"
        )
    if parsed.username or parsed.password:
        raise CryptoDatasetError(
            f"{context}: source_url non puo' contenere credenziali"
        )
    if len(url) > 2048:
        raise CryptoDatasetError(f"{context}: source_url troppo lunga")
    return url


def _validate_retrieved_at(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CryptoDatasetError(
            f"{context}: retrieved_at obbligatoria (data ISO, es. 2026-12-13)"
        )
    text = value.strip()
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            parsed = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
        else:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        raise CryptoDatasetError(
            f"{context}: retrieved_at non e' una data ISO valida: {value!r}"
        ) from None
    parsed = parsed.astimezone(timezone.utc)
    if parsed > datetime.now(timezone.utc) + timedelta(days=1):
        raise CryptoDatasetError(
            f"{context}: retrieved_at nel futuro: {value!r}"
        )
    return parsed.isoformat(timespec="seconds")


def _validate_confidence(value: Any, context: str) -> float:
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _CONFIDENCE_WORDS:
            return _CONFIDENCE_WORDS[word]
        try:
            value = float(word.replace(",", "."))
        except ValueError:
            raise CryptoDatasetError(
                f"{context}: confidence non valida: {value!r} "
                "(numero 0-1 oppure alta/media/bassa)"
            ) from None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CryptoDatasetError(
            f"{context}: confidence obbligatoria (numero 0-1)"
        )
    confidence = float(value)
    if not (0.0 <= confidence <= 1.0):
        raise CryptoDatasetError(
            f"{context}: confidence fuori intervallo 0-1: {value!r}"
        )
    return round(confidence, 4)


def _optional_text(value: Any, field_name: str, context: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise CryptoDatasetError(f"{context}: {field_name} deve essere testo")
    text = value.strip()
    if len(text) > 300:
        raise CryptoDatasetError(f"{context}: {field_name} troppo lungo (max 300)")
    return text


@dataclass(frozen=True)
class CryptoLabel:
    """Una etichetta documentata per un indirizzo su una chain."""

    address: str
    chain: str
    category: str
    source_url: str
    retrieved_at: str
    confidence: float
    label: str = ""
    source_name: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return _address_key(self.address, self.chain)

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "chain": self.chain,
            "category": self.category,
            "label": self.label,
            "source_url": self.source_url,
            "source_name": self.source_name,
            "retrieved_at": self.retrieved_at,
            "confidence": self.confidence,
        }


def validate_label(raw: Any, context: str = "etichetta") -> CryptoLabel:
    """Valida e normalizza una singola etichetta (dict). Errori in italiano."""
    if not isinstance(raw, Mapping):
        raise CryptoDatasetError(f"{context}: atteso oggetto con i campi etichetta")
    data: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            raise CryptoDatasetError(f"{context}: chiave non testuale: {key!r}")
        canonical = _FIELD_ALIASES.get(key.strip().lower(), key.strip().lower())
        if canonical not in _LABEL_FIELDS:
            raise CryptoDatasetError(
                f"{context}: campo sconosciuto {key!r} "
                f"(ammessi: {', '.join(sorted(_LABEL_FIELDS))})"
            )
        if canonical in data:
            raise CryptoDatasetError(f"{context}: campo duplicato {canonical!r}")
        data[canonical] = value

    chain = normalize_chain(data.get("chain"), context)
    address = normalize_address(data.get("address"), chain, context)
    category_raw = data.get("category")
    if not isinstance(category_raw, str) or (
        category_raw.strip().lower() not in CATEGORIES
    ):
        raise CryptoDatasetError(
            f"{context}: category deve essere una di {', '.join(CATEGORIES)}"
        )
    return CryptoLabel(
        address=address,
        chain=chain,
        category=category_raw.strip().lower(),
        source_url=_validate_source_url(data.get("source_url"), context),
        retrieved_at=_validate_retrieved_at(data.get("retrieved_at"), context),
        confidence=_validate_confidence(data.get("confidence"), context),
        label=_optional_text(data.get("label"), "label", context),
        source_name=_optional_text(data.get("source_name"), "source_name", context),
    )


@dataclass(frozen=True)
class Conflict:
    """Stesso (chain, address) con dati diversi: mai risolto in silenzio."""

    existing: CryptoLabel
    incoming: CryptoLabel
    resolution: str  # "kept_existing" | "kept_incoming"
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain": self.existing.chain,
            "address": self.existing.address,
            "existing": self.existing.to_dict(),
            "incoming": self.incoming.to_dict(),
            "resolution": self.resolution,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class MergeResult:
    dataset: "CryptoDataset"
    added: int = 0
    duplicates: int = 0
    conflicts: tuple[Conflict, ...] = ()

    def summary_it(self) -> str:
        return (
            f"aggiunte {self.added}, duplicati ignorati {self.duplicates}, "
            f"conflitti {len(self.conflicts)}, totale {len(self.dataset.labels)}"
        )


@dataclass(frozen=True)
class CryptoDataset:
    """Dataset validato: etichette uniche per (chain, address)."""

    labels: tuple[CryptoLabel, ...] = ()
    sources: tuple[Mapping[str, Any], ...] = ()
    schema_version: int = SCHEMA_VERSION
    updated_at: str = ""

    def __len__(self) -> int:
        return len(self.labels)

    def lookup(
        self, address: str, chain: str | None = None
    ) -> tuple[CryptoLabel, ...]:
        """Etichette per un indirizzo, opzionalmente filtrate per chain."""
        if not isinstance(address, str) or not address.strip():
            return ()
        wanted_chain = normalize_chain(chain, "lookup") if chain else None
        hits = []
        for label in self.labels:
            if wanted_chain and label.chain != wanted_chain:
                continue
            if _address_key(label.address, label.chain)[1] == _address_key(
                address.strip(), label.chain
            )[1]:
                hits.append(label)
        return tuple(hits)

    def stats(self) -> dict[str, Any]:
        by_chain: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for label in self.labels:
            by_chain[label.chain] = by_chain.get(label.chain, 0) + 1
            by_category[label.category] = by_category.get(label.category, 0) + 1
        return {
            "schema_version": self.schema_version,
            "total": len(self.labels),
            "by_chain": dict(sorted(by_chain.items())),
            "by_category": dict(sorted(by_category.items())),
            "updated_at": self.updated_at,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "updated_at": self.updated_at or _now_iso(),
            "sources": [dict(source) for source in self.sources],
            "labels": [
                label.to_dict()
                for label in sorted(
                    self.labels, key=lambda item: (item.chain, item.address)
                )
            ],
        }

    def to_legacy_labels(self) -> dict[str, dict[str, str]]:
        """Formato storico di crypto_heuristic: {address: {type,label,source}}.

        Categorie senza equivalente storico (sanctioned, scam, ...)
        diventano ``altro``: il nome documentato resta in ``label`` e
        la provenienza in ``source`` (l'URL). Se lo stesso indirizzo
        esiste su piu' chain, vince la confidenza piu' alta.
        """
        legacy: dict[str, dict[str, str]] = {}
        best: dict[str, float] = {}
        for label in self.labels:
            if best.get(label.address, -1.0) >= label.confidence:
                continue
            best[label.address] = label.confidence
            legacy[label.address] = {
                "type": label.category
                if label.category in ("mixer", "bridge", "exchange")
                else "altro",
                "label": label.label or label.category,
                "source": label.source_url,
            }
        return legacy

    def merge(
        self,
        incoming: "CryptoDataset | Iterable[CryptoLabel]",
        on_conflict: str = "keep_higher_confidence",
    ) -> MergeResult:
        """Unisce etichette con dedupe e conflitti sempre riportati.

        ``on_conflict``: ``keep_existing``, ``keep_incoming``,
        ``keep_newer`` (retrieved_at, poi confidenza),
        ``keep_higher_confidence`` (confidenza, poi retrieved_at),
        ``error`` (solleva al primo conflitto, nessun merge parziale
        restituito). Un duplicato identico non e' un conflitto.
        """
        strategies = (
            "keep_existing",
            "keep_incoming",
            "keep_newer",
            "keep_higher_confidence",
            "error",
        )
        if on_conflict not in strategies:
            raise CryptoDatasetError(
                f"strategia conflitti non valida: {on_conflict!r} "
                f"(ammesse: {', '.join(strategies)})"
            )
        if isinstance(incoming, CryptoDataset):
            incoming_labels: Sequence[CryptoLabel] = incoming.labels
            incoming_sources = incoming.sources
        else:
            incoming_labels = tuple(incoming)
            incoming_sources = ()

        merged: dict[tuple[str, str], CryptoLabel] = {
            label.key: label for label in self.labels
        }
        added = 0
        duplicates = 0
        conflicts: list[Conflict] = []
        for label in incoming_labels:
            if not isinstance(label, CryptoLabel):
                raise CryptoDatasetError(
                    "merge: attese CryptoLabel gia' validate "
                    "(usa validate_label/validate_dataset per i dict)"
                )
            current = merged.get(label.key)
            if current is None:
                merged[label.key] = label
                added += 1
                continue
            if current == label:
                duplicates += 1
                continue
            if on_conflict == "error":
                raise CryptoDatasetError(
                    f"conflitto per {label.chain}:{label.address}: "
                    f"esistente category={current.category} "
                    f"confidence={current.confidence}, "
                    f"nuova category={label.category} "
                    f"confidence={label.confidence}"
                )
            keep_incoming, reason = _resolve_conflict(
                current, label, on_conflict
            )
            if keep_incoming:
                merged[label.key] = label
            conflicts.append(
                Conflict(
                    existing=current,
                    incoming=label,
                    resolution="kept_incoming" if keep_incoming else "kept_existing",
                    reason=reason,
                )
            )

        sources: dict[str, Mapping[str, Any]] = {}
        for source in (*self.sources, *incoming_sources):
            key = str(source.get("id") or source.get("url") or len(sources))
            sources.setdefault(key, dict(source))
        dataset = CryptoDataset(
            labels=tuple(
                sorted(merged.values(), key=lambda i: (i.chain, i.address))
            ),
            sources=tuple(sources.values()),
            schema_version=SCHEMA_VERSION,
            updated_at=_now_iso(),
        )
        return MergeResult(
            dataset=dataset,
            added=added,
            duplicates=duplicates,
            conflicts=tuple(conflicts),
        )


def _resolve_conflict(
    existing: CryptoLabel, incoming: CryptoLabel, strategy: str
) -> tuple[bool, str]:
    if strategy == "keep_existing":
        return False, "strategia keep_existing"
    if strategy == "keep_incoming":
        return True, "strategia keep_incoming"
    if strategy == "keep_newer":
        if incoming.retrieved_at != existing.retrieved_at:
            newer = incoming.retrieved_at > existing.retrieved_at
            return newer, "retrieved_at piu' recente"
        return (
            incoming.confidence > existing.confidence,
            "stessa data: confidenza piu' alta",
        )
    # keep_higher_confidence
    if incoming.confidence != existing.confidence:
        return (
            incoming.confidence > existing.confidence,
            "confidenza piu' alta",
        )
    return (
        incoming.retrieved_at > existing.retrieved_at,
        "stessa confidenza: retrieved_at piu' recente",
    )


def _validate_sources(raw: Any) -> tuple[Mapping[str, Any], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise CryptoDatasetError("dataset: sources deve essere una lista")
    sources = []
    for index, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise CryptoDatasetError(f"sources[{index}]: atteso oggetto")
        source = {
            str(key): value
            for key, value in item.items()
            if isinstance(value, (str, int, float, bool))
        }
        if "url" in source:
            _validate_source_url(source["url"], f"sources[{index}]")
        sources.append(source)
    return tuple(sources)


def validate_dataset(payload: Any) -> CryptoDataset:
    """Valida un payload JSON gia' decodificato (envelope v1 o lista).

    Accetta l'envelope ``{schema_version, labels, sources}`` oppure una
    lista nuda di etichette (schema implicito v1). Duplicati identici
    vengono deduplicati; duplicati con dati diversi sono un errore
    (usa :meth:`CryptoDataset.merge` per gestirli esplicitamente).
    """
    sources: tuple[Mapping[str, Any], ...] = ()
    updated_at = ""
    if isinstance(payload, Mapping):
        version = payload.get("schema_version", SCHEMA_VERSION)
        if version not in SUPPORTED_SCHEMA_VERSIONS:
            raise CryptoDatasetError(
                f"schema_version non supportata: {version!r} "
                f"(supportate: {SUPPORTED_SCHEMA_VERSIONS})"
            )
        unknown = set(payload) - {"schema_version", "labels", "sources", "updated_at"}
        if unknown:
            raise CryptoDatasetError(
                f"dataset: campi sconosciuti: {', '.join(sorted(map(str, unknown)))}"
            )
        raw_labels = payload.get("labels")
        sources = _validate_sources(payload.get("sources"))
        updated_at = _optional_text(payload.get("updated_at"), "updated_at", "dataset")
    elif isinstance(payload, list):
        raw_labels = payload
    else:
        raise CryptoDatasetError(
            "dataset non valido: atteso oggetto {schema_version, labels} "
            "oppure lista di etichette"
        )
    if not isinstance(raw_labels, list):
        raise CryptoDatasetError("dataset: labels deve essere una lista")
    if len(raw_labels) > MAX_LABELS:
        raise CryptoDatasetError(
            f"dataset troppo grande: {len(raw_labels)} etichette (max {MAX_LABELS})"
        )

    labels: dict[tuple[str, str], CryptoLabel] = {}
    for index, raw in enumerate(raw_labels):
        label = validate_label(raw, f"labels[{index}]")
        current = labels.get(label.key)
        if current is None:
            labels[label.key] = label
        elif current != label:
            raise CryptoDatasetError(
                f"labels[{index}]: duplicato in conflitto per "
                f"{label.chain}:{label.address} "
                "(stesso indirizzo, dati diversi: risolvi prima dell'import)"
            )
    return CryptoDataset(
        labels=tuple(sorted(labels.values(), key=lambda i: (i.chain, i.address))),
        sources=sources,
        schema_version=SCHEMA_VERSION,
        updated_at=updated_at,
    )


def parse_json(text: str | bytes) -> CryptoDataset:
    """Decodifica e valida un dataset JSON (testo o bytes UTF-8)."""
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise CryptoDatasetError("dataset JSON non e' UTF-8 valido") from None
    try:
        payload = json.loads(text)
    except ValueError:
        raise CryptoDatasetError("dataset JSON non leggibile") from None
    return validate_dataset(payload)


def parse_csv(text: str | bytes) -> CryptoDataset:
    """Decodifica e valida un dataset CSV con intestazione.

    Colonne attese (ordine libero): address, chain, category,
    source_url, retrieved_at, confidence; label/source_name opzionali.
    Colonne sconosciute o obbligatorie mancanti: errore.
    """
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise CryptoDatasetError("dataset CSV non e' UTF-8 valido") from None
    reader = csv.DictReader(io.StringIO(text))
    try:
        fieldnames = reader.fieldnames
        rows = list(reader)
    except csv.Error as exc:
        raise CryptoDatasetError(f"dataset CSV non leggibile: {exc}") from None
    if not fieldnames:
        raise CryptoDatasetError("dataset CSV vuoto: intestazione mancante")
    headers = [name.strip().lower() for name in fieldnames if name]
    canonical = [_FIELD_ALIASES.get(name, name) for name in headers]
    unknown = [name for name in canonical if name not in _LABEL_FIELDS]
    if unknown:
        raise CryptoDatasetError(
            f"dataset CSV: colonne sconosciute: {', '.join(unknown)}"
        )
    required = {"address", "chain", "category", "source_url", "retrieved_at", "confidence"}
    missing = required - set(canonical)
    if missing:
        raise CryptoDatasetError(
            f"dataset CSV: colonne obbligatorie mancanti: {', '.join(sorted(missing))}"
        )
    raw_labels = []
    for row_number, row in enumerate(rows, start=2):
        if row is None or all(
            value is None or not str(value).strip() for value in row.values()
        ):
            continue
        item: dict[str, Any] = {}
        for original, canon in zip(fieldnames, canonical):
            value = row.get(original)
            item[canon] = value.strip() if isinstance(value, str) else value
        raw_labels.append((row_number, item))
        if len(raw_labels) > MAX_LABELS:
            raise CryptoDatasetError(f"dataset CSV troppo grande (max {MAX_LABELS})")
    labels = []
    for row_number, item in raw_labels:
        # confidence vuota nel CSV deve fallire, non diventare 0.
        if item.get("confidence") in ("", None):
            raise CryptoDatasetError(
                f"riga CSV {row_number}: confidence obbligatoria"
            )
        labels.append(validate_label(item, f"riga CSV {row_number}"))
    return validate_dataset(
        {"schema_version": SCHEMA_VERSION, "labels": [l.to_dict() for l in labels]}
    )


def export_json(dataset: CryptoDataset) -> str:
    return json.dumps(dataset.to_dict(), indent=2, ensure_ascii=False) + "\n"


def export_csv(dataset: CryptoDataset) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(CSV_FIELDS), lineterminator="\n")
    writer.writeheader()
    for label in sorted(dataset.labels, key=lambda i: (i.chain, i.address)):
        writer.writerow(label.to_dict())
    return buffer.getvalue()


def import_legacy_labels(
    payload: Any,
    *,
    chain: str,
    retrieved_at: str,
    confidence: float = 0.6,
) -> CryptoDataset:
    """Converte il formato storico {address:{type,label,source}}.

    Il formato storico non ha chain/data/confidenza e la ``source`` puo'
    non essere un URL: quei dati NON vengono inventati. Il chiamante
    dichiara ``chain`` e ``retrieved_at``; una ``source`` che non e'
    un URL https fa fallire la conversione con errore esplicito.
    """
    chain = normalize_chain(chain, "import legacy")
    retrieved = _validate_retrieved_at(retrieved_at, "import legacy")
    conf = _validate_confidence(confidence, "import legacy")
    items: list[tuple[Any, Any]] = []
    if isinstance(payload, Mapping):
        items = list(payload.items())
    elif isinstance(payload, list):
        for entry in payload:
            if not isinstance(entry, Mapping):
                raise CryptoDatasetError("import legacy: attesi oggetti con address")
            items.append((entry.get("address"), entry))
    else:
        raise CryptoDatasetError("import legacy: atteso oggetto o lista")
    labels = []
    for address, entry in items:
        if not isinstance(entry, Mapping):
            raise CryptoDatasetError(f"import legacy: voce non valida per {address!r}")
        labels.append(
            validate_label(
                {
                    "address": address,
                    "chain": chain,
                    "category": entry.get("type", "altro"),
                    "label": entry.get("label", ""),
                    "source_url": entry.get("source", ""),
                    "retrieved_at": retrieved,
                    "confidence": conf,
                },
                f"import legacy {address!r}",
            )
        )
    return validate_dataset(
        {"schema_version": SCHEMA_VERSION, "labels": [l.to_dict() for l in labels]}
    )


# ---------------------------------------------------------------------------
# Persistenza locale: scrittura atomica, permessi 0600
# ---------------------------------------------------------------------------


def _atomic_write_0600(path: Path, content: bytes) -> None:
    parent = path.parent
    created_parent = not parent.exists()
    parent.mkdir(parents=True, exist_ok=True)
    if created_parent:
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    fd, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(parent)
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        try:
            directory_fd = os.open(str(parent), os.O_DIRECTORY)
        except (AttributeError, OSError):
            pass
        else:
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def save_dataset(
    dataset: CryptoDataset, path: str | os.PathLike[str] | None = None
) -> Path:
    """Salva il dataset in JSON, atomicamente, con permessi 0600."""
    target = Path(path).expanduser() if path is not None else default_dataset_path()
    stamped = replace(dataset, updated_at=_now_iso())
    _atomic_write_0600(target, export_json(stamped).encode("utf-8"))
    return target


def load_dataset(
    path: str | os.PathLike[str] | None = None, *, missing_ok: bool = True
) -> CryptoDataset:
    """Carica e valida il dataset locale. Assente: vuoto (o errore)."""
    target = Path(path).expanduser() if path is not None else default_dataset_path()
    try:
        raw = target.read_bytes()
    except FileNotFoundError:
        if missing_ok:
            return CryptoDataset()
        raise CryptoDatasetError(f"dataset non trovato: {target}") from None
    except OSError as exc:
        raise CryptoDatasetError(f"dataset non leggibile ({target}): {exc}") from exc
    return parse_json(raw)


def import_file(path: str | os.PathLike[str]) -> CryptoDataset:
    """Importa un file locale JSON o CSV (dal suffisso, poi dal contenuto)."""
    target = Path(path).expanduser()
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise CryptoDatasetError(f"file da importare non leggibile ({target}): {exc}") from exc
    return _parse_bytes(raw, hint=target.suffix.lower())


def _parse_bytes(raw: bytes, hint: str = "") -> CryptoDataset:
    if hint == ".csv":
        return parse_csv(raw)
    if hint in (".json", ""):
        stripped = raw.lstrip()
        if stripped.startswith((b"{", b"[")):
            return parse_json(raw)
        if hint == ".json":
            return parse_json(raw)
        return parse_csv(raw)
    raise CryptoDatasetError(
        f"formato non supportato: {hint!r} (atteso .json o .csv nello schema v1)"
    )


def export_file(
    dataset: CryptoDataset, path: str | os.PathLike[str]
) -> Path:
    """Esporta in JSON o CSV (dal suffisso), atomicamente, 0600."""
    target = Path(path).expanduser()
    suffix = target.suffix.lower()
    if suffix == ".json":
        content = export_json(dataset)
    elif suffix == ".csv":
        content = export_csv(dataset)
    else:
        raise CryptoDatasetError(
            f"formato di export non supportato: {suffix!r} (atteso .json o .csv)"
        )
    _atomic_write_0600(target, content.encode("utf-8"))
    return target


def update_from_file(
    source_file: str | os.PathLike[str],
    dataset_path: str | os.PathLike[str] | None = None,
    *,
    on_conflict: str = "keep_higher_confidence",
) -> MergeResult:
    """Aggiorna il dataset locale unendo un file locale validato.

    Il file sorgente viene validato per intero prima di toccare il
    dataset: se e' malformato, il dataset esistente resta intatto.
    """
    incoming = import_file(source_file)
    current = load_dataset(dataset_path)
    result = current.merge(incoming, on_conflict=on_conflict)
    save_dataset(result.dataset, dataset_path)
    return result


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        if urllib.parse.urlparse(newurl).scheme != "https":
            raise CryptoDatasetError(
                f"redirect non HTTPS rifiutato durante l'aggiornamento: {newurl!r}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _check_download_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise CryptoDatasetError("URL di aggiornamento obbligatorio")
    url = url.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise CryptoDatasetError(
            f"aggiornamento consentito solo da URL https esplicito: {url!r}"
        )
    if parsed.username or parsed.password:
        raise CryptoDatasetError("URL di aggiornamento con credenziali rifiutato")
    host = parsed.hostname.lower()
    if host in ("localhost",) or host.endswith(".local"):
        raise CryptoDatasetError(
            "aggiornamento da host locale rifiutato: usa update_from_file"
        )
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise CryptoDatasetError(
            "aggiornamento da IP privato/riservato rifiutato: usa update_from_file"
        )
    return url


def update_from_url(
    url: str,
    dataset_path: str | os.PathLike[str] | None = None,
    *,
    expected_sha256: str | None = None,
    on_conflict: str = "keep_higher_confidence",
    timeout: float = 30.0,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    opener: Callable[..., Any] | None = None,
) -> MergeResult:
    """Aggiorna da un URL HTTPS indicato ESPLICITAMENTE dal chiamante.

    Mai chiamato in automatico da questo modulo. Validazioni: solo
    HTTPS (anche nei redirect), niente credenziali nell'URL, niente
    host locali/IP privati letterali, limite di dimensione, hash
    SHA-256 opzionale verificato prima del parsing, contenuto
    validato per intero nello schema v1 prima del merge. Se qualcosa
    fallisce, il dataset esistente resta intatto.

    Il download usa il client HTTP pinnato del progetto: DNS validato
    pubblico e connessione a quell'IP a ogni redirect HTTPS. Resta
    consigliato ``expected_sha256`` per l'integrita' del contenuto.
    """
    checked_url = _check_download_url(url)
    if expected_sha256 is not None and not _SHA256_RE.match(expected_sha256.strip()):
        raise CryptoDatasetError("expected_sha256 deve essere 64 cifre esadecimali")
    if max_bytes <= 0:
        raise CryptoDatasetError("max_bytes deve essere positivo")

    request = urllib.request.Request(
        checked_url,
        headers={"User-Agent": "osintr-crypto-dataset/1", "Accept": "application/json, text/csv"},
        method="GET",
    )
    open_url = opener
    try:
        if open_url is None:
            from ..sources.http_client import download_https_pinned
            raw = download_https_pinned(checked_url, timeout=timeout, max_bytes=max_bytes, headers={"User-Agent": "osintr-crypto-dataset/1", "Accept": "application/json, text/csv"})
            response = None
        else:
            response = open_url(request, timeout=timeout)
        if response is not None:
          with response:
            final_url = getattr(response, "geturl", lambda: checked_url)()
            if urllib.parse.urlparse(final_url).scheme != "https":
                raise CryptoDatasetError(
                    f"risposta finale non HTTPS rifiutata: {final_url!r}"
                )
            raw = response.read(max_bytes + 1)
    except CryptoDatasetError:
        raise
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise CryptoDatasetError(
            f"download aggiornamento fallito ({checked_url}): {exc}"
        ) from exc
    if len(raw) > max_bytes:
        raise CryptoDatasetError(
            f"aggiornamento troppo grande: oltre {max_bytes} byte, rifiutato"
        )
    if expected_sha256 is not None:
        digest = hashlib.sha256(raw).hexdigest()
        if digest.lower() != expected_sha256.strip().lower():
            raise CryptoDatasetError(
                "hash SHA-256 dell'aggiornamento non corrispondente: "
                f"atteso {expected_sha256.strip().lower()}, ottenuto {digest}"
            )
    suffix = Path(urllib.parse.urlparse(checked_url).path).suffix.lower()
    incoming = _parse_bytes(raw, hint=suffix if suffix in (".json", ".csv") else "")
    current = load_dataset(dataset_path)
    result = current.merge(incoming, on_conflict=on_conflict)
    save_dataset(result.dataset, dataset_path)
    return result


__all__ = [
    "CATEGORIES",
    "CHAIN_ALIASES",
    "CSV_FIELDS",
    "MAX_DOWNLOAD_BYTES",
    "MAX_LABELS",
    "PUBLIC_SOURCES",
    "SCHEMA_VERSION",
    "SUPPORTED_SCHEMA_VERSIONS",
    "Conflict",
    "CryptoDataset",
    "CryptoDatasetError",
    "CryptoLabel",
    "MergeResult",
    "PublicSource",
    "default_dataset_path",
    "export_csv",
    "export_file",
    "export_json",
    "import_file",
    "import_legacy_labels",
    "load_dataset",
    "normalize_address",
    "normalize_chain",
    "parse_csv",
    "parse_json",
    "save_dataset",
    "update_from_file",
    "update_from_url",
    "validate_dataset",
    "validate_label",
]
