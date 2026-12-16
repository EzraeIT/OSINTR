"""Dataset locale, aggiornabile e validato di soggetti a rischio documentati.

Gestisce SOLO dati locali forniti esplicitamente dall'utente (file
locale, oppure URL HTTPS indicato esplicitamente in una chiamata a
:func:`update_from_url`). Non scarica nulla in automatico, non incorpora
liste di sanzioni e non inventa voci: ogni voce deve dichiarare fonte
(``source_id`` + ``source_url`` HTTPS), data di recupero
(``retrieved_at``) e confidenza.

Le fonti ufficiali note sono dichiarate in :data:`OFFICIAL_SOURCES`
come soli metadati (OFAC SDN e Consolidated, EU Financial Sanctions
Files, UK Sanctions List, UN Security Council Consolidated List):
servono a documentare da dove l'utente puo' scaricare manualmente i
dati. I formati ufficiali (XML/CSV) vanno convertiti dall'utente nello
schema qui sotto prima dell'import, perche' una conversione automatica
non verificata produrrebbe voci non controllate. Nota UK verificata
sulle pagine GOV.UK: dal 28 gennaio 2026 la OFSI Consolidated List e'
chiusa e la UK Sanctions List (FCDO) e' l'unica lista ufficiale UK.

Schema versionato (``schema_version: 1``), forma canonica JSON::

    {
      "schema_version": 1,
      "updated_at": "2026-12-14T00:00:00+00:00",
      "sources": [{"id": "ofac-sdn", "name": "...", "publisher": "...",
                   "url": "https://...", "retrieved_at": "2026-12-14",
                   "sha256": "<hash del file ufficiale scaricato>"}],
      "entries": [
        {"name": "Nome documentato", "aliases": ["Alias"],
         "entity_type": "organizzazione", "category": "sanzioni",
         "source_id": "ofac-sdn", "source_entry_id": "12345",
         "source_url": "https://...", "retrieved_at": "2026-12-14",
         "confidence": 0.95,
         "identifiers": [{"type": "lei", "value": "...", "country": "FR"}],
         "date_of_birth": "", "countries": ["FR"],
         "program": "regime/programma", "listing_date": "2026-01-01",
         "status": "attivo", "notes": ""}
      ]
    }

Matching prudente (:meth:`RiskDataset.match`): solo corrispondenza
esatta (ignorando maiuscole/spazi), normalizzata (accenti, punteggiatura,
forme giuridiche finali, ordine delle parole) o per identificativo
esatto. Nessun fuzzy/partial matching: un nome simile non e' una
corrispondenza. Piu' voci distinte con lo stesso nome normalizzato =
``possibile_omonimia``, mai una scelta silenziosa. Una corrispondenza
di nome, anche esatta, non attribuisce l'identita': servono elementi
di riscontro (identificativo, data di nascita, paese) e la verifica
sulla lista ufficiale aggiornata. L'assenza dal dataset locale non
prova l'assenza dalle liste ufficiali (copia vecchia o parziale).

Il file di default e' ``~/.osintr/risk_dataset.json`` (override:
variabile d'ambiente ``OSINTR_RISK_DATASET``), scritto in modo atomico
con permessi 0600. L'aggiornamento supporta ``mode="merge"`` (unisce,
mai rimuove: le cancellazioni dalle liste non si propagano) e
``mode="replace"`` (il file importato diventa il dataset: adatto alle
liste ufficiali complete, propaga le rimozioni).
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
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

SCHEMA_VERSION = 1
SUPPORTED_SCHEMA_VERSIONS = (1,)
_ENV_DATASET = "OSINTR_RISK_DATASET"

ENTITY_TYPES = ("persona", "organizzazione", "nave", "aeromobile", "altro")
CATEGORIES = (
    "sanzioni",
    "pep",
    "frode",
    "avviso_regolatore",
    "riciclaggio",
    "terrorismo",
    "altro",
)
ENTRY_STATUSES = ("attivo", "rimosso", "sconosciuto")

MAX_ENTRIES = 500_000
MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024
STALE_AFTER_DAYS = 30

CSV_FIELDS = (
    "name",
    "aliases",
    "entity_type",
    "category",
    "source_id",
    "source_entry_id",
    "source_url",
    "retrieved_at",
    "confidence",
    "identifiers",
    "date_of_birth",
    "countries",
    "program",
    "listing_date",
    "status",
    "notes",
)

_ENTRY_FIELDS = frozenset(CSV_FIELDS)
_SOURCE_FIELDS = frozenset(
    {"id", "name", "publisher", "url", "format", "note", "retrieved_at", "sha256"}
)
_FIELD_ALIASES = {
    "nome": "name",
    "alias": "aliases",
    "tipo": "entity_type",
    "categoria": "category",
    "fonte": "source_id",
    "url": "source_url",
    "source": "source_url",
    "data_recupero": "retrieved_at",
    "confidenza": "confidence",
    "programma": "program",
    "regime": "program",
    "stato": "status",
    "note": "notes",
}
_CONFIDENCE_WORDS = {
    "alta": 0.9,
    "high": 0.9,
    "media": 0.6,
    "medium": 0.6,
    "bassa": 0.3,
    "low": 0.3,
}
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")

#: Forme giuridiche finali rimosse solo nella forma normalizzata di
#: confronto (mai dal nome conservato). Elenco volutamente corto.
_LEGAL_SUFFIXES = frozenset(
    {
        "ltd", "limited", "llc", "inc", "corp", "company", "co", "plc",
        "gmbh", "ag", "sa", "sas", "sarl", "srl", "spa", "sl", "bv",
        "nv", "oy", "oyj", "ab", "as", "asa", "hf", "ehf", "kk", "gk",
        "pty", "sdn", "bhd", "ooo", "zao", "pao", "oao", "fz", "fzc",
        "fzco", "dmcc", "sp", "zoo", "asbl", "vzw", "kg", "kgaa", "ohg",
        "eg", "ev", "sc", "sca", "sci", "snc", "sapa", "aps", "ivs",
    }
)


class RiskDatasetError(ValueError):
    """Errore di validazione/IO del dataset, messaggio in italiano."""


@dataclass(frozen=True)
class OfficialSource:
    """Metadati di una fonte ufficiale nota. Mai scaricata in automatico."""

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


#: Fonti ufficiali dichiarate (soli metadati, verificate sulle pagine
#: degli editori il 2026-12-14). L'utente scarica e converte
#: manualmente, oppure passa un URL esplicito a :func:`update_from_url`
#: puntando a un file gia' nello schema v1.
OFFICIAL_SOURCES: tuple[OfficialSource, ...] = (
    OfficialSource(
        id="ofac-sdn",
        name="OFAC SDN List (Specially Designated Nationals and Blocked Persons)",
        publisher="U.S. Department of the Treasury, OFAC",
        url="https://sanctionslist.ofac.treas.gov/",
        format="XML/CSV ufficiale (Sanctions List Service), da convertire nello schema v1",
        note=(
            "Verificare sempre la lista ufficiale aggiornata: una copia "
            "locale vecchia non prova ne' esclude una sanzione attuale. "
            "Per gli indirizzi crypto esiste il dataset dedicato "
            "(crypto_dataset), non duplicare qui gli indirizzi."
        ),
    ),
    OfficialSource(
        id="ofac-consolidated",
        name="OFAC Consolidated Sanctions List (non-SDN)",
        publisher="U.S. Department of the Treasury, OFAC",
        url=(
            "https://home.treasury.gov/policy-issues/financial-sanctions/"
            "sanctions-list-service"
        ),
        format="XML/CSV ufficiale, da convertire nello schema v1",
        note="Liste sanzioni USA non-SDN, stesso avviso di aggiornamento.",
    ),
    OfficialSource(
        id="eu-fsf",
        name="EU Consolidated Financial Sanctions List (FSF/FSD)",
        publisher="Commissione Europea (DG FISMA)",
        url="https://www.sanctionsmap.eu/",
        format=(
            "XML/CSV ufficiale (Financial Sanctions Files via "
            "data.europa.eu), da convertire nello schema v1"
        ),
        note=(
            "Solo la Gazzetta ufficiale UE fa fede: il file consolidato "
            "puo' essere in ritardo rispetto agli atti pubblicati."
        ),
    ),
    OfficialSource(
        id="uk-sanctions-list",
        name="UK Sanctions List",
        publisher="Foreign, Commonwealth and Development Office (FCDO)",
        url="https://www.gov.uk/government/publications/the-uk-sanctions-list",
        format="CSV/XML/TXT/PDF ufficiale GOV.UK, da convertire nello schema v1",
        note=(
            "Dal 28 gennaio 2026 e' l'unica lista ufficiale UK: la "
            "OFSI Consolidated List of Asset Freeze Targets e' chiusa "
            "e non va piu' usata come fonte aggiornata."
        ),
    ),
    OfficialSource(
        id="un-sc-consolidated",
        name="UN Security Council Consolidated Sanctions List",
        publisher="Consiglio di Sicurezza delle Nazioni Unite",
        url=(
            "https://main.un.org/securitycouncil/en/content/"
            "un-sc-consolidated-list"
        ),
        format=(
            "XML ufficiale (scsanctions.un.org/resources/xml/en/"
            "consolidated.xml), da convertire nello schema v1"
        ),
        note=(
            "Include individui ed entita' di tutti i comitati sanzioni; "
            "rispettare le condizioni d'uso del sito ONU."
        ),
    ),
)

_OFFICIAL_BY_ID = {source.id: source for source in OFFICIAL_SOURCES}


def official_sources() -> list[dict[str, Any]]:
    """Catalogo delle fonti ufficiali dichiarate (nessuna rete)."""
    return [source.to_dict() for source in OFFICIAL_SOURCES]


# ---------------------------------------------------------------------------
# Normalizzazione nomi (confronto prudente, nessun fuzzy)
# ---------------------------------------------------------------------------


def normalize_name(value: str) -> str:
    """Forma normalizzata per il confronto: accenti/punteggiatura via.

    Rimuove anche le forme giuridiche finali note (Ltd, GmbH, S.r.l.
    diventa ``s r l`` e viene rimossa come sequenza) solo in coda e
    solo se resta almeno una parola significativa.
    """
    # Lettere che NFKD non scompone (polacco, nordico, tedesco...).
    transliterated = (value or "").translate(
        str.maketrans(
            {
                "ł": "l", "Ł": "L", "ø": "o", "Ø": "O", "đ": "d", "Đ": "D",
                "ß": "ss", "æ": "ae", "Æ": "AE", "œ": "oe", "Œ": "OE",
                "þ": "th", "Þ": "TH", "ð": "d", "Ð": "D", "ı": "i",
            }
        )
    )
    text = unicodedata.normalize("NFKD", transliterated)
    text = "".join(c for c in text if not unicodedata.combining(c))
    tokens = re.sub(r"[^a-z0-9]+", " ", text.lower()).split()
    # Sequenze da punteggiatura: "s.r.l." -> s r l; "sp. z o.o." -> sp z o o.
    joined_suffixes = {"srl", "spa", "snc", "sas", "sarl", "zoo", "bv", "nv"}
    while len(tokens) > 1:
        if tokens[-1] in _LEGAL_SUFFIXES:
            tokens.pop()
            continue
        merged = ""
        cut = None
        for size in (4, 3, 2):
            if len(tokens) > size and all(len(t) == 1 for t in tokens[-size:]):
                merged = "".join(tokens[-size:])
                if merged in joined_suffixes:
                    cut = size
                    break
        if cut:
            tokens = tokens[:-cut]
            continue
        break
    return " ".join(tokens)


def _exact_key(value: str) -> str:
    """Chiave esatta: solo maiuscole e spazi normalizzati."""
    return " ".join((value or "").split()).casefold()


def _token_key(value: str) -> str:
    """Chiave a insieme di parole (ordine libero), forma normalizzata."""
    return " ".join(sorted(normalize_name(value).split()))


def _normalize_identifier_value(value: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (value or "").upper())


# ---------------------------------------------------------------------------
# Validazione
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def default_dataset_path() -> Path:
    """Percorso del dataset locale (default ``~/.osintr/risk_dataset.json``)."""
    override = (os.environ.get(_ENV_DATASET) or "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".osintr" / "risk_dataset.json"


def _validate_https_url(value: Any, context: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RiskDatasetError(
            f"{context}: {field_name} obbligatoria "
            "(provenienza documentata, niente voci senza fonte)"
        )
    url = value.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise RiskDatasetError(
            f"{context}: {field_name} deve essere un URL https valido: "
            f"{value!r}"
        )
    if parsed.username or parsed.password:
        raise RiskDatasetError(
            f"{context}: {field_name} non puo' contenere credenziali"
        )
    if len(url) > 2048:
        raise RiskDatasetError(f"{context}: {field_name} troppo lunga")
    return url


def _validate_date(value: Any, context: str, field_name: str, *, required: bool) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise RiskDatasetError(
                f"{context}: {field_name} obbligatoria (data ISO, es. 2026-12-14)"
            )
        return ""
    if not isinstance(value, str):
        raise RiskDatasetError(f"{context}: {field_name} deve essere testo ISO")
    text = value.strip()
    try:
        if re.fullmatch(r"\d{4}", text):
            parsed = datetime(int(text), 1, 1, tzinfo=timezone.utc)
            if field_name == "date_of_birth":
                return text  # anno noto, giorno ignoto: non inventarlo
        elif re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            parsed = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
        else:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        raise RiskDatasetError(
            f"{context}: {field_name} non e' una data ISO valida: {value!r}"
        ) from None
    parsed = parsed.astimezone(timezone.utc)
    if parsed > datetime.now(timezone.utc) + timedelta(days=1):
        raise RiskDatasetError(f"{context}: {field_name} nel futuro: {value!r}")
    if field_name == "date_of_birth":
        return parsed.date().isoformat()
    return parsed.isoformat(timespec="seconds")


def _validate_confidence(value: Any, context: str) -> float:
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _CONFIDENCE_WORDS:
            return _CONFIDENCE_WORDS[word]
        try:
            value = float(word.replace(",", "."))
        except ValueError:
            raise RiskDatasetError(
                f"{context}: confidence non valida: {value!r} "
                "(numero 0-1 oppure alta/media/bassa)"
            ) from None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RiskDatasetError(f"{context}: confidence obbligatoria (numero 0-1)")
    confidence = float(value)
    if not 0.0 <= confidence <= 1.0:
        raise RiskDatasetError(
            f"{context}: confidence fuori intervallo 0-1: {value!r}"
        )
    return round(confidence, 4)


def _optional_text(value: Any, field_name: str, context: str, limit: int = 300) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise RiskDatasetError(f"{context}: {field_name} deve essere testo")
    text = value.strip()
    if len(text) > limit:
        raise RiskDatasetError(
            f"{context}: {field_name} troppo lungo (max {limit})"
        )
    return text


def _string_list(value: Any, field_name: str, context: str) -> tuple[str, ...]:
    if value is None or value == "":
        return ()
    if isinstance(value, str):
        items = [part.strip() for part in value.split("|")]
    elif isinstance(value, (list, tuple)):
        items = []
        for item in value:
            if not isinstance(item, str):
                raise RiskDatasetError(
                    f"{context}: {field_name} deve contenere solo testo"
                )
            items.append(item.strip())
    else:
        raise RiskDatasetError(
            f"{context}: {field_name} deve essere una lista di testi"
        )
    result: list[str] = []
    for item in items:
        if item and item not in result:
            if len(item) > 300:
                raise RiskDatasetError(
                    f"{context}: voce di {field_name} troppo lunga (max 300)"
                )
            result.append(item)
    if len(result) > 50:
        raise RiskDatasetError(f"{context}: {field_name} troppo lungo (max 50)")
    return tuple(result)


@dataclass(frozen=True)
class RiskIdentifier:
    type: str
    value: str
    country: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "value": self.value, "country": self.country}


def _validate_identifiers(value: Any, context: str) -> tuple[RiskIdentifier, ...]:
    if value is None or value == "":
        return ()
    raw_items: list[Any]
    if isinstance(value, str):
        # Forma CSV: tipo=valore[@CC] separati da |
        raw_items = []
        for part in value.split("|"):
            part = part.strip()
            if not part:
                continue
            if "=" not in part:
                raise RiskDatasetError(
                    f"{context}: identifiers CSV atteso tipo=valore[@CC]: "
                    f"{part!r}"
                )
            type_, rest = part.split("=", 1)
            country = ""
            if "@" in rest:
                rest, country = rest.rsplit("@", 1)
            raw_items.append(
                {"type": type_.strip(), "value": rest.strip(), "country": country.strip()}
            )
    elif isinstance(value, (list, tuple)):
        raw_items = list(value)
    else:
        raise RiskDatasetError(f"{context}: identifiers deve essere una lista")
    result: list[RiskIdentifier] = []
    for index, item in enumerate(raw_items):
        item_context = f"{context}.identifiers[{index}]"
        if not isinstance(item, Mapping):
            raise RiskDatasetError(f"{item_context}: atteso oggetto type/value")
        unknown = set(item) - {"type", "value", "country"}
        if unknown:
            raise RiskDatasetError(
                f"{item_context}: campi sconosciuti: "
                f"{', '.join(sorted(map(str, unknown)))}"
            )
        type_ = _optional_text(item.get("type"), "type", item_context, 64).lower()
        type_ = re.sub(r"[\s-]+", "_", type_)
        if not _SLUG_RE.match(type_):
            raise RiskDatasetError(
                f"{item_context}: type non valido: {item.get('type')!r} "
                "(slug, es. lei, passport, tax_id, registration_number)"
            )
        val = _optional_text(item.get("value"), "value", item_context, 128)
        if not val or any(ch.isspace() for ch in val):
            raise RiskDatasetError(
                f"{item_context}: value obbligatorio senza spazi"
            )
        country = _optional_text(
            item.get("country"), "country", item_context, 2
        ).upper()
        if country and not _COUNTRY_RE.match(country):
            raise RiskDatasetError(
                f"{item_context}: country deve essere ISO 3166-1 alpha-2"
            )
        identifier = RiskIdentifier(type=type_, value=val, country=country)
        if identifier not in result:
            result.append(identifier)
    if len(result) > 20:
        raise RiskDatasetError(f"{context}: identifiers troppo lungo (max 20)")
    return tuple(result)


@dataclass(frozen=True)
class RiskEntry:
    """Una voce documentata (soggetto in una lista/fonte dichiarata)."""

    name: str
    entity_type: str
    category: str
    source_id: str
    source_url: str
    retrieved_at: str
    confidence: float
    aliases: tuple[str, ...] = ()
    source_entry_id: str = ""
    identifiers: tuple[RiskIdentifier, ...] = ()
    date_of_birth: str = ""
    countries: tuple[str, ...] = ()
    program: str = ""
    listing_date: str = ""
    status: str = "sconosciuto"
    notes: str = ""

    @property
    def key(self) -> tuple[str, str]:
        """Chiave di deduplica: id nella fonte, o impronta prudente."""
        if self.source_entry_id:
            return (self.source_id, f"id:{self.source_entry_id}")
        fingerprint = "|".join(
            [
                normalize_name(self.name),
                self.entity_type,
                self.date_of_birth,
                ",".join(
                    sorted(
                        f"{i.type}={_normalize_identifier_value(i.value)}"
                        for i in self.identifiers
                    )
                ),
            ]
        )
        return (self.source_id, f"fp:{hashlib.sha256(fingerprint.encode()).hexdigest()[:24]}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "aliases": list(self.aliases),
            "entity_type": self.entity_type,
            "category": self.category,
            "source_id": self.source_id,
            "source_entry_id": self.source_entry_id,
            "source_url": self.source_url,
            "retrieved_at": self.retrieved_at,
            "confidence": self.confidence,
            "identifiers": [item.to_dict() for item in self.identifiers],
            "date_of_birth": self.date_of_birth,
            "countries": list(self.countries),
            "program": self.program,
            "listing_date": self.listing_date,
            "status": self.status,
            "notes": self.notes,
        }


def validate_entry(raw: Any, context: str = "voce") -> RiskEntry:
    """Valida e normalizza una singola voce (dict). Errori in italiano."""
    if not isinstance(raw, Mapping):
        raise RiskDatasetError(f"{context}: atteso oggetto con i campi voce")
    data: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            raise RiskDatasetError(f"{context}: chiave non testuale: {key!r}")
        canonical = _FIELD_ALIASES.get(key.strip().lower(), key.strip().lower())
        if canonical not in _ENTRY_FIELDS:
            raise RiskDatasetError(
                f"{context}: campo sconosciuto {key!r} "
                f"(ammessi: {', '.join(sorted(_ENTRY_FIELDS))})"
            )
        if canonical in data:
            raise RiskDatasetError(f"{context}: campo duplicato {canonical!r}")
        data[canonical] = value

    name = _optional_text(data.get("name"), "name", context)
    if len(name) < 2:
        raise RiskDatasetError(f"{context}: name obbligatorio (almeno 2 caratteri)")
    entity_type = _optional_text(
        data.get("entity_type"), "entity_type", context, 32
    ).lower()
    if entity_type not in ENTITY_TYPES:
        raise RiskDatasetError(
            f"{context}: entity_type deve essere uno di {', '.join(ENTITY_TYPES)}"
        )
    category = _optional_text(data.get("category"), "category", context, 32).lower()
    if category not in CATEGORIES:
        raise RiskDatasetError(
            f"{context}: category deve essere una di {', '.join(CATEGORIES)}"
        )
    source_id = _optional_text(data.get("source_id"), "source_id", context, 64).lower()
    if not _SLUG_RE.match(source_id):
        raise RiskDatasetError(
            f"{context}: source_id non valido: {data.get('source_id')!r} "
            "(slug, es. ofac-sdn; deve corrispondere a una fonte dichiarata)"
        )
    status = (
        _optional_text(data.get("status"), "status", context, 32).lower()
        or "sconosciuto"
    )
    if status not in ENTRY_STATUSES:
        raise RiskDatasetError(
            f"{context}: status deve essere uno di {', '.join(ENTRY_STATUSES)}"
        )
    countries = tuple(
        country.upper()
        for country in _string_list(data.get("countries"), "countries", context)
    )
    for country in countries:
        if not _COUNTRY_RE.match(country):
            raise RiskDatasetError(
                f"{context}: countries deve contenere codici ISO alpha-2: "
                f"{country!r}"
            )
    aliases = tuple(
        alias
        for alias in _string_list(data.get("aliases"), "aliases", context)
        if _exact_key(alias) != _exact_key(name)
    )
    return RiskEntry(
        name=name,
        aliases=aliases,
        entity_type=entity_type,
        category=category,
        source_id=source_id,
        source_entry_id=_optional_text(
            data.get("source_entry_id"), "source_entry_id", context, 128
        ),
        source_url=_validate_https_url(data.get("source_url"), context, "source_url"),
        retrieved_at=_validate_date(
            data.get("retrieved_at"), context, "retrieved_at", required=True
        ),
        confidence=_validate_confidence(data.get("confidence"), context),
        identifiers=_validate_identifiers(data.get("identifiers"), context),
        date_of_birth=_validate_date(
            data.get("date_of_birth"), context, "date_of_birth", required=False
        ),
        countries=countries,
        program=_optional_text(data.get("program"), "program", context),
        listing_date=_validate_date(
            data.get("listing_date"), context, "listing_date", required=False
        )[:10],
        status=status,
        notes=_optional_text(data.get("notes"), "notes", context, 500),
    )


@dataclass(frozen=True)
class RiskSource:
    """Fonte dichiarata nel dataset (provenienza del file importato)."""

    id: str
    name: str
    publisher: str
    url: str
    format: str = ""
    note: str = ""
    retrieved_at: str = ""
    sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "publisher": self.publisher,
            "url": self.url,
            "format": self.format,
            "note": self.note,
            "retrieved_at": self.retrieved_at,
            "sha256": self.sha256,
        }


def _validate_source(raw: Any, context: str) -> RiskSource:
    if not isinstance(raw, Mapping):
        raise RiskDatasetError(f"{context}: atteso oggetto fonte")
    if raw.get("auto_download"):
        raise RiskDatasetError(
            f"{context}: auto_download non ammesso: le fonti si "
            "scaricano solo su richiesta esplicita dell'utente"
        )
    unknown = set(raw) - _SOURCE_FIELDS - {"auto_download"}
    if unknown:
        raise RiskDatasetError(
            f"{context}: campi sconosciuti: {', '.join(sorted(map(str, unknown)))}"
        )
    source_id = _optional_text(raw.get("id"), "id", context, 64).lower()
    if not _SLUG_RE.match(source_id):
        raise RiskDatasetError(f"{context}: id fonte non valido: {raw.get('id')!r}")
    name = _optional_text(raw.get("name"), "name", context)
    publisher = _optional_text(raw.get("publisher"), "publisher", context)
    if not name or not publisher:
        raise RiskDatasetError(f"{context}: name e publisher obbligatori")
    sha256 = _optional_text(raw.get("sha256"), "sha256", context, 64).lower()
    if sha256 and not _SHA256_RE.match(sha256):
        raise RiskDatasetError(
            f"{context}: sha256 deve essere 64 cifre esadecimali"
        )
    return RiskSource(
        id=source_id,
        name=name,
        publisher=publisher,
        url=_validate_https_url(raw.get("url"), context, "url"),
        format=_optional_text(raw.get("format"), "format", context),
        note=_optional_text(raw.get("note"), "note", context, 500),
        retrieved_at=_validate_date(
            raw.get("retrieved_at"), context, "retrieved_at", required=False
        ),
        sha256=sha256,
    )


def _official_as_risk_source(source: OfficialSource) -> RiskSource:
    return RiskSource(
        id=source.id,
        name=source.name,
        publisher=source.publisher,
        url=source.url,
        format=source.format,
        note=source.note,
    )


# ---------------------------------------------------------------------------
# Matching prudente
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RiskMatch:
    entry: RiskEntry
    match_type: str  # identifier_exact|exact|alias_exact|normalized|alias_normalized
    matched_on: str
    corroboration: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    homonymy_warning: bool = True
    explanation_it: str = ""
    classification: str = "possible"
    points: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "voce": self.entry.to_dict(),
            "tipo_corrispondenza": self.match_type,
            "corrispondenza_su": self.matched_on,
            "elementi_di_riscontro": list(self.corroboration),
            "conflitti": list(self.conflicts),
            "avviso_omonimia": self.homonymy_warning,
            "spiegazione": self.explanation_it,
            "classificazione": self.classification,
            "punti": self.points,
            "identita_attribuita": False,
        }


@dataclass(frozen=True)
class MatchReport:
    query: str
    outcome: str  # nessuna_corrispondenza|corrispondenza_esatta|
    #               corrispondenza_normalizzata|corrispondenza_identificativo|
    #               possibile_omonimia
    matches: tuple[RiskMatch, ...] = ()
    dataset_entries: int = 0
    dataset_updated_at: str = ""
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "esito": self.outcome,
            "corrispondenze": [match.to_dict() for match in self.matches],
            "voci_nel_dataset": self.dataset_entries,
            "dataset_aggiornato_il": self.dataset_updated_at,
            "avvertenze": list(self.warnings),
        }

    def summary_it(self) -> str:
        labels = {
            "nessuna_corrispondenza": "nessuna corrispondenza nel dataset locale",
            "corrispondenza_esatta": "corrispondenza esatta di nome (identita' non attribuita)",
            "corrispondenza_normalizzata": "corrispondenza normalizzata di nome (omonimia possibile)",
            "corrispondenza_identificativo": "corrispondenza per identificativo esatto",
            "possibile_omonimia": "possibile omonimia: piu' voci con lo stesso nome",
        }
        return (
            f"{labels.get(self.outcome, self.outcome)}: "
            f"{len(self.matches)} voce/i su {self.dataset_entries} nel dataset"
        )


@dataclass(frozen=True)
class Conflict:
    existing: RiskEntry
    incoming: RiskEntry
    resolution: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.existing.source_id,
            "key": self.existing.key[1],
            "existing": self.existing.to_dict(),
            "incoming": self.incoming.to_dict(),
            "resolution": self.resolution,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class MergeResult:
    dataset: "RiskDataset"
    added: int = 0
    duplicates: int = 0
    removed: int = 0
    conflicts: tuple[Conflict, ...] = ()
    mode: str = "merge"
    source_url: str = ""
    sha256: str = ""
    size_bytes: int = 0

    def summary_it(self) -> str:
        return (
            f"modalita' {self.mode}: aggiunte {self.added}, duplicati "
            f"ignorati {self.duplicates}, rimosse {self.removed}, "
            f"conflitti {len(self.conflicts)}, totale {len(self.dataset.entries)}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "modalita": self.mode,
            "aggiunte": self.added,
            "duplicati": self.duplicates,
            "rimosse": self.removed,
            "conflitti": [conflict.to_dict() for conflict in self.conflicts],
            "totale": len(self.dataset.entries),
            "url_sorgente": self.source_url,
            "sha256_sorgente": self.sha256,
            "byte_sorgente": self.size_bytes,
        }


@dataclass(frozen=True)
class RiskDataset:
    """Dataset validato: voci uniche per (source_id, chiave voce)."""

    entries: tuple[RiskEntry, ...] = ()
    sources: tuple[RiskSource, ...] = ()
    schema_version: int = SCHEMA_VERSION
    updated_at: str = ""

    def __len__(self) -> int:
        return len(self.entries)

    def stats(self) -> dict[str, Any]:
        by_category: dict[str, int] = {}
        by_source: dict[str, int] = {}
        by_status: dict[str, int] = {}
        for entry in self.entries:
            by_category[entry.category] = by_category.get(entry.category, 0) + 1
            by_source[entry.source_id] = by_source.get(entry.source_id, 0) + 1
            by_status[entry.status] = by_status.get(entry.status, 0) + 1
        return {
            "schema_version": self.schema_version,
            "total": len(self.entries),
            "by_category": dict(sorted(by_category.items())),
            "by_source": dict(sorted(by_source.items())),
            "by_status": dict(sorted(by_status.items())),
            "sources": [source.to_dict() for source in self.sources],
            "updated_at": self.updated_at,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "updated_at": self.updated_at or _now_iso(),
            "sources": [source.to_dict() for source in self.sources],
            "entries": [
                entry.to_dict()
                for entry in sorted(
                    self.entries,
                    key=lambda e: (e.source_id, normalize_name(e.name), e.key[1]),
                )
            ],
        }

    def list_entries(
        self,
        *,
        category: str | None = None,
        source_id: str | None = None,
        status: str | None = None,
        query: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Elenco filtrato per la CLI (query = sottostringa normalizzata)."""
        wanted_query = normalize_name(query) if query else ""
        output: list[dict[str, Any]] = []
        for entry in self.entries:
            if category and entry.category != category.strip().lower():
                continue
            if source_id and entry.source_id != source_id.strip().lower():
                continue
            if status and entry.status != status.strip().lower():
                continue
            if wanted_query and wanted_query not in normalize_name(
                " ".join([entry.name, *entry.aliases])
            ):
                continue
            output.append(entry.to_dict())
            if len(output) >= max(1, int(limit)):
                break
        return output

    def match(
        self,
        name: str,
        *,
        identifiers: Iterable[RiskIdentifier | Mapping[str, Any]] | None = None,
        date_of_birth: str | None = None,
        country: str | None = None,
        entity_type: str | None = None,
        include_removed: bool = False,
        now: datetime | None = None,
    ) -> MatchReport:
        """Confronto prudente: esatto/normalizzato/identificativo, mai fuzzy."""
        query = " ".join((name or "").split())
        warnings: list[str] = [
            "una corrispondenza di nome non attribuisce l'identita': "
            "verificare identificativi e lista ufficiale aggiornata",
            "l'assenza dal dataset locale non prova l'assenza dalle "
            "liste ufficiali (copia parziale o non aggiornata)",
        ]
        if not self.entries:
            warnings.append(
                "dataset locale vuoto: nessuna verifica possibile, "
                "importare prima una fonte dichiarata"
            )
        current = now or datetime.now(timezone.utc)
        if self.updated_at:
            try:
                updated = datetime.fromisoformat(
                    self.updated_at.replace("Z", "+00:00")
                )
                if updated.tzinfo is None:
                    updated = updated.replace(tzinfo=timezone.utc)
                age_days = (current - updated).days
                if age_days > STALE_AFTER_DAYS:
                    warnings.append(
                        f"dataset aggiornato {age_days} giorni fa "
                        f"({self.updated_at}): possibile copia vecchia, "
                        "aggiornare dalla fonte ufficiale"
                    )
            except ValueError:
                warnings.append("data di aggiornamento del dataset non leggibile")

        wanted_identifiers: list[RiskIdentifier] = []
        for item in identifiers or ():
            if isinstance(item, RiskIdentifier):
                wanted_identifiers.append(item)
            elif isinstance(item, Mapping):
                wanted_identifiers.extend(
                    _validate_identifiers([item], "match.identifiers")
                )
            else:
                raise RiskDatasetError(
                    "match: identifiers attesi RiskIdentifier o dict type/value"
                )
        wanted_dob = ""
        if date_of_birth:
            wanted_dob = _validate_date(
                date_of_birth, "match", "date_of_birth", required=False
            )
        wanted_country = (country or "").strip().upper()
        if wanted_country and not _COUNTRY_RE.match(wanted_country):
            raise RiskDatasetError("match: country deve essere ISO alpha-2")
        wanted_type = (entity_type or "").strip().lower()
        if wanted_type and wanted_type not in ENTITY_TYPES:
            raise RiskDatasetError(
                f"match: entity_type deve essere uno di {', '.join(ENTITY_TYPES)}"
            )

        exact = _exact_key(query)
        normalized = normalize_name(query)
        token = _token_key(query)
        matches: list[RiskMatch] = []
        for entry in self.entries:
            if entry.status == "rimosso" and not include_removed:
                continue
            match_type = ""
            matched_on = ""
            # 1) identificativo esatto (tipo coerente se dichiarato)
            for wanted in wanted_identifiers:
                for owned in entry.identifiers:
                    if (
                        wanted.type == owned.type
                        and _normalize_identifier_value(wanted.value)
                        == _normalize_identifier_value(owned.value)
                        and (
                            not wanted.country
                            or not owned.country
                            or wanted.country == owned.country
                        )
                    ):
                        match_type = "identifier_exact"
                        matched_on = f"{owned.type}={owned.value}"
                        break
                if match_type:
                    break
            # 2) nome esatto / alias esatto
            if not match_type and query:
                if exact == _exact_key(entry.name):
                    match_type, matched_on = "exact", entry.name
                else:
                    for alias in entry.aliases:
                        if exact == _exact_key(alias):
                            match_type, matched_on = "alias_exact", alias
                            break
            # 3) nome normalizzato / alias normalizzato (anche ordine parole)
            if not match_type and normalized:
                if normalized == normalize_name(entry.name) or (
                    token and token == _token_key(entry.name)
                ):
                    match_type, matched_on = "normalized", entry.name
                else:
                    for alias in entry.aliases:
                        if normalized == normalize_name(alias) or (
                            token and token == _token_key(alias)
                        ):
                            match_type, matched_on = "alias_normalized", alias
                            break
            if not match_type:
                continue

            corroboration: list[str] = []
            conflicts: list[str] = []
            if match_type == "identifier_exact":
                corroboration.append(f"identificativo esatto {matched_on}")
                if query and normalize_name(query) != normalize_name(entry.name):
                    conflicts.append(
                        "nome cercato diverso dal nome in lista: "
                        "controllare trascrizione dell'identificativo"
                    )
            if wanted_dob and entry.date_of_birth:
                if wanted_dob == entry.date_of_birth or (
                    len(wanted_dob) == 4
                    and entry.date_of_birth.startswith(wanted_dob)
                ) or (
                    len(entry.date_of_birth) == 4
                    and wanted_dob.startswith(entry.date_of_birth)
                ):
                    corroboration.append("data di nascita coerente")
                else:
                    conflicts.append(
                        "data di nascita diversa da quella in lista: "
                        "probabile omonimo"
                    )
            if wanted_country and entry.countries:
                if wanted_country in entry.countries:
                    corroboration.append(f"paese coerente ({wanted_country})")
                else:
                    conflicts.append(
                        "paese diverso da quelli in lista "
                        f"({', '.join(entry.countries)})"
                    )
            if wanted_type and wanted_type != entry.entity_type:
                conflicts.append(
                    f"tipo entita' diverso (cercato {wanted_type}, "
                    f"in lista {entry.entity_type})"
                )
            if entry.status == "rimosso":
                conflicts.append(
                    "voce marcata rimossa nella fonte importata: "
                    "verificare la lista ufficiale attuale"
                )
            explanations = {
                "identifier_exact": (
                    "identificativo uguale a quello in lista: riscontro "
                    "forte, ma verificare comunque sulla fonte ufficiale"
                ),
                "exact": (
                    "nome identico a quello in lista: possibile omonimia "
                    "finche' manca un riscontro (identificativo/data/paese)"
                ),
                "alias_exact": (
                    "alias identico a un alias in lista: possibile "
                    "omonimia senza riscontri aggiuntivi"
                ),
                "normalized": (
                    "nome uguale dopo normalizzazione (accenti, "
                    "punteggiatura, forma giuridica, ordine parole): "
                    "omonimia possibile"
                ),
                "alias_normalized": (
                    "alias uguale dopo normalizzazione: omonimia possibile"
                ),
            }
            from .watchlist import assess_watchlist_candidate

            assessment = assess_watchlist_candidate(
                query,
                {
                    "name": entry.name,
                    "aliases": list(entry.aliases),
                    "category": entry.category,
                    "type": entry.entity_type,
                    "countries": list(entry.countries),
                    "date_of_birth": entry.date_of_birth,
                    "identifiers": [
                        {"type": item.type, "value": item.value,
                         "country": item.country}
                        for item in entry.identifiers
                    ],
                },
                country=wanted_country or None,
                entity_type=wanted_type or None,
                date_of_birth=wanted_dob or None,
                identifiers=[
                    {"type": item.type, "value": item.value,
                     "country": item.country}
                    for item in wanted_identifiers
                ],
            )
            matches.append(
                RiskMatch(
                    entry=entry,
                    match_type=match_type,
                    matched_on=matched_on,
                    corroboration=tuple(corroboration),
                    conflicts=tuple(conflicts),
                    homonymy_warning=match_type != "identifier_exact"
                    or bool(conflicts),
                    explanation_it=explanations[match_type],
                    classification=assessment["classification"],
                    points=assessment["points"],
                )
            )

        # Ordine stabile: identificativo, esatto, alias esatto, normalizzato.
        order = {
            "identifier_exact": 0,
            "exact": 1,
            "alias_exact": 2,
            "normalized": 3,
            "alias_normalized": 4,
        }
        matches.sort(
            key=lambda m: (order[m.match_type], m.entry.source_id, m.entry.name)
        )
        distinct = {match.entry.key for match in matches}
        if not matches:
            outcome = "nessuna_corrispondenza"
        elif len(distinct) > 1 and not any(
            m.match_type == "identifier_exact" and not m.conflicts
            for m in matches
        ):
            outcome = "possibile_omonimia"
            warnings.append(
                f"{len(distinct)} voci distinte corrispondono: non "
                "sceglierne una senza riscontri (identificativo, data "
                "di nascita, paese)"
            )
        elif any(m.match_type == "identifier_exact" for m in matches):
            outcome = "corrispondenza_identificativo"
        elif any(m.match_type in ("exact", "alias_exact") for m in matches):
            outcome = "corrispondenza_esatta"
        else:
            outcome = "corrispondenza_normalizzata"
        return MatchReport(
            query=query,
            outcome=outcome,
            matches=tuple(matches),
            dataset_entries=len(self.entries),
            dataset_updated_at=self.updated_at,
            warnings=tuple(warnings),
        )

    def merge(
        self,
        incoming: "RiskDataset | Iterable[RiskEntry]",
        on_conflict: str = "keep_higher_confidence",
    ) -> MergeResult:
        """Unisce voci con dedupe e conflitti sempre riportati (mai rimuove)."""
        strategies = (
            "keep_existing",
            "keep_incoming",
            "keep_newer",
            "keep_higher_confidence",
            "error",
        )
        if on_conflict not in strategies:
            raise RiskDatasetError(
                f"strategia conflitti non valida: {on_conflict!r} "
                f"(ammesse: {', '.join(strategies)})"
            )
        if isinstance(incoming, RiskDataset):
            incoming_entries: Sequence[RiskEntry] = incoming.entries
            incoming_sources = incoming.sources
        else:
            incoming_entries = tuple(incoming)
            incoming_sources = ()

        merged: dict[tuple[str, str], RiskEntry] = {
            entry.key: entry for entry in self.entries
        }
        added = duplicates = 0
        conflicts: list[Conflict] = []
        for entry in incoming_entries:
            if not isinstance(entry, RiskEntry):
                raise RiskDatasetError(
                    "merge: attese RiskEntry gia' validate "
                    "(usa validate_entry/validate_dataset per i dict)"
                )
            current = merged.get(entry.key)
            if current is None:
                merged[entry.key] = entry
                added += 1
                continue
            if current == entry:
                duplicates += 1
                continue
            if on_conflict == "error":
                raise RiskDatasetError(
                    f"conflitto per {entry.source_id}:{entry.name}: "
                    f"esistente confidence={current.confidence}, "
                    f"nuova confidence={entry.confidence}"
                )
            keep_incoming, reason = _resolve_conflict(current, entry, on_conflict)
            if keep_incoming:
                merged[entry.key] = entry
            conflicts.append(
                Conflict(
                    existing=current,
                    incoming=entry,
                    resolution="kept_incoming" if keep_incoming else "kept_existing",
                    reason=reason,
                )
            )
        sources: dict[str, RiskSource] = {s.id: s for s in self.sources}
        for source in incoming_sources:
            existing_source = sources.get(source.id)
            if (
                existing_source is not None
                and (existing_source.sha256 or existing_source.retrieved_at)
                and not (source.sha256 or source.retrieved_at)
            ):
                # Non perdere provenienza ricca (hash/data del file
                # ufficiale) per una dichiarazione automatica dal catalogo.
                continue
            sources[source.id] = source
        dataset = RiskDataset(
            entries=tuple(
                sorted(
                    merged.values(),
                    key=lambda e: (e.source_id, normalize_name(e.name), e.key[1]),
                )
            ),
            sources=tuple(sources[sid] for sid in sorted(sources)),
            schema_version=SCHEMA_VERSION,
            updated_at=_now_iso(),
        )
        return MergeResult(
            dataset=dataset,
            added=added,
            duplicates=duplicates,
            conflicts=tuple(conflicts),
            mode="merge",
        )


def _resolve_conflict(
    existing: RiskEntry, incoming: RiskEntry, strategy: str
) -> tuple[bool, str]:
    if strategy == "keep_existing":
        return False, "strategia keep_existing"
    if strategy == "keep_incoming":
        return True, "strategia keep_incoming"
    if strategy == "keep_newer":
        if incoming.retrieved_at != existing.retrieved_at:
            return incoming.retrieved_at > existing.retrieved_at, (
                "retrieved_at piu' recente"
            )
        return incoming.confidence > existing.confidence, (
            "stessa data: confidenza piu' alta"
        )
    if incoming.confidence != existing.confidence:
        return incoming.confidence > existing.confidence, "confidenza piu' alta"
    return incoming.retrieved_at > existing.retrieved_at, (
        "stessa confidenza: retrieved_at piu' recente"
    )


# ---------------------------------------------------------------------------
# Validazione dataset / parsing / export
# ---------------------------------------------------------------------------


def validate_dataset(payload: Any) -> RiskDataset:
    """Valida un payload JSON decodificato (envelope v1 o lista di voci).

    Ogni ``source_id`` usato deve essere dichiarato in ``sources``
    oppure essere una fonte ufficiale nota (metadati riempiti dal
    catalogo). Duplicati identici deduplicati; duplicati in conflitto
    sono un errore (usa :meth:`RiskDataset.merge` per gestirli).
    """
    declared: dict[str, RiskSource] = {}
    updated_at = ""
    if isinstance(payload, Mapping):
        version = payload.get("schema_version", SCHEMA_VERSION)
        if version not in SUPPORTED_SCHEMA_VERSIONS:
            raise RiskDatasetError(
                f"schema_version non supportata: {version!r} "
                f"(supportate: {SUPPORTED_SCHEMA_VERSIONS})"
            )
        unknown = set(payload) - {
            "schema_version",
            "entries",
            "sources",
            "updated_at",
        }
        if unknown:
            raise RiskDatasetError(
                f"dataset: campi sconosciuti: {', '.join(sorted(map(str, unknown)))}"
            )
        raw_entries = payload.get("entries")
        raw_sources = payload.get("sources") or []
        if not isinstance(raw_sources, list):
            raise RiskDatasetError("dataset: sources deve essere una lista")
        for index, raw_source in enumerate(raw_sources):
            source = _validate_source(raw_source, f"sources[{index}]")
            if source.id in declared and declared[source.id] != source:
                raise RiskDatasetError(
                    f"sources[{index}]: fonte {source.id!r} dichiarata "
                    "due volte con dati diversi"
                )
            declared[source.id] = source
        updated_at = _optional_text(
            payload.get("updated_at"), "updated_at", "dataset", 64
        )
        if updated_at:
            updated_at = _validate_date(
                updated_at, "dataset", "updated_at", required=False
            )
    elif isinstance(payload, list):
        raw_entries = payload
    else:
        raise RiskDatasetError(
            "dataset non valido: atteso oggetto {schema_version, entries} "
            "oppure lista di voci"
        )
    if not isinstance(raw_entries, list):
        raise RiskDatasetError("dataset: entries deve essere una lista")
    if len(raw_entries) > MAX_ENTRIES:
        raise RiskDatasetError(
            f"dataset troppo grande: {len(raw_entries)} voci (max {MAX_ENTRIES})"
        )

    entries: dict[tuple[str, str], RiskEntry] = {}
    used_sources: dict[str, RiskSource] = {}
    for index, raw in enumerate(raw_entries):
        entry = validate_entry(raw, f"entries[{index}]")
        if entry.source_id in declared:
            used_sources[entry.source_id] = declared[entry.source_id]
        elif entry.source_id in _OFFICIAL_BY_ID:
            used_sources[entry.source_id] = _official_as_risk_source(
                _OFFICIAL_BY_ID[entry.source_id]
            )
        else:
            raise RiskDatasetError(
                f"entries[{index}]: source_id {entry.source_id!r} non "
                "dichiarato in sources e non e' una fonte ufficiale "
                f"nota ({', '.join(sorted(_OFFICIAL_BY_ID))}): "
                "dichiarare la fonte con editore e URL"
            )
        current = entries.get(entry.key)
        if current is None:
            entries[entry.key] = entry
        elif current != entry:
            raise RiskDatasetError(
                f"entries[{index}]: duplicato in conflitto per "
                f"{entry.source_id}:{entry.name} (stessa chiave, dati "
                "diversi: risolvi prima dell'import)"
            )
    # Fonti dichiarate ma non usate: conservarle (provenienza del file).
    for source_id, source in declared.items():
        used_sources.setdefault(source_id, source)
    return RiskDataset(
        entries=tuple(
            sorted(
                entries.values(),
                key=lambda e: (e.source_id, normalize_name(e.name), e.key[1]),
            )
        ),
        sources=tuple(used_sources[sid] for sid in sorted(used_sources)),
        schema_version=SCHEMA_VERSION,
        updated_at=updated_at,
    )


def parse_json(text: str | bytes) -> RiskDataset:
    """Decodifica e valida un dataset JSON (testo o bytes UTF-8)."""
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise RiskDatasetError("dataset JSON non e' UTF-8 valido") from None
    try:
        payload = json.loads(text)
    except ValueError:
        raise RiskDatasetError("dataset JSON non leggibile") from None
    return validate_dataset(payload)


def parse_csv(text: str | bytes) -> RiskDataset:
    """Decodifica e valida un dataset CSV con intestazione.

    Colonne obbligatorie: name, entity_type, category, source_id,
    source_url, retrieved_at, confidence. ``aliases``/``countries``
    separati da ``|``; ``identifiers`` come ``tipo=valore[@CC]``
    separati da ``|``. Le fonti non ufficiali vanno dichiarate in JSON:
    da CSV sono ammessi solo ``source_id`` ufficiali noti.
    """
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise RiskDatasetError("dataset CSV non e' UTF-8 valido") from None
    reader = csv.DictReader(io.StringIO(text))
    try:
        fieldnames = reader.fieldnames
        rows = list(reader)
    except csv.Error as exc:
        raise RiskDatasetError(f"dataset CSV non leggibile: {exc}") from None
    if not fieldnames:
        raise RiskDatasetError("dataset CSV vuoto: intestazione mancante")
    headers = [name.strip().lower() for name in fieldnames if name]
    canonical = [_FIELD_ALIASES.get(name, name) for name in headers]
    unknown = [name for name in canonical if name not in _ENTRY_FIELDS]
    if unknown:
        raise RiskDatasetError(
            f"dataset CSV: colonne sconosciute: {', '.join(unknown)}"
        )
    required = {
        "name",
        "entity_type",
        "category",
        "source_id",
        "source_url",
        "retrieved_at",
        "confidence",
    }
    missing = required - set(canonical)
    if missing:
        raise RiskDatasetError(
            "dataset CSV: colonne obbligatorie mancanti: "
            f"{', '.join(sorted(missing))}"
        )
    raw_entries: list[tuple[int, dict[str, Any]]] = []
    for row_number, row in enumerate(rows, start=2):
        if row is None or all(
            value is None or not str(value).strip() for value in row.values()
        ):
            continue
        item: dict[str, Any] = {}
        for original, canon in zip(fieldnames, canonical):
            value = row.get(original)
            item[canon] = value.strip() if isinstance(value, str) else value
        raw_entries.append((row_number, item))
        if len(raw_entries) > MAX_ENTRIES:
            raise RiskDatasetError(
                f"dataset CSV troppo grande (max {MAX_ENTRIES})"
            )
    entries = []
    for row_number, item in raw_entries:
        if item.get("confidence") in ("", None):
            raise RiskDatasetError(
                f"riga CSV {row_number}: confidence obbligatoria"
            )
        entries.append(validate_entry(item, f"riga CSV {row_number}"))
    return validate_dataset(
        {
            "schema_version": SCHEMA_VERSION,
            "entries": [entry.to_dict() for entry in entries],
        }
    )


def export_json(dataset: RiskDataset) -> str:
    return json.dumps(dataset.to_dict(), indent=2, ensure_ascii=False) + "\n"


def export_csv(dataset: RiskDataset) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(CSV_FIELDS), lineterminator="\n")
    writer.writeheader()
    for entry in sorted(
        dataset.entries, key=lambda e: (e.source_id, normalize_name(e.name))
    ):
        row = entry.to_dict()
        row["aliases"] = "|".join(entry.aliases)
        row["countries"] = "|".join(entry.countries)
        row["identifiers"] = "|".join(
            f"{item.type}={item.value}" + (f"@{item.country}" if item.country else "")
            for item in entry.identifiers
        )
        writer.writerow(row)
    return buffer.getvalue()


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
    dataset: RiskDataset, path: str | os.PathLike[str] | None = None
) -> Path:
    """Salva il dataset in JSON, atomicamente, con permessi 0600."""
    target = Path(path).expanduser() if path is not None else default_dataset_path()
    stamped = replace(dataset, updated_at=_now_iso())
    _atomic_write_0600(target, export_json(stamped).encode("utf-8"))
    return target


def load_dataset(
    path: str | os.PathLike[str] | None = None, *, missing_ok: bool = True
) -> RiskDataset:
    """Carica e valida il dataset locale. Assente: vuoto (o errore)."""
    target = Path(path).expanduser() if path is not None else default_dataset_path()
    try:
        raw = target.read_bytes()
    except FileNotFoundError:
        if missing_ok:
            return RiskDataset()
        raise RiskDatasetError(f"dataset non trovato: {target}") from None
    except OSError as exc:
        raise RiskDatasetError(f"dataset non leggibile ({target}): {exc}") from exc
    return parse_json(raw)


def _parse_bytes(raw: bytes, hint: str = "") -> RiskDataset:
    if hint == ".csv":
        return parse_csv(raw)
    if hint in (".json", ""):
        stripped = raw.lstrip()
        if stripped.startswith((b"{", b"[")):
            return parse_json(raw)
        if hint == ".json":
            return parse_json(raw)
        return parse_csv(raw)
    raise RiskDatasetError(
        f"formato non supportato: {hint!r} (atteso .json o .csv nello schema v1)"
    )


def import_file(path: str | os.PathLike[str]) -> RiskDataset:
    """Importa un file locale JSON o CSV (dal suffisso, poi dal contenuto)."""
    target = Path(path).expanduser()
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise RiskDatasetError(
            f"file da importare non leggibile ({target}): {exc}"
        ) from exc
    return _parse_bytes(raw, hint=target.suffix.lower())


def export_file(dataset: RiskDataset, path: str | os.PathLike[str]) -> Path:
    """Esporta in JSON o CSV (dal suffisso), atomicamente, 0600."""
    target = Path(path).expanduser()
    suffix = target.suffix.lower()
    if suffix == ".json":
        content = export_json(dataset)
    elif suffix == ".csv":
        content = export_csv(dataset)
    else:
        raise RiskDatasetError(
            f"formato di export non supportato: {suffix!r} (atteso .json o .csv)"
        )
    _atomic_write_0600(target, content.encode("utf-8"))
    return target


def _apply_update(
    current: RiskDataset,
    incoming: RiskDataset,
    *,
    mode: str,
    on_conflict: str,
    source_url: str,
    sha256: str,
    size_bytes: int,
) -> MergeResult:
    if mode not in ("merge", "replace"):
        raise RiskDatasetError(
            f"modalita' aggiornamento non valida: {mode!r} "
            "(ammesse: merge, replace)"
        )
    if mode == "replace":
        incoming_keys = {entry.key for entry in incoming.entries}
        current_keys = {entry.key for entry in current.entries}
        removed = sum(1 for entry in current.entries if entry.key not in incoming_keys)
        added = sum(1 for entry in incoming.entries if entry.key not in current_keys)
        result = MergeResult(
            dataset=replace(incoming, updated_at=_now_iso()),
            added=added,
            duplicates=0,
            removed=removed,
            conflicts=(),
            mode="replace",
            source_url=source_url,
            sha256=sha256,
            size_bytes=size_bytes,
        )
        return result
    merged = current.merge(incoming, on_conflict=on_conflict)
    return replace(
        merged, source_url=source_url, sha256=sha256, size_bytes=size_bytes
    )


def update_from_file(
    source_file: str | os.PathLike[str],
    dataset_path: str | os.PathLike[str] | None = None,
    *,
    mode: str = "merge",
    on_conflict: str = "keep_higher_confidence",
) -> MergeResult:
    """Aggiorna il dataset locale da un file locale validato per intero.

    Se il file e' malformato, il dataset esistente resta intatto.
    ``mode="replace"`` propaga anche le rimozioni (liste complete).
    """
    target = Path(source_file).expanduser()
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise RiskDatasetError(
            f"file da importare non leggibile ({target}): {exc}"
        ) from exc
    incoming = _parse_bytes(raw, hint=target.suffix.lower())
    current = load_dataset(dataset_path)
    result = _apply_update(
        current,
        incoming,
        mode=mode,
        on_conflict=on_conflict,
        source_url=f"file://{target}",
        sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw),
    )
    save_dataset(result.dataset, dataset_path)
    return result


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        if urllib.parse.urlparse(newurl).scheme != "https":
            raise RiskDatasetError(
                "redirect non HTTPS rifiutato durante l'aggiornamento: "
                f"{newurl!r}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _check_download_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise RiskDatasetError("URL di aggiornamento obbligatorio")
    url = url.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise RiskDatasetError(
            f"aggiornamento consentito solo da URL https esplicito: {url!r}"
        )
    if parsed.username or parsed.password:
        raise RiskDatasetError("URL di aggiornamento con credenziali rifiutato")
    host = parsed.hostname.lower()
    if host in ("localhost",) or host.endswith(".local"):
        raise RiskDatasetError(
            "aggiornamento da host locale rifiutato: usa update_from_file"
        )
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise RiskDatasetError(
            "aggiornamento da IP privato/riservato rifiutato: "
            "usa update_from_file"
        )
    return url


def update_from_url(
    url: str,
    dataset_path: str | os.PathLike[str] | None = None,
    *,
    expected_sha256: str | None = None,
    mode: str = "merge",
    on_conflict: str = "keep_higher_confidence",
    timeout: float = 30.0,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    opener: Callable[..., Any] | None = None,
) -> MergeResult:
    """Aggiorna da un URL HTTPS indicato ESPLICITAMENTE dal chiamante.

    Mai chiamato in automatico da questo modulo e mai puntato alle
    fonti ufficiali dichiarate (i loro formati vanno convertiti prima
    nello schema v1). Validazioni: solo HTTPS anche nei redirect,
    niente credenziali nell'URL, niente host locali/IP privati
    letterali, limite di dimensione, hash SHA-256 opzionale verificato
    prima del parsing, contenuto validato per intero prima di toccare
    il dataset esistente. L'hash effettivo torna nel risultato.

    Il download usa il client HTTP pinnato del progetto: DNS validato
    pubblico e connessione a quell'IP a ogni redirect HTTPS. Resta
    consigliato ``expected_sha256`` per l'integrita' del contenuto.
    """
    checked_url = _check_download_url(url)
    if expected_sha256 is not None and not _SHA256_RE.match(
        expected_sha256.strip()
    ):
        raise RiskDatasetError("expected_sha256 deve essere 64 cifre esadecimali")
    if max_bytes <= 0:
        raise RiskDatasetError("max_bytes deve essere positivo")
    if mode not in ("merge", "replace"):
        raise RiskDatasetError(
            f"modalita' aggiornamento non valida: {mode!r} "
            "(ammesse: merge, replace)"
        )

    request = urllib.request.Request(
        checked_url,
        headers={
            "User-Agent": "osintr-risk-dataset/1",
            "Accept": "application/json, text/csv",
        },
        method="GET",
    )
    open_url = opener
    try:
        if open_url is None:
            from ..sources.http_client import download_https_pinned
            raw = download_https_pinned(checked_url, timeout=timeout, max_bytes=max_bytes, headers={"User-Agent": "osintr-risk-dataset/1", "Accept": "application/json, text/csv"})
            response = None
        else:
            response = open_url(request, timeout=timeout)
        if response is not None:
          with response:
            final_url = getattr(response, "geturl", lambda: checked_url)()
            if urllib.parse.urlparse(final_url).scheme != "https":
                raise RiskDatasetError(
                    f"risposta finale non HTTPS rifiutata: {final_url!r}"
                )
            raw = response.read(max_bytes + 1)
    except RiskDatasetError:
        raise
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise RiskDatasetError(
            f"download aggiornamento fallito ({checked_url}): {exc}"
        ) from exc
    if len(raw) > max_bytes:
        raise RiskDatasetError(
            f"aggiornamento troppo grande: oltre {max_bytes} byte, rifiutato"
        )
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256.strip().lower():
        raise RiskDatasetError(
            "hash SHA-256 dell'aggiornamento non corrispondente: "
            f"atteso {expected_sha256.strip().lower()}, ottenuto {digest}"
        )
    suffix = Path(urllib.parse.urlparse(checked_url).path).suffix.lower()
    incoming = _parse_bytes(raw, hint=suffix if suffix in (".json", ".csv") else "")
    current = load_dataset(dataset_path)
    result = _apply_update(
        current,
        incoming,
        mode=mode,
        on_conflict=on_conflict,
        source_url=checked_url,
        sha256=digest,
        size_bytes=len(raw),
    )
    save_dataset(result.dataset, dataset_path)
    return result


def check_name(
    name: str,
    dataset_path: str | os.PathLike[str] | None = None,
    **match_kwargs: Any,
) -> MatchReport:
    """Funzione pulita per la CLI: carica il dataset locale e confronta."""
    return load_dataset(dataset_path).match(name, **match_kwargs)


__all__ = [
    "CATEGORIES",
    "CSV_FIELDS",
    "ENTITY_TYPES",
    "ENTRY_STATUSES",
    "MAX_DOWNLOAD_BYTES",
    "MAX_ENTRIES",
    "OFFICIAL_SOURCES",
    "SCHEMA_VERSION",
    "STALE_AFTER_DAYS",
    "SUPPORTED_SCHEMA_VERSIONS",
    "Conflict",
    "MatchReport",
    "MergeResult",
    "OfficialSource",
    "RiskDataset",
    "RiskDatasetError",
    "RiskEntry",
    "RiskIdentifier",
    "RiskMatch",
    "RiskSource",
    "check_name",
    "default_dataset_path",
    "export_csv",
    "export_file",
    "export_json",
    "import_file",
    "load_dataset",
    "normalize_name",
    "official_sources",
    "parse_csv",
    "parse_json",
    "save_dataset",
    "update_from_file",
    "update_from_url",
    "validate_dataset",
    "validate_entry",
]
