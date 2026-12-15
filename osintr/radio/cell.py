"""Validazione e analisi di dataset di celle radio (dati pubblici/forniti).

LIMITE FONDAMENTALE: i database di antenne e le geometrie di copertura NON
consentono di ricavare la posizione reale di un telefono privato. Questo
modulo fa validazione e analisi statistica di dataset pubblici o forniti dal
chiamante (ad esempio elenchi di celle con coordinate dichiarate dal
gestore o da dataset aperti): NON fa tracking, NON fa triangolazione e NON
localizza dispositivi o persone. Le coordinate presenti in un dataset sono
posizioni dichiarate delle antenne o centri di copertura dichiarati, mai la
posizione di un utente.

Modulo puro: solo libreria standard, nessuna rete, nessun filesystem.
Solleva ``ValueError`` su input non validi.
"""

from __future__ import annotations

import csv
import io
import json
import math
from collections import Counter
from dataclasses import dataclass, field

__all__ = [
    "CellRecord",
    "CellValidation",
    "CoverageStats",
    "DatasetComparison",
    "QualityScore",
    "MCC_COUNTRIES",
    "MNC_OPERATORS",
    "validate_mcc",
    "validate_mnc",
    "validate_cid",
    "validate_lac",
    "validate_tac",
    "validate_coordinates",
    "validate_cell_record",
    "lookup_mcc_country",
    "lookup_mnc_operator",
    "lookup_operator",
    "analyze_coverage",
    "compare_datasets",
    "analyze_radio_metadata",
    "render_geojson",
    "score_data_quality",
    "export_json",
    "export_csv",
    "export_geojson",
]

# Tabella statica PARZIALE: MCC (ITU) e MNC dei principali paesi UE + US.
# Avviso: è una tabella minima e statica, non esaustiva e soggetta a
# cambiamenti (nuovi operatori, fusioni, portabilità). Per usi operativi
# va confrontata con le liste ufficiali ITU/GSMA aggiornate.
# Verifica 2026-12-10 (vedi MCC_MNC_VERIFICATION.md): tutti i 36 MCC
# confermati contro ITU-T E.212; corretti 2 MNC spagnoli errati
# (214-01 era "Movistar", è Vodafone; 214-05 era "Yoigo", è Movistar
# MVNO) e aggiunto 214-04 Yoigo + 214-06 Vodafone Spagna (MVNO).
MCC_COUNTRIES: dict[int, str] = {
    202: "Grecia",
    204: "Paesi Bassi",
    206: "Belgio",
    208: "Francia",
    214: "Spagna",
    216: "Ungheria",
    219: "Croazia",
    222: "Italia",
    226: "Romania",
    228: "Svizzera",
    230: "Cechia",
    231: "Slovacchia",
    232: "Austria",
    234: "Regno Unito",
    238: "Danimarca",
    240: "Svezia",
    242: "Norvegia",
    244: "Finlandia",
    246: "Lituania",
    247: "Lettonia",
    248: "Estonia",
    250: "Russia",
    260: "Polonia",
    262: "Germania",
    266: "Gibilterra",
    268: "Portogallo",
    270: "Lussemburgo",
    272: "Irlanda",
    274: "Islanda",
    276: "Albania",
    278: "Malta",
    280: "Cipro",
    284: "Bulgaria",
    286: "Turchia",
    310: "Stati Uniti",
    311: "Stati Uniti",
    312: "Stati Uniti",
    313: "Stati Uniti",
    316: "Stati Uniti",
}

# (MCC, MNC) -> operatore. Tabella minima, statica e parziale.
MNC_OPERATORS: dict[tuple[int, int], str] = {
    (222, 1): "TIM",
    (222, 10): "Vodafone Italia",
    (222, 50): "Iliad Italia",
    (222, 88): "WindTre",
    (214, 1): "Vodafone Spagna",
    (214, 3): "Orange Spagna",
    (214, 4): "Yoigo",
    (214, 6): "Vodafone Spagna (MVNO)",
    (214, 7): "Movistar",
    (214, 5): "Movistar (MVNO)",
    (262, 1): "Telekom Deutschland",
    (262, 2): "Vodafone Germania",
    (262, 3): "O2 Germania",
    (208, 1): "Orange Francia",
    (208, 10): "SFR",
    (208, 20): "Bouygues Telecom",
    (234, 10): "O2 Regno Unito",
    (234, 15): "Vodafone Regno Unito",
    (234, 30): "EE",
    (204, 4): "Vodafone Paesi Bassi",
    (204, 8): "KPN",
    (206, 1): "Proximus",
    (206, 10): "Orange Belgio",
    (232, 1): "A1 Telekom Austria",
    (232, 5): "Drei Austria",
    (310, 410): "AT&T",
    (310, 260): "T-Mobile US",
    (311, 480): "Verizon",
}

RADIO_TYPES = frozenset({"GSM", "UMTS", "LTE", "NR", "CDMA"})


@dataclass(frozen=True)
class CellRecord:
    """Una riga di un dataset di celle (dati dichiarati, non osservazioni
    su un dispositivo). ``lac`` è usato per GSM/UMTS/LTE, ``tac`` per LTE/NR."""

    mcc: int
    mnc: int
    cid: int
    lac: int | None = None
    tac: int | None = None
    latitude: float | None = None
    longitude: float | None = None
    radio: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "mcc": self.mcc,
            "mnc": self.mnc,
            "cid": self.cid,
            "lac": self.lac,
            "tac": self.tac,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "radio": self.radio,
            "source": self.source,
        }


@dataclass(frozen=True)
class CellValidation:
    valid: bool
    errors: tuple[str, ...] = ()
    country: str | None = None
    operator: str | None = None


@dataclass(frozen=True)
class CoverageStats:
    total: int
    valid: int
    invalid: int
    by_country: dict[str, int]
    by_radio: dict[str, int]
    by_source: dict[str, int]
    with_coordinates: int
    without_coordinates: int
    duplicate_cell_ids: int
    bbox: dict[str, float] | None

    def to_dict(self) -> dict[str, object]:
        return {
            "total": self.total,
            "valid": self.valid,
            "invalid": self.invalid,
            "by_country": self.by_country,
            "by_radio": self.by_radio,
            "by_source": self.by_source,
            "with_coordinates": self.with_coordinates,
            "without_coordinates": self.without_coordinates,
            "duplicate_cell_ids": self.duplicate_cell_ids,
            "bbox": self.bbox,
        }


@dataclass(frozen=True)
class DatasetComparison:
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[str, ...]
    unchanged: int
    old_total: int
    new_total: int

    def to_dict(self) -> dict[str, object]:
        return {
            "added": list(self.added),
            "removed": list(self.removed),
            "changed": list(self.changed),
            "unchanged": self.unchanged,
            "old_total": self.old_total,
            "new_total": self.new_total,
        }


@dataclass(frozen=True)
class QualityScore:
    """Punteggio 0-100 su completezza, provenienza e precisione dichiarata.

    La precisione è quella DICHIARATA dal dataset (es. raggio di copertura
    dichiarato), mai una precisione misurata su un dispositivo reale."""

    total: float
    completeness: float
    provenance: float
    declared_precision: float
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "total": self.total,
            "completeness": self.completeness,
            "provenance": self.provenance,
            "declared_precision": self.declared_precision,
            "notes": list(self.notes),
        }


def validate_mcc(mcc: int) -> int:
    """Valida un MCC (Mobile Country Code): intero a 3 cifre, 100-999."""
    if isinstance(mcc, bool) or not isinstance(mcc, int):
        raise ValueError("mcc deve essere un intero")
    if not 100 <= mcc <= 999:
        raise ValueError("mcc deve avere 3 cifre (100-999)")
    return mcc


def validate_mnc(mnc: int) -> int:
    """Valida un MNC (Mobile Network Code): intero a 2-3 cifre, 0-999."""
    if isinstance(mnc, bool) or not isinstance(mnc, int):
        raise ValueError("mnc deve essere un intero")
    if not 0 <= mnc <= 999:
        raise ValueError("mnc deve essere compreso tra 0 e 999")
    return mnc


def validate_cid(cid: int, radio: str = "") -> int:
    """Valida un Cell ID: GSM 0-65535, UMTS/LTE 0-268435455, NR fino a 2**36-1."""
    if isinstance(cid, bool) or not isinstance(cid, int):
        raise ValueError("cid deve essere un intero")
    limits = {"GSM": 65535, "UMTS": 268435455, "LTE": 268435455, "NR": 2**36 - 1}
    limit = limits.get(radio.upper(), 2**36 - 1) if radio else 2**36 - 1
    if not 0 <= cid <= limit:
        raise ValueError(f"cid fuori intervallo per {radio or 'generico'}: 0-{limit}")
    return cid


def validate_lac(lac: int) -> int:
    """Valida un LAC (Location Area Code): intero 0-65535."""
    if isinstance(lac, bool) or not isinstance(lac, int):
        raise ValueError("lac deve essere un intero")
    if not 0 <= lac <= 65535:
        raise ValueError("lac deve essere compreso tra 0 e 65535")
    return lac


def validate_tac(tac: int) -> int:
    """Valida un TAC (Tracking Area Code): intero 0-65535."""
    if isinstance(tac, bool) or not isinstance(tac, int):
        raise ValueError("tac deve essere un intero")
    if not 0 <= tac <= 65535:
        raise ValueError("tac deve essere compreso tra 0 e 65535")
    return tac


def validate_coordinates(latitude: float, longitude: float) -> tuple[float, float]:
    """Valida latitudine (-90..90) e longitudine (-180..180); rifiuta NaN/inf."""
    for name, value, low, high in (
        ("latitudine", latitude, -90.0, 90.0),
        ("longitudine", longitude, -180.0, 180.0),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} deve essere un numero")
        if math.isnan(value) or math.isinf(value):
            raise ValueError(f"{name} non puo' essere NaN o infinita")
        if not low <= value <= high:
            raise ValueError(f"{name} fuori intervallo ({low}..{high})")
    return float(latitude), float(longitude)


def lookup_mcc_country(mcc: int) -> str | None:
    """Restituisce il paese per un MCC dalla tabella statica, o None se assente.

    None significa "non in tabella", non "paese inesistente".
    """
    return MCC_COUNTRIES.get(validate_mcc(mcc))


def lookup_mnc_operator(mcc: int, mnc: int) -> str | None:
    """Restituisce l'operatore per (MCC, MNC) dalla tabella statica, o None."""
    return MNC_OPERATORS.get((validate_mcc(mcc), validate_mnc(mnc)))


def lookup_operator(mcc: int, mnc: int) -> tuple[str | None, str | None]:
    """Restituisce (paese, operatore) dalla tabella statica parziale."""
    return lookup_mcc_country(mcc), lookup_mnc_operator(mcc, mnc)


def validate_cell_record(record: CellRecord) -> CellValidation:
    """Valida un record di cella e arricchisce con paese/operatore noti.

    Non solleva eccezioni: raccoglie gli errori e li restituisce.
    """
    errors: list[str] = []
    for fn, value in (
        (validate_mcc, record.mcc),
        (validate_mnc, record.mnc),
    ):
        try:
            fn(value)
        except ValueError as exc:
            errors.append(str(exc))
    try:
        validate_cid(record.cid, record.radio)
    except ValueError as exc:
        errors.append(str(exc))
    if record.lac is not None:
        try:
            validate_lac(record.lac)
        except ValueError as exc:
            errors.append(str(exc))
    if record.tac is not None:
        try:
            validate_tac(record.tac)
        except ValueError as exc:
            errors.append(str(exc))
    if (record.latitude is None) != (record.longitude is None):
        errors.append("latitudine e longitudine devono essere entrambe presenti o entrambe assenti")
    elif record.latitude is not None and record.longitude is not None:
        try:
            validate_coordinates(record.latitude, record.longitude)
        except ValueError as exc:
            errors.append(str(exc))
    if record.radio and record.radio.upper() not in RADIO_TYPES:
        errors.append(f"tipo radio non riconosciuto: {record.radio!r}")
    country = MCC_COUNTRIES.get(record.mcc) if isinstance(record.mcc, int) else None
    operator = (
        MNC_OPERATORS.get((record.mcc, record.mnc))
        if isinstance(record.mcc, int) and isinstance(record.mnc, int)
        else None
    )
    return CellValidation(valid=not errors, errors=tuple(errors), country=country, operator=operator)


def _cell_key(record: CellRecord) -> str:
    return f"{record.mcc}-{record.mnc}-{record.cid}"


def analyze_coverage(records: list[CellRecord]) -> CoverageStats:
    """Statistiche descrittive di un dataset di copertura fornito.

    Conta record validi/invalidi, ripartizioni per paese/radio/fonte,
    coordinate presenti e celle duplicate. Non stima la posizione di
    alcun dispositivo: descrive solo il dataset.
    """
    if not isinstance(records, list):
        raise ValueError("records deve essere una lista")
    validations = [validate_cell_record(r) for r in records]
    valid = sum(1 for v in validations if v.valid)
    lats = [r.latitude for r in records if r.latitude is not None and r.longitude is not None]
    lons = [r.longitude for r in records if r.latitude is not None and r.longitude is not None]
    bbox = None
    if lats and lons:
        bbox = {
            "min_lat": min(lats),
            "max_lat": max(lats),
            "min_lon": min(lons),
            "max_lon": max(lons),
        }
    keys = Counter(_cell_key(r) for r in records)
    duplicates = sum(count - 1 for count in keys.values() if count > 1)
    return CoverageStats(
        total=len(records),
        valid=valid,
        invalid=len(records) - valid,
        by_country=dict(Counter(v.country or "sconosciuto" for v in validations)),
        by_radio=dict(Counter(r.radio.upper() or "non specificato" for r in records)),
        by_source=dict(Counter(r.source or "non specificata" for r in records)),
        with_coordinates=len(lats),
        without_coordinates=len(records) - len(lats),
        duplicate_cell_ids=duplicates,
        bbox=bbox,
    )


def compare_datasets(old: list[CellRecord], new: list[CellRecord]) -> DatasetComparison:
    """Confronta due versioni/fonti di un dataset di celle.

    Le celle sono identificate da MCC-MNC-CID; una cella è "changed" se
    latitudine, longitudine, LAC/TAC o radio dichiarati differiscono.
    """
    if not isinstance(old, list) or not isinstance(new, list):
        raise ValueError("old e new devono essere liste")
    old_map = {_cell_key(r): r for r in old}
    new_map = {_cell_key(r): r for r in new}
    added = tuple(sorted(set(new_map) - set(old_map)))
    removed = tuple(sorted(set(old_map) - set(new_map)))
    changed = tuple(
        sorted(
            key
            for key in set(old_map) & set(new_map)
            if (
                old_map[key].latitude,
                old_map[key].longitude,
                old_map[key].lac,
                old_map[key].tac,
                old_map[key].radio,
            )
            != (
                new_map[key].latitude,
                new_map[key].longitude,
                new_map[key].lac,
                new_map[key].tac,
                new_map[key].radio,
            )
        )
    )
    unchanged = len(set(old_map) & set(new_map)) - len(changed)
    return DatasetComparison(
        added=added,
        removed=removed,
        changed=changed,
        unchanged=unchanged,
        old_total=len(old),
        new_total=len(new),
    )


def analyze_radio_metadata(records: list[CellRecord]) -> dict[str, object]:
    """Analizza i metadati radio di un dataset: tipi radio, completezza
    dei campi (LAC/TAC, coordinate, fonte) e combinazioni MCC/MNC."""
    if not isinstance(records, list):
        raise ValueError("records deve essere una lista")
    total = len(records)
    if total == 0:
        raise ValueError("records non puo' essere vuoto")
    fields = ("lac", "tac", "latitude", "longitude", "radio", "source")
    completeness = {
        f: round(sum(1 for r in records if getattr(r, f) not in (None, "")) / total, 3)
        for f in fields
    }
    return {
        "total": total,
        "by_radio": dict(Counter(r.radio.upper() or "non specificato" for r in records)),
        "distinct_mcc_mnc": len({(r.mcc, r.mnc) for r in records}),
        "distinct_countries": len({MCC_COUNTRIES.get(r.mcc, "sconosciuto") for r in records}),
        "field_completeness": completeness,
        "lac_without_tac": sum(1 for r in records if r.lac is not None and r.tac is None),
        "tac_without_lac": sum(1 for r in records if r.tac is not None and r.lac is None),
    }


def render_geojson(records: list[CellRecord], *, skip_invalid: bool = False) -> dict[str, object]:
    """Rende i punti del dataset come GeoJSON FeatureCollection.

    Ogni punto è la posizione DICHIARATA di una cella, non la posizione
    di un telefono. Con ``skip_invalid=False`` (predefinito) un record
    con coordinate non valide solleva ``ValueError``.
    """
    if not isinstance(records, list):
        raise ValueError("records deve essere una lista")
    features: list[dict[str, object]] = []
    for record in records:
        if record.latitude is None or record.longitude is None:
            if skip_invalid:
                continue
            raise ValueError(f"cella {_cell_key(record)} senza coordinate")
        try:
            lat, lon = validate_coordinates(record.latitude, record.longitude)
        except ValueError:
            if skip_invalid:
                continue
            raise
        features.append(
            {
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": [lon, lat]},
                "properties": {
                    "mcc": record.mcc,
                    "mnc": record.mnc,
                    "cid": record.cid,
                    "lac": record.lac,
                    "tac": record.tac,
                    "radio": record.radio,
                    "source": record.source,
                    "country": MCC_COUNTRIES.get(record.mcc),
                    "operator": MNC_OPERATORS.get((record.mcc, record.mnc)),
                },
            }
        )
    return {"type": "FeatureCollection", "features": features}


def score_data_quality(
    records: list[CellRecord], *, declared_radius_m: float | None = None
) -> QualityScore:
    """Punteggio di qualità 0-100 di un dataset di celle.

    Componenti: completezza dei campi, provenienza (fonte dichiarata),
    precisione DICHIARATA (raggio di copertura dichiarato, se fornito:
    più piccolo è il raggio, più precisa è la dichiarazione; senza raggio
    dichiarato la componente vale 50 e viene segnalata come ignota).
    """
    if not isinstance(records, list) or not records:
        raise ValueError("records deve essere una lista non vuota")
    if declared_radius_m is not None and (declared_radius_m <= 0 or math.isnan(declared_radius_m)):
        raise ValueError("declared_radius_m deve essere positivo")
    total = len(records)
    fields = ("lac", "tac", "latitude", "longitude", "radio", "source")
    filled = sum(
        1 for r in records for f in fields if getattr(r, f) not in (None, "")
    )
    completeness = round(100 * filled / (total * len(fields)), 2)
    with_source = sum(1 for r in records if r.source)
    provenance = round(100 * with_source / total, 2)
    notes: list[str] = []
    if declared_radius_m is None:
        precision = 50.0
        notes.append("precisione dichiarata non fornita: componente neutra (50)")
    elif declared_radius_m <= 100:
        precision = 100.0
    elif declared_radius_m <= 1000:
        precision = 80.0
    elif declared_radius_m <= 5000:
        precision = 60.0
    else:
        precision = 40.0
        notes.append("raggio dichiarato ampio: la copertura dichiarata e' poco precisa")
    if completeness < 50:
        notes.append("completezza bassa: molti campi mancanti")
    if provenance < 50:
        notes.append("provenienza debole: molte righe senza fonte dichiarata")
    overall = round(0.5 * completeness + 0.3 * provenance + 0.2 * precision, 2)
    return QualityScore(
        total=overall, completeness=completeness, provenance=provenance,
        declared_precision=precision, notes=tuple(notes),
    )


def export_json(records: list[CellRecord], *, indent: int = 2) -> str:
    """Esporta i record validati come JSON (stringa, nessuno I/O)."""
    if not isinstance(records, list):
        raise ValueError("records deve essere una lista")
    return json.dumps([r.to_dict() for r in records], indent=indent, ensure_ascii=False)


def export_csv(records: list[CellRecord]) -> str:
    """Esporta i record come CSV (stringa, nessuno I/O)."""
    if not isinstance(records, list):
        raise ValueError("records deve essere una lista")
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=["mcc", "mnc", "cid", "lac", "tac", "latitude", "longitude", "radio", "source"],
    )
    writer.writeheader()
    for record in records:
        writer.writerow(record.to_dict())
    return buffer.getvalue()


def export_geojson(records: list[CellRecord], *, skip_invalid: bool = False) -> str:
    """Esporta i record come stringa GeoJSON (riusa render_geojson)."""
    return json.dumps(render_geojson(records, skip_invalid=skip_invalid), indent=2, ensure_ascii=False)
