"""Ricostruzione di movimenti da record di posizione già in possesso.

Questo modulo ricostruisce una timeline di spostamenti SOLO a partire
da record di posizione con timestamp già in possesso legittimo
dell'utente (ad esempio tracce GPX o CSV Geo ottenuti con consenso,
ordine dell'autorità, caso forense autorizzato, o dal dispositivo
proprio). Non raccoglie posizioni, non traccia nessuno in tempo reale
e non localizza persone: descrive ciò che i dati forniti già contengono.

Uso consentito SOLO con autorizzazione esplicita, riferimento al caso
e provenienza documentata dei dati. Ogni funzione richiede
``authorized=True``, ``case_ref`` e ``provenance`` e solleva
``ValueError`` in loro assenza; se viene fornito un ``AuditLog``,
l'operazione viene registrata.

Il modulo NON inferisce abitudini, domicilio, luogo di lavoro o
identità oltre i dati forniti: le soste sono riportate come semplici
intervalli in un punto, senza etichette su cosa quel punto sia. I gap
temporali sono segnalati come assenza di dati, mai colmati con
ipotesi. Le velocità anomale sono segnalate come anomalie dei dati
(errori di misura o salti), non come fatti accertati.

Affidabilità della fonte: ogni record porta un peso di affidabilità
(0..1). Le fonti precise (GPX, GPS, estrazione forense) valgono 0.85–0.9,
i geotag social circa 0.3, una città dichiarata in bio circa 0.1. Un
record senza affidabilità esplicita assume il valore neutro 0.5, oppure
il valore dedotto dalla sua fonte se riconoscibile. Tratti e soste
ereditano l'affidabilità minima dei record che li compongono (anello
debole): la ricostruzione non tratta mai tutte le fonti allo stesso
modo e segnala quando l'affidabilità media è bassa.

Modulo puro: solo libreria standard, nessuna rete, nessun filesystem.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..domain.timeparse import parse_iso_datetime

from osintr.analysis.audit import AuditLog, require_authorization
from osintr.geospatial.coordinates import Coordinate, haversine_km

__all__ = [
    "Gap",
    "Leg",
    "MovementSummary",
    "PositionRecord",
    "Stop",
    "NEUTRAL_RELIABILITY",
    "records_from_dicts",
    "reconstruct_movement",
    "reliability_for_source",
    "reliability_label",
]

# Velocità oltre questa soglia (km/h) è fisicamente implausibile per
# spostamenti terrestri ordinari e viene segnalata come anomalia.
DEFAULT_MAX_SPEED_KMH = 300.0

# Affidabilità neutra di un record senza affidabilità esplicita né
# fonte riconoscibile (documentata: né alta né bassa).
NEUTRAL_RELIABILITY = 0.5

# Affidabilità dedotta dalla fonte (parole chiave nella stringa
# ``source``, confronto case-insensitive). Se più parole chiave
# corrispondono, vince il valore più basso (anello debole: ad esempio
# "Instagram bio" vale 0.1, non 0.3). Valori documentati e
# intenzionalmente conservativi: un geotag social è evidenza debole,
# una città dichiarata in bio è evidenza debolissima.
_SOURCE_RELIABILITY_KEYWORDS: tuple[tuple[str, float], ...] = (
    ("gpx", 0.9),
    ("forens", 0.9),
    ("gps", 0.85),
    ("dispositivo", 0.85),
    ("device", 0.85),
    ("geotag", 0.3),
    ("instagram", 0.3),
    ("social", 0.35),
    ("cella", 0.4),
    ("cell", 0.4),
    ("triangol", 0.4),
    ("dichiarat", 0.1),
    ("bio", 0.1),
)


def reliability_for_source(source: str) -> float | None:
    """Affidabilità dedotta dalla fonte, o None se non riconoscibile."""
    if not isinstance(source, str) or not source.strip():
        return None
    lowered = source.lower()
    matches = [value for keyword, value in _SOURCE_RELIABILITY_KEYWORDS if keyword in lowered]
    return min(matches) if matches else None


def reliability_label(value: float) -> str:
    """Etichetta leggibile di un'affidabilità 0..1."""
    if value >= 0.8:
        return "alta"
    if value >= 0.5:
        return "media"
    if value >= 0.25:
        return "bassa"
    return "molto bassa"


@dataclass(frozen=True)
class PositionRecord:
    """Un record di posizione con timestamp, da dati già in possesso.

    ``accuracy_m`` è l'accuratezza dichiarata della misura, se nota.
    ``source`` indica la provenienza del singolo record.
    ``reliability`` è l'affidabilità esplicita della fonte (0..1) o
    None: in tal caso l'affidabilità effettiva è dedotta dalla fonte
    (``reliability_for_source``) oppure è il valore neutro 0.5.
    """

    timestamp: datetime
    latitude: float
    longitude: float
    accuracy_m: float | None = None
    source: str = ""
    reliability: float | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.timestamp, datetime):
            raise ValueError("timestamp deve essere un datetime")
        coord = Coordinate(self.latitude, self.longitude)
        object.__setattr__(self, "latitude", coord.latitude)
        object.__setattr__(self, "longitude", coord.longitude)
        if self.accuracy_m is not None:
            if isinstance(self.accuracy_m, bool) or not isinstance(self.accuracy_m, (int, float)):
                raise ValueError("accuracy_m non valida")
            value = float(self.accuracy_m)
            if math.isnan(value) or math.isinf(value) or value < 0:
                raise ValueError("accuracy_m non valida")
            object.__setattr__(self, "accuracy_m", value)
        if self.reliability is not None:
            if isinstance(self.reliability, bool) or not isinstance(self.reliability, (int, float)):
                raise ValueError("reliability deve essere tra 0 e 1")
            value = float(self.reliability)
            if math.isnan(value) or math.isinf(value) or not 0.0 <= value <= 1.0:
                raise ValueError("reliability deve essere tra 0 e 1")
            object.__setattr__(self, "reliability", value)

    @property
    def effective_reliability(self) -> float:
        """Affidabilità effettiva: esplicita, o dedotta dalla fonte, o neutra."""
        if self.reliability is not None:
            return self.reliability
        deduced = reliability_for_source(self.source)
        return deduced if deduced is not None else NEUTRAL_RELIABILITY

    @property
    def reliability_label(self) -> str:
        return reliability_label(self.effective_reliability)

    def to_dict(self) -> dict[str, object]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "latitude": self.latitude,
            "longitude": self.longitude,
            "accuracy_m": self.accuracy_m,
            "source": self.source,
            "reliability": self.reliability,
            "effective_reliability": round(self.effective_reliability, 2),
            "reliability_label": self.reliability_label,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "PositionRecord":
        if not isinstance(data, dict):
            raise ValueError("il record deve essere un dict")
        if "timestamp" not in data or "latitude" not in data or "longitude" not in data:
            raise ValueError("record incompleto: servono timestamp/latitude/longitude")
        raw_ts = data["timestamp"]
        if isinstance(raw_ts, datetime):
            ts = raw_ts
        elif isinstance(raw_ts, str):
            ts = parse_iso_datetime(raw_ts)
        else:
            raise ValueError("timestamp non valido")
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        raw_rel = data.get("reliability", data.get("affidabilita", data.get("affidabilità")))
        return cls(
            timestamp=ts,
            latitude=data["latitude"],  # type: ignore[arg-type]
            longitude=data["longitude"],  # type: ignore[arg-type]
            accuracy_m=data.get("accuracy_m"),  # type: ignore[arg-type]
            source=str(data.get("source") or ""),
            reliability=raw_rel,  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class Leg:
    """Un tratto tra due record consecutivi (solo ciò che i dati dicono).

    ``reliability`` è l'affidabilità minima dei due record estremi
    (anello debole): un tratto tra due geotag resta evidenza debole
    anche se la distanza è precisa.
    """

    start: datetime
    end: datetime
    distance_km: float
    duration_seconds: float
    speed_kmh: float | None
    anomalous_speed: bool
    reliability: float = NEUTRAL_RELIABILITY

    def to_dict(self) -> dict[str, object]:
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "distance_km": self.distance_km,
            "duration_seconds": self.duration_seconds,
            "speed_kmh": self.speed_kmh,
            "anomalous_speed": self.anomalous_speed,
            "reliability": round(self.reliability, 2),
            "reliability_label": reliability_label(self.reliability),
        }


@dataclass(frozen=True)
class Stop:
    """Una sosta: record ravvicinati per almeno ``min_minutes``.

    È solo un intervallo in un punto (centroide dei record): il modulo
    non etichetta la sosta come domicilio, lavoro o altro.
    """

    start: datetime
    end: datetime
    duration_minutes: float
    latitude: float
    longitude: float
    record_count: int
    reliability: float = NEUTRAL_RELIABILITY

    def to_dict(self) -> dict[str, object]:
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "duration_minutes": self.duration_minutes,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "record_count": self.record_count,
            "reliability": round(self.reliability, 2),
            "reliability_label": reliability_label(self.reliability),
        }


@dataclass(frozen=True)
class Gap:
    """Un intervallo senza dati tra due record consecutivi."""

    start: datetime
    end: datetime
    duration_minutes: float

    def to_dict(self) -> dict[str, object]:
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "duration_minutes": self.duration_minutes,
        }


@dataclass(frozen=True)
class MovementSummary:
    """Riepilogo della ricostruzione: solo fatti derivati dai dati."""

    record_count: int
    start: datetime
    end: datetime
    duration_minutes: float
    total_distance_km: float
    legs: tuple[Leg, ...]
    stops: tuple[Stop, ...]
    gaps: tuple[Gap, ...]
    anomalous_legs: int
    mean_reliability: float = NEUTRAL_RELIABILITY
    min_reliability: float = NEUTRAL_RELIABILITY
    warnings: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "record_count": self.record_count,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "duration_minutes": self.duration_minutes,
            "total_distance_km": self.total_distance_km,
            "legs": [leg.to_dict() for leg in self.legs],
            "stops": [stop.to_dict() for stop in self.stops],
            "gaps": [gap.to_dict() for gap in self.gaps],
            "anomalous_legs": self.anomalous_legs,
            "mean_reliability": round(self.mean_reliability, 2),
            "min_reliability": round(self.min_reliability, 2),
            "reliability_label": reliability_label(self.mean_reliability),
            "warnings": list(self.warnings),
        }


def records_from_dicts(
    data: list[dict[str, object]] | tuple[dict[str, object], ...],
) -> list[PositionRecord]:
    """Converte una lista di dict in record validati (senza gate).

    La conversione è solo parsing/validazione: il gate di
    autorizzazione si applica alla ricostruzione, non al parsing.
    """
    if not isinstance(data, (list, tuple)):
        raise ValueError("i record devono essere una lista di dict")
    return [PositionRecord.from_dict(item) for item in data]


def reconstruct_movement(
    records: list[PositionRecord] | tuple[PositionRecord, ...],
    *,
    authorized: bool,
    case_ref: str,
    provenance: str,
    actor: str = "",
    audit: AuditLog | None = None,
    stop_radius_m: float = 100.0,
    stop_min_minutes: float = 10.0,
    gap_min_minutes: float = 30.0,
    max_speed_kmh: float = DEFAULT_MAX_SPEED_KMH,
) -> MovementSummary:
    """Ricostruisce timeline, soste, tratti e gap da record di posizione.

    Richiede ``authorized=True``, ``case_ref`` e ``provenance``
    (vedere ``osintr.analysis.audit.require_authorization``) e li
    registra nell'audit log se fornito.

    - I record vengono ordinati per timestamp; i duplicati esatti
      (stesso timestamp e stesse coordinate) vengono rimossi.
    - Un tratto è anomalo se la velocità supera ``max_speed_kmh``:
      viene segnalato, non nascosto né corretto.
    - Una sosta è un gruppo di record entro ``stop_radius_m`` per
      almeno ``stop_min_minutes``: riporta solo punto e durata.
    - Un gap è un intervallo tra record consecutivi di almeno
      ``gap_min_minutes``: è assenza di dati, mai colmata con ipotesi.
    - Non viene inferito nulla su abitudini, domicilio, lavoro o
      identità oltre i dati forniti.
    """
    require_authorization(authorized, case_ref, provenance)
    if not isinstance(records, (list, tuple)) or not records:
        raise ValueError("serve almeno un record di posizione")
    if any(not isinstance(r, PositionRecord) for r in records):
        raise ValueError("tutti i record devono essere PositionRecord")
    for label, value in (("stop_radius_m", stop_radius_m), ("stop_min_minutes", stop_min_minutes), ("gap_min_minutes", gap_min_minutes), ("max_speed_kmh", max_speed_kmh)):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            raise ValueError(f"{label} deve essere un numero finito")
    if stop_radius_m < 0 or stop_min_minutes < 0 or gap_min_minutes < 0:
        raise ValueError("soglie di sosta/gap non negative")
    if max_speed_kmh <= 0:
        raise ValueError("max_speed_kmh deve essere positiva")

    ordered = sorted(records, key=lambda r: r.timestamp)
    deduped: list[PositionRecord] = []
    for record in ordered:
        if deduped and (
            record.timestamp == deduped[-1].timestamp
            and record.latitude == deduped[-1].latitude
            and record.longitude == deduped[-1].longitude
        ):
            continue
        deduped.append(record)

    warnings: list[str] = [
        "Ricostruzione basata solo sui record forniti: i gap sono "
        "assenza di dati, non spostamenti ipotizzati; nessuna inferenza "
        "su abitudini, domicilio o identità."
    ]
    if len(deduped) < len(ordered):
        warnings.append(
            f"Rimossi {len(ordered) - len(deduped)} record duplicati esatti."
        )

    reliabilities = [r.effective_reliability for r in deduped]
    mean_reliability = sum(reliabilities) / len(reliabilities)
    min_reliability = min(reliabilities)
    if mean_reliability < 0.5:
        warnings.append(
            f"Affidabilità media dei record bassa ({mean_reliability:.2f}, "
            f"etichetta '{reliability_label(mean_reliability)}'): prevalgono "
            "fonti deboli (geotag social o città dichiarate); la "
            "ricostruzione è solo indicativa, non una prova di spostamento."
        )
    very_low = sum(1 for value in reliabilities if value < 0.25)
    if very_low:
        warnings.append(
            f"{very_low} record con affidabilità molto bassa (< 0.25): "
            "città dichiarate o fonti non verificabili, da trattare come "
            "indizi deboli."
        )

    legs: list[Leg] = []
    gaps: list[Gap] = []
    total_distance = 0.0
    for prev, cur in zip(deduped, deduped[1:]):
        distance = haversine_km(
            Coordinate(prev.latitude, prev.longitude),
            Coordinate(cur.latitude, cur.longitude),
        )
        duration_s = (cur.timestamp - prev.timestamp).total_seconds()
        if duration_s < 0:
            raise ValueError("timestamp non ordinabili")
        total_distance += distance
        if duration_s >= gap_min_minutes * 60.0:
            gaps.append(
                Gap(
                    start=prev.timestamp,
                    end=cur.timestamp,
                    duration_minutes=round(duration_s / 60.0, 2),
                )
            )
        speed: float | None = None
        anomalous = False
        if duration_s == 0 and distance * 1000 > (prev.accuracy_m or 0) + (cur.accuracy_m or 0):
            anomalous = True
            warnings.append("Record con stesso timestamp ma coordinate distanti oltre l'accuratezza dichiarata: anomalia dati, velocita' non calcolabile.")
        if duration_s > 0:
            speed = distance / (duration_s / 3600.0)
            anomalous = speed > max_speed_kmh
            if anomalous:
                warnings.append(
                    f"Velocità anomala ({speed:.1f} km/h) tra "
                    f"{prev.timestamp.isoformat()} e "
                    f"{cur.timestamp.isoformat()}: possibile errore di "
                    "misura, non un fatto accertato."
                )
        legs.append(
            Leg(
                start=prev.timestamp,
                end=cur.timestamp,
                distance_km=round(distance, 3),
                duration_seconds=duration_s,
                speed_kmh=round(speed, 2) if speed is not None else None,
                anomalous_speed=anomalous,
                reliability=min(prev.effective_reliability, cur.effective_reliability),
            )
        )

    # Soste: gruppi consecutivi di record entro stop_radius_m.
    stops: list[Stop] = []
    group: list[PositionRecord] = [deduped[0]]
    for record in deduped[1:]:
        anchor = group[0]
        dist_m = (
            haversine_km(
                Coordinate(anchor.latitude, anchor.longitude),
                Coordinate(record.latitude, record.longitude),
            )
            * 1000.0
        )
        if dist_m <= stop_radius_m:
            group.append(record)
        else:
            stops.append(_make_stop(group, stop_min_minutes))
            group = [record]
    stops.append(_make_stop(group, stop_min_minutes))
    stops = tuple(stop for stop in stops if stop is not None)

    summary = MovementSummary(
        record_count=len(deduped),
        start=deduped[0].timestamp,
        end=deduped[-1].timestamp,
        duration_minutes=round(
            (deduped[-1].timestamp - deduped[0].timestamp).total_seconds() / 60.0,
            2,
        ),
        total_distance_km=round(total_distance, 3),
        legs=tuple(legs),
        stops=stops,
        gaps=tuple(gaps),
        anomalous_legs=sum(1 for leg in legs if leg.anomalous_speed),
        mean_reliability=round(mean_reliability, 2),
        min_reliability=round(min_reliability, 2),
        warnings=tuple(warnings),
    )
    if audit is not None:
        audit.record(
            "movement.reconstruct_movement",
            actor=actor,
            case_ref=case_ref,
            provenance=provenance,
            details=(
                f"record={summary.record_count} "
                f"durata_min={summary.duration_minutes} "
                f"distanza_km={summary.total_distance_km} "
                f"soste={len(stops)} gap={len(gaps)} "
                f"tratti_anomali={summary.anomalous_legs}"
            ),
        )
    return summary


def _make_stop(
    group: list[PositionRecord], stop_min_minutes: float
) -> Stop | None:
    """Crea una sosta da un gruppo di record, se dura abbastanza."""
    duration_min = (
        group[-1].timestamp - group[0].timestamp
    ).total_seconds() / 60.0
    if duration_min < stop_min_minutes and len(group) < 2:
        return None
    if duration_min < stop_min_minutes:
        return None
    lat = sum(r.latitude for r in group) / len(group)
    # Media circolare: 179 e -179 sono vicini, non centro a longitudine 0.
    sin_mean = sum(math.sin(math.radians(r.longitude)) for r in group) / len(group)
    cos_mean = sum(math.cos(math.radians(r.longitude)) for r in group) / len(group)
    lon = math.degrees(math.atan2(sin_mean, cos_mean))
    return Stop(
        start=group[0].timestamp,
        end=group[-1].timestamp,
        duration_minutes=round(duration_min, 2),
        latitude=round(lat, 6),
        longitude=round(lon, 6),
        record_count=len(group),
        reliability=min(r.effective_reliability for r in group),
    )
