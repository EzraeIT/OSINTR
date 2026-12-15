"""Stima di posizione da osservazioni di celle radio (analisi, non tracking).

LIMITE FONDAMENTALE: i database di antenne e le geometrie di copertura
NON consentono di ricavare la posizione reale di un telefono privato.
Questo modulo calcola solo una STIMA, con un ampio raggio di incertezza,
a partire da osservazioni di celle già in possesso legittimo
dell'utente (torri con coordinate note da dataset pubblico o
autorizzato, con MCC/MNC/CID e, quando disponibili, RSSI o timing
advance). La stima indica una zona in cui il dispositivo *potrebbe*
trovarsi, mai la sua posizione esatta.

Uso consentito SOLO con autorizzazione esplicita, riferimento al caso
e provenienza documentata dei dati (consenso, ordine dell'autorità,
caso forense autorizzato, dispositivo proprio). Ogni chiamata richiede
``authorized=True``, ``case_ref`` e ``provenance`` e solleva
``ValueError`` in loro assenza; se viene fornito un ``AuditLog``,
l'operazione viene registrata.

VIETATO: tracciamento live di telefoni o persone, localizzazione di un
privato senza base legittima, uso di dati ottenuti illecitamente,
ricerca in tempo reale di dispositivi. Questo modulo non accede alla
rete e non interroga alcun servizio: lavora solo sui dati forniti dal
chiamante.

Modulo puro: solo libreria standard, nessuna rete, nessun filesystem.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from osintr.analysis.audit import AuditLog, require_authorization
from osintr.geospatial.coordinates import Coordinate, haversine_km
from .cell import validate_cid, validate_lac, validate_mcc, validate_mnc, validate_tac

__all__ = [
    "PositionEstimate",
    "TowerObservation",
    "coverage_radius_km",
    "estimate_position",
    "rssi_weight",
]

# Ancore euristiche RSSI -> raggio di copertura indicativo (km).
# Sono stime grossolane, non misure: il raggio reale dipende da
# potenza, antenna, terreno e ambiente e non è ricavabile dal solo RSSI.
_RSSI_ANCHORS: tuple[tuple[float, float], ...] = (
    (-60.0, 0.5),
    (-70.0, 1.0),
    (-85.0, 3.0),
    (-100.0, 8.0),
    (-110.0, 15.0),
    (-120.0, 25.0),
)

FUNDAMENTAL_LIMIT = (
    "I database di antenne non forniscono la posizione reale di un "
    "telefono: il risultato è una stima di zona con incertezza, non "
    "una posizione esatta."
)


def rssi_weight(rssi_dbm: float | None) -> float:
    """Peso relativo di un'osservazione in base all'RSSI (0.1..10).

    Segnale più forte -> peso maggiore. Senza RSSI il peso è 1.
    È un'euristica di ponderazione, non una misura di distanza.
    """
    if rssi_dbm is None:
        return 1.0
    value = float(rssi_dbm)
    if math.isnan(value) or math.isinf(value):
        raise ValueError("RSSI non finito")
    weight = 10.0 ** ((value + 100.0) / 30.0)
    return max(0.1, min(10.0, weight))


def coverage_radius_km(
    rssi_dbm: float | None = None,
    timing_advance: int | None = None,
    default_km: float = 5.0,
) -> float:
    """Raggio di copertura indicativo (km) per una cella osservata.

    Se è disponibile il timing advance (convenzione GSM: un passo
    ~0,55 km) viene usato come indicazione di distanza massima; in
    caso contrario si interpola linearmente tra le ancore RSSI. Senza
    né RSSI né timing advance si usa ``default_km``. Il valore è una
    stima grossolana, da leggere come ordine di grandezza.
    """
    if timing_advance is not None:
        ta = int(timing_advance)
        if ta < 0:
            raise ValueError("timing advance negativo")
        return max(0.55, ta * 0.55)
    if rssi_dbm is not None:
        rssi = float(rssi_dbm)
        if math.isnan(rssi) or math.isinf(rssi):
            raise ValueError("RSSI non finito")
        if rssi >= _RSSI_ANCHORS[0][0]:
            return _RSSI_ANCHORS[0][1]
        for (r1, d1), (r2, d2) in zip(_RSSI_ANCHORS, _RSSI_ANCHORS[1:]):
            if r2 <= rssi <= r1:
                frac = (r1 - rssi) / (r1 - r2)
                return d1 + frac * (d2 - d1)
        return _RSSI_ANCHORS[-1][1]
    if default_km <= 0:
        raise ValueError("default_km deve essere positivo")
    return float(default_km)


@dataclass(frozen=True)
class TowerObservation:
    """Un'osservazione di cella: torre con coordinate note e misura.

    Le coordinate sono la posizione dichiarata della torre (da dataset
    pubblico o autorizzato), NON la posizione di un telefono. ``rssi_dbm``
    e ``timing_advance`` sono facoltativi e, se presenti, servono solo
    a ponderare la stima. ``source`` indica la provenienza del dato.
    """

    mcc: int
    mnc: int
    cid: int
    latitude: float
    longitude: float
    radio: str = ""
    lac: int | None = None
    tac: int | None = None
    rssi_dbm: float | None = None
    timing_advance: int | None = None
    source: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "mcc", validate_mcc(self.mcc))
        object.__setattr__(self, "mnc", validate_mnc(self.mnc))
        object.__setattr__(self, "cid", validate_cid(self.cid, self.radio))
        if self.lac is not None:
            object.__setattr__(self, "lac", validate_lac(self.lac))
        if self.tac is not None:
            object.__setattr__(self, "tac", validate_tac(self.tac))
        coord = Coordinate(self.latitude, self.longitude)
        object.__setattr__(self, "latitude", coord.latitude)
        object.__setattr__(self, "longitude", coord.longitude)
        if self.rssi_dbm is not None:
            value = float(self.rssi_dbm)
            if math.isnan(value) or math.isinf(value):
                raise ValueError("RSSI non finito")
            if not -130.0 <= value <= 0.0:
                raise ValueError(f"RSSI fuori intervallo plausibile: {value}")
        if self.timing_advance is not None and int(self.timing_advance) < 0:
            raise ValueError("timing advance negativo")

    def tower_id(self) -> str:
        """Identificativo della torre (MCC-MNC-CID)."""
        return f"{self.mcc}-{self.mnc}-{self.cid}"

    def to_dict(self) -> dict[str, object]:
        return {
            "mcc": self.mcc,
            "mnc": self.mnc,
            "cid": self.cid,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "radio": self.radio,
            "lac": self.lac,
            "tac": self.tac,
            "rssi_dbm": self.rssi_dbm,
            "timing_advance": self.timing_advance,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "TowerObservation":
        if not isinstance(data, dict):
            raise ValueError("l'osservazione deve essere un dict")
        return cls(
            mcc=int(data["mcc"]),  # type: ignore[arg-type]
            mnc=int(data["mnc"]),  # type: ignore[arg-type]
            cid=int(data["cid"]),  # type: ignore[arg-type]
            latitude=float(data["latitude"]),  # type: ignore[arg-type]
            longitude=float(data["longitude"]),  # type: ignore[arg-type]
            radio=str(data.get("radio") or ""),
            lac=int(data["lac"]) if data.get("lac") is not None else None,
            tac=int(data["tac"]) if data.get("tac") is not None else None,
            rssi_dbm=float(data["rssi_dbm"]) if data.get("rssi_dbm") is not None else None,
            timing_advance=int(data["timing_advance"]) if data.get("timing_advance") is not None else None,
            source=str(data.get("source") or ""),
        )


@dataclass(frozen=True)
class PositionEstimate:
    """Stima di posizione con incertezza — MAI una posizione esatta.

    ``uncertainty_km`` è un limite superiore conservativo: la zona
    stimata è un cerchio di quel raggio attorno a (latitude,
    longitude). ``confidence`` è "bassa" con 1-2 torri e "media" con
    3+ torri; non è mai "alta", perché i dati di cella non possono
    stabilire la posizione reale di un telefono.
    """

    latitude: float
    longitude: float
    uncertainty_km: float
    method: str
    towers_used: int
    tower_ids: tuple[str, ...]
    confidence: str
    warnings: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "latitude": self.latitude,
            "longitude": self.longitude,
            "uncertainty_km": self.uncertainty_km,
            "method": self.method,
            "towers_used": self.towers_used,
            "tower_ids": list(self.tower_ids),
            "confidence": self.confidence,
            "warnings": list(self.warnings),
            "note": FUNDAMENTAL_LIMIT,
        }


def estimate_position(
    observations: list[TowerObservation] | tuple[TowerObservation, ...],
    *,
    authorized: bool,
    case_ref: str,
    provenance: str,
    actor: str = "",
    audit: AuditLog | None = None,
    default_radius_km: float = 5.0,
) -> PositionEstimate:
    """Stima una zona di posizione da osservazioni di celle.

    Richiede ``authorized=True``, ``case_ref`` e ``provenance``
    (vedere ``osintr.analysis.audit.require_authorization``) e li
    registra nell'audit log se fornito.

    Metodo:
    - 1 torre: stima = coordinate della torre, incertezza = raggio
      di copertura stimato.
    - 2 torri: stima = punto medio pesato per segnale, incertezza =
      metà della distanza tra le torri + raggio minore.
    - 3+ torri: centroide pesato per segnale, incertezza = limite
      superiore conservativo (max distanza dal centroide a una torre
      + relativo raggio di copertura).

    La stima non afferma mai la posizione esatta di un telefono.
    """
    require_authorization(authorized, case_ref, provenance)
    if not isinstance(observations, (list, tuple)) or not observations:
        raise ValueError("serve almeno un'osservazione di cella")
    if any(not isinstance(obs, TowerObservation) for obs in observations):
        raise ValueError("tutte le osservazioni devono essere TowerObservation")
    if default_radius_km <= 0:
        raise ValueError("default_radius_km deve essere positivo")

    obs = list(observations)
    radii = [
        coverage_radius_km(o.rssi_dbm, o.timing_advance, default_radius_km)
        for o in obs
    ]
    weights = [rssi_weight(o.rssi_dbm) for o in obs]
    warnings: list[str] = [FUNDAMENTAL_LIMIT]

    if len(obs) == 1:
        method = "single-tower"
        lat, lon = obs[0].latitude, obs[0].longitude
        uncertainty = radii[0]
        confidence = "bassa"
        warnings.append(
            "Una sola torre: la stima coincide con la posizione della "
            "torre e l'incertezza è pari all'intero raggio di copertura."
        )
    elif len(obs) == 2:
        method = "two-tower-midpoint"
        total = sum(weights)
        lat = sum(o.latitude * w for o, w in zip(obs, weights)) / total
        lon = sum(o.longitude * w for o, w in zip(obs, weights)) / total
        distance = haversine_km(
            Coordinate(obs[0].latitude, obs[0].longitude),
            Coordinate(obs[1].latitude, obs[1].longitude),
        )
        uncertainty = distance / 2.0 + min(radii)
        confidence = "bassa"
        warnings.append(
            "Due torri: la stima è un punto medio pesato, non una "
            "triangolazione geometrica; l'incertezza resta ampia."
        )
    else:
        method = "weighted-centroid"
        total = sum(weights)
        lat = sum(o.latitude * w for o, w in zip(obs, weights)) / total
        lon = sum(o.longitude * w for o, w in zip(obs, weights)) / total
        centre = Coordinate(lat, lon)
        uncertainty = max(
            haversine_km(centre, Coordinate(o.latitude, o.longitude)) + r
            for o, r in zip(obs, radii)
        )
        confidence = "media"
        warnings.append(
            "Centroide pesato su 3+ torri: stima di zona con incertezza "
            "conservativa; non è una localizzazione precisa."
        )

    estimate = PositionEstimate(
        latitude=lat,
        longitude=lon,
        uncertainty_km=round(uncertainty, 3),
        method=method,
        towers_used=len(obs),
        tower_ids=tuple(o.tower_id() for o in obs),
        confidence=confidence,
        warnings=tuple(warnings),
    )
    if audit is not None:
        audit.record(
            "triangulation.estimate_position",
            actor=actor,
            case_ref=case_ref,
            provenance=provenance,
            details=(
                f"torri={len(obs)} metodo={method} "
                f"stima=({estimate.latitude:.5f},{estimate.longitude:.5f}) "
                f"incertezza_km={estimate.uncertainty_km} "
                f"confidenza={confidence}"
            ),
        )
    return estimate
