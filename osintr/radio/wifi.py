"""Analisi di dataset Wi-Fi pubblici/autorizzati e correlazione radio.

LIMITE FONDAMENTALE: i database di antenne e le geometrie di copertura NON
consentono di ricavare la posizione reale di un telefono privato. Questo
modulo analizza dataset Wi-Fi pubblici o forniti dal chiamante (ad esempio
punti di accesso dichiarati da dataset aperti, con SSID, canale e sicurezza
dichiarata): NON fa tracking, NON fa triangolazione e NON localizza
dispositivi o persone. La correlazione con il contesto territoriale tiene
separati i dati OSSERVATI (presenti nel dataset) dalle STIME (etichettate
come tali, mai presentate come fatti).

Modulo puro: solo libreria standard, nessuna rete, nessun filesystem.
Solleva ``ValueError`` su input non validi.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

__all__ = [
    "WifiRecord",
    "WifiAnalysis",
    "RadioCorrelation",
    "TerritorialContext",
    "SECURITY_TYPES",
    "CHANNELS_2_4_GHZ",
    "CHANNELS_5_GHZ",
    "validate_ssid",
    "validate_bssid",
    "validate_channel",
    "validate_security",
    "validate_wifi_record",
    "analyze_wifi_dataset",
    "security_summary",
    "channel_distribution",
    "correlate_radio",
]

SECURITY_TYPES = frozenset({"OPEN", "WEP", "WPA", "WPA2", "WPA3", "WPA2-ENTERPRISE", "WPA3-ENTERPRISE", "UNKNOWN"})
# Canali Wi-Fi standard (UE): 2.4 GHz 1-13 (+14 solo Giappone, escluso),
# 5 GHz secondo ETSI.
CHANNELS_2_4_GHZ = frozenset(range(1, 14))
CHANNELS_5_GHZ = frozenset({32, 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144})
CHANNELS_6_GHZ = frozenset({1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61, 65, 69, 73, 77, 81, 85, 89, 93, 97, 101, 105, 109, 113, 117, 121, 125, 129, 133, 137, 141, 145, 149, 153, 157, 161, 165, 169, 173, 177, 181, 185, 189, 193, 197, 201, 205, 209, 213, 217, 221, 225, 229, 233})
BSSID_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")


@dataclass(frozen=True)
class WifiRecord:
    """Una riga di un dataset Wi-Fi fornito: punto di accesso dichiarato.

    ``ssid`` vuoto significa SSID nascosto (non trasmesso in chiaro).
    ``latitude``/``longitude`` sono coordinate dichiarate del punto di
    accesso nel dataset, mai la posizione di un utente.
    """

    ssid: str
    channel: int
    security: str
    band: str = "2.4 GHz"
    bssid: str = ""
    latitude: float | None = None
    longitude: float | None = None
    source: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "ssid": self.ssid,
            "channel": self.channel,
            "security": self.security,
            "band": self.band,
            "bssid": self.bssid,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "source": self.source,
        }


@dataclass(frozen=True)
class WifiAnalysis:
    total: int
    by_security: dict[str, int]
    by_band: dict[str, int]
    by_channel: dict[int, int]
    open_share: float
    hidden_ssid: int
    with_coordinates: int
    distinct_ssids: int
    distinct_bssids: int
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "total": self.total,
            "by_security": self.by_security,
            "by_band": self.by_band,
            "by_channel": self.by_channel,
            "open_share": self.open_share,
            "hidden_ssid": self.hidden_ssid,
            "with_coordinates": self.with_coordinates,
            "distinct_ssids": self.distinct_ssids,
            "distinct_bssids": self.distinct_bssids,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class TerritorialContext:
    """Contesto territoriale fornito dal chiamante (es. comune, area).

    Contiene solo informazioni territoriali aggregate dichiarate, mai dati
    su singole persone o dispositivi.
    """

    name: str
    area_km2: float | None = None
    population: int | None = None
    notes: str = ""


@dataclass(frozen=True)
class RadioCorrelation:
    """Correlazione tra dataset radio e contesto territoriale.

    ``observed`` contiene solo fatti presenti nei dataset forniti.
    ``estimates`` contiene solo stime etichettate come tali, con il metodo
    dichiarato; una stima non è mai la posizione di un dispositivo.
    """

    context_name: str
    observed: dict[str, object]
    estimates: dict[str, object]
    warnings: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "context_name": self.context_name,
            "observed": self.observed,
            "estimates": self.estimates,
            "warnings": list(self.warnings),
        }


def validate_ssid(ssid: str) -> str:
    """Valida un SSID: stringa di 0-32 caratteri (0 = SSID nascosto)."""
    if not isinstance(ssid, str):
        raise ValueError("ssid deve essere una stringa")
    if len(ssid.encode("utf-8")) > 32:
        raise ValueError("ssid troppo lungo: massimo 32 byte")
    return ssid


def validate_bssid(bssid: str) -> str:
    """Valida un BSSID (indirizzo MAC): sei ottetti esadecimali separati da ':'."""
    if not isinstance(bssid, str):
        raise ValueError("bssid deve essere una stringa")
    if bssid == "":
        return ""
    if not BSSID_RE.match(bssid):
        raise ValueError(f"bssid non valido: {bssid!r}")
    return bssid.lower()


def validate_channel(channel: int, band: str = "2.4 GHz") -> int:
    """Valida un canale Wi-Fi per la banda dichiarata."""
    if isinstance(channel, bool) or not isinstance(channel, int):
        raise ValueError("channel deve essere un intero")
    allowed = {
        "2.4 GHz": CHANNELS_2_4_GHZ,
        "5 GHz": CHANNELS_5_GHZ,
        "6 GHz": CHANNELS_6_GHZ,
    }
    if band not in allowed:
        raise ValueError(f"banda non riconosciuta: {band!r}")
    if channel not in allowed[band]:
        raise ValueError(f"canale {channel} non valido per la banda {band}")
    return channel


def validate_security(security: str) -> str:
    """Valida (e normalizza in maiuscolo) il tipo di sicurezza dichiarato."""
    if not isinstance(security, str):
        raise ValueError("security deve essere una stringa")
    value = security.strip().upper().replace("_", "-")
    if value not in SECURITY_TYPES:
        raise ValueError(f"tipo di sicurezza non riconosciuto: {security!r}")
    return value


def validate_wifi_record(record: WifiRecord) -> tuple[str, ...]:
    """Valida un record Wi-Fi; restituisce la tupla degli errori (vuota se valido)."""
    errors: list[str] = []
    for fn, value in (
        (validate_ssid, record.ssid),
        (validate_bssid, record.bssid),
        (validate_security, record.security),
    ):
        try:
            fn(value)
        except ValueError as exc:
            errors.append(str(exc))
    try:
        validate_channel(record.channel, record.band)
    except ValueError as exc:
        errors.append(str(exc))
    if (record.latitude is None) != (record.longitude is None):
        errors.append("latitudine e longitudine devono essere entrambe presenti o entrambe assenti")
    elif record.latitude is not None and record.longitude is not None:
        if not (-90.0 <= record.latitude <= 90.0):
            errors.append("latitudine fuori intervallo (-90..90)")
        if not (-180.0 <= record.longitude <= 180.0):
            errors.append("longitudine fuori intervallo (-180..180)")
    return tuple(errors)


def analyze_wifi_dataset(records: list[WifiRecord]) -> WifiAnalysis:
    """Analisi descrittiva di un dataset Wi-Fi fornito.

    Restituisce ripartizioni per sicurezza/banda/canale, quota di reti
    aperte dichiarate, SSID nascosti e coordinate presenti. Non identifica
    né localizza alcun utente o dispositivo.
    """
    if not isinstance(records, list) or not records:
        raise ValueError("records deve essere una lista non vuota")
    errors = [e for r in records for e in validate_wifi_record(r)]
    if errors:
        raise ValueError(f"record non validi: {errors[0]}")
    total = len(records)
    by_security = dict(Counter(validate_security(r.security) for r in records))
    open_count = by_security.get("OPEN", 0)
    warnings: list[str] = []
    if open_count:
        warnings.append(
            f"{open_count} reti dichiarate aperte (senza cifratura): dato descrittivo del dataset"
        )
    if by_security.get("WEP", 0):
        warnings.append("presenti reti WEP dichiarate: cifratura obsoleta e insicura")
    return WifiAnalysis(
        total=total,
        by_security=by_security,
        by_band=dict(Counter(r.band for r in records)),
        by_channel=dict(Counter(r.channel for r in records)),
        open_share=round(open_count / total, 3),
        hidden_ssid=sum(1 for r in records if r.ssid == ""),
        with_coordinates=sum(1 for r in records if r.latitude is not None),
        distinct_ssids=len({r.ssid for r in records if r.ssid}),
        distinct_bssids=len({r.bssid.lower() for r in records if r.bssid}),
        warnings=tuple(warnings),
    )


def security_summary(records: list[WifiRecord]) -> dict[str, object]:
    """Riepilogo della sicurezza dichiarata: conteggi e quota di reti
    aperte/deboli (OPEN, WEP) rispetto al totale."""
    analysis = analyze_wifi_dataset(records)
    weak = analysis.by_security.get("OPEN", 0) + analysis.by_security.get("WEP", 0)
    return {
        "total": analysis.total,
        "by_security": analysis.by_security,
        "weak_count": weak,
        "weak_share": round(weak / analysis.total, 3),
        "warnings": list(analysis.warnings),
    }


def channel_distribution(records: list[WifiRecord]) -> dict[str, dict[int, int]]:
    """Distribuzione dei canali per banda."""
    if not isinstance(records, list) or not records:
        raise ValueError("records deve essere una lista non vuota")
    result: dict[str, dict[int, int]] = {}
    for band in sorted({r.band for r in records}):
        result[band] = dict(Counter(r.channel for r in records if r.band == band))
    return result


def correlate_radio(
    wifi_records: list[WifiRecord],
    context: TerritorialContext,
    *,
    cell_count: int = 0,
) -> RadioCorrelation:
    """Correla dataset radio (Wi-Fi e, opzionalmente, conteggio celle) con
    un contesto territoriale.

    I dati osservati restano separati dalle stime: le stime (densità di
    punti di accesso per km², se l'area è nota) sono etichettate come
    ``estimate`` con metodo dichiarato e non descrivono mai la posizione
    di un dispositivo o di una persona.
    """
    if not isinstance(wifi_records, list):
        raise ValueError("wifi_records deve essere una lista")
    if not isinstance(context, TerritorialContext) or not context.name:
        raise ValueError("context deve avere un nome non vuoto")
    if isinstance(cell_count, bool) or not isinstance(cell_count, int) or cell_count < 0:
        raise ValueError("cell_count deve essere un intero non negativo")
    analysis = analyze_wifi_dataset(wifi_records) if wifi_records else None
    observed: dict[str, object] = {
        "context": context.name,
        "wifi_access_points": analysis.total if analysis else 0,
        "wifi_by_security": analysis.by_security if analysis else {},
        "wifi_with_coordinates": analysis.with_coordinates if analysis else 0,
        "cell_records_declared": cell_count,
    }
    estimates: dict[str, object] = {}
    warnings: list[str] = []
    if context.area_km2 is not None:
        if context.area_km2 <= 0:
            raise ValueError("area_km2 deve essere positiva")
        total_points = (analysis.total if analysis else 0) + cell_count
        estimates["access_points_per_km2"] = {
            "value": round(total_points / context.area_km2, 3),
            "kind": "estimate",
            "method": "punti radio dichiarati nel dataset diviso area dichiarata del contesto",
        }
    else:
        warnings.append("area non dichiarata: densita' non stimabile")
    if not wifi_records and cell_count == 0:
        warnings.append("nessun dato radio fornito: correlazione vuota")
    warnings.append(
        "le stime sono aggregate sul territorio e non localizzano dispositivi o persone"
    )
    return RadioCorrelation(
        context_name=context.name,
        observed=observed,
        estimates=estimates,
        warnings=tuple(warnings),
    )
