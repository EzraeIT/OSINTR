"""Verifica incrociata di un geotag con altri segnali dello stesso post.

Confronta la città dichiarata (geotag) con i segnali forniti insieme
al post/evento: fuso orario, lingua, paese dichiarato o paese dell'IP.
Le incoerenze vengono segnalate come finding di severità bassa o media:
sono indizi, MAI prove. Un fuso orario o una lingua diversi non
dimostrano che il geotag sia falso (si può postare in viaggio, in
inglese, con VPN): il finding dice solo che i segnali non tornano e
che il geotag va trattato con prudenza.

Se un segnale è assente, il controllo corrispondente non viene eseguito
e non viene prodotto alcun finding. Se la città non è riconosciuta, non
si può verificare nulla e non vengono prodotti finding.

Modulo puro: solo libreria standard, nessuna rete.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping
from zoneinfo import ZoneInfo

from ..domain.timeparse import parse_iso_datetime

__all__ = [
    "CrossCheckFinding",
    "crosscheck_event",
    "crosscheck_events",
]

# Lingue accettate ovunque senza finding (l'inglese è usato nei post
# di tutto il mondo e non è un segnale di incoerenza).
_GLOBAL_LANGUAGES = {"en"}


@dataclass(frozen=True)
class CrossCheckFinding:
    """Un'incoerenza tra geotag e un altro segnale (indizio, non prova)."""

    check: str
    severity: str  # "bassa" | "media"
    detail: str
    evidence: str

    def to_dict(self) -> dict[str, object]:
        return {
            "check": self.check,
            "severity": self.severity,
            "detail": self.detail,
            "evidence": self.evidence,
        }


def _parse_offset(value: str) -> float | None:
    """Offset in ore da stringhe come '+02:00', 'UTC+2', 'GMT-3', 'Europe/Rome' no."""
    text = value.strip()
    match = re.fullmatch(r"(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?", text, re.IGNORECASE)
    if match:
        sign = 1 if match.group(1) == "+" else -1
        hours = int(match.group(2))
        minutes = int(match.group(3) or 0)
        if hours > 14 or minutes >= 60 or (hours == 14 and minutes):
            return None
        return sign * (hours + minutes / 60.0)
    return None


def _offset_at(tz_name: str, when: datetime) -> float | None:
    """Offset in ore di un fuso IANA in un dato momento (ora legale inclusa)."""
    try:
        offset = when.astimezone(ZoneInfo(tz_name)).utcoffset()
    except (ValueError, KeyError, OSError):
        return None
    if offset is None:
        return None
    return offset.total_seconds() / 3600.0


def _event_offset(event_tz: Any, when: datetime) -> float | None:
    """Offset in ore del fuso dichiarato per l'evento, o None se illeggibile."""
    if event_tz is None:
        return None
    text = str(event_tz).strip()
    if not text:
        return None
    numeric = _parse_offset(text)
    if numeric is not None:
        return numeric
    # Nome IANA (es. "Europe/Rome"): offset in vigore al momento dell'evento.
    return _offset_at(text, when)


def _parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        ts = value
    elif isinstance(value, str):
        try:
            ts = parse_iso_datetime(value)
        except ValueError:
            return None
    else:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


def crosscheck_event(
    event: Mapping[str, Any],
    *,
    city: Any = None,
) -> list[CrossCheckFinding]:
    """Verifica incrociata di un evento con geotag.

    ``event`` può contenere: ``city``/``città``, ``timestamp``,
    ``timezone``/``fuso_orario``, ``language``/``lingua``,
    ``country``/``paese``, ``ip_country``/``paese_ip``. ``city`` può
    essere passato anche come oggetto CityInfo (da geotags) per evitare
    una seconda ricerca.
    """
    if not isinstance(event, Mapping):
        raise ValueError("l'evento deve essere un oggetto")
    findings: list[CrossCheckFinding] = []
    city_info = city
    if city_info is None:
        from .geotags import lookup_city

        raw_city = event.get("city", event.get("città"))
        if isinstance(raw_city, str) and raw_city.strip():
            city_info = lookup_city(raw_city)
    if city_info is None:
        return findings  # città non riconosciuta: nulla da verificare

    when = _parse_timestamp(event.get("timestamp", event.get("data", event.get("date"))))
    if when is None:
        when = datetime.now(timezone.utc)

    # --- fuso orario -------------------------------------------------------
    event_tz = event.get("timezone", event.get("fuso_orario"))
    expected_tz = getattr(city_info, "timezone", "") or ""
    if event_tz is not None and str(event_tz).strip() and expected_tz:
        got = _event_offset(event_tz, when)
        expected = _offset_at(expected_tz, when)
        if got is not None and expected is not None and abs(got - expected) > 1.0:
            findings.append(
                CrossCheckFinding(
                    check="fuso_orario",
                    severity="media",
                    detail=(
                        f"Il fuso orario dichiarato ({event_tz}) differisce di "
                        f"{abs(got - expected):.1f} ore da quello atteso per "
                        f"{city_info.name} ({expected_tz}, UTC{expected:+.1f}) "
                        f"alla data dell'evento. Indizio di incoerenza, non "
                        "prova che il geotag sia falso: il post può essere "
                        "stato pubblicato in viaggio o con un dispositivo "
                        "con fuso diverso."
                    ),
                    evidence=f"fuso dichiarato {event_tz} (UTC{got:+.1f}) vs atteso {expected_tz} (UTC{expected:+.1f})",
                )
            )

    # --- lingua ------------------------------------------------------------
    language = event.get("language", event.get("lingua"))
    if isinstance(language, str):
        language = {"italiano": "it", "inglese": "en", "english": "en", "espanol": "es", "español": "es", "portugues": "pt", "português": "pt", "francais": "fr", "français": "fr", "deutsch": "de"}.get(language.strip().lower(), language)
    expected_lang = getattr(city_info, "language", "") or ""
    if (
        isinstance(language, str)
        and language.strip()
        and expected_lang
        and language.strip().lower()[:2] != expected_lang.lower()
        and language.strip().lower()[:2] not in _GLOBAL_LANGUAGES
    ):
        findings.append(
            CrossCheckFinding(
                check="lingua",
                severity="bassa",
                detail=(
                    f"La lingua del post ({language}) non è la lingua "
                    f"principale di {city_info.name} ({expected_lang}). "
                    "Indizio debole, non prova che il geotag sia falso: "
                    "si può postare in un'altra lingua, specie in viaggio "
                    "o per un pubblico internazionale."
                ),
                evidence=f"lingua {language} vs attesa {expected_lang} per {city_info.name}",
            )
        )

    # --- paese (dichiarato o da IP) ---------------------------------------
    country = event.get("country", event.get("paese"))
    ip_country = event.get("ip_country", event.get("paese_ip"))
    expected_country = getattr(city_info, "country_code", "") or ""
    for label, value in (("paese dichiarato", country), ("paese IP", ip_country)):
        if (
            isinstance(value, str)
            and value.strip()
            and expected_country
            and ("GB" if value.strip().upper() == "UK" else value.strip().upper()) != expected_country.upper()
        ):
            findings.append(
                CrossCheckFinding(
                    check="paese",
                    severity="media",
                    detail=(
                        f"Il {label} ({'GB' if value.strip().upper() == 'UK' else value.strip().upper()}) non coincide "
                        f"con il paese di {city_info.name} ({expected_country}). "
                        "Indizio di incoerenza, non prova: l'IP può passare "
                        "da VPN o da un'uscita in un altro paese."
                    ),
                    evidence=f"{label} {value.strip().upper()} vs atteso {expected_country}",
                )
            )
    return findings


def crosscheck_events(
    events: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
) -> list[dict[str, Any]]:
    """Verifica incrociata di una lista di eventi; un report per evento."""
    if not isinstance(events, (list, tuple)):
        raise ValueError("serve una lista di eventi")
    report: list[dict[str, Any]] = []
    for index, event in enumerate(events):
        if not isinstance(event, Mapping):
            raise ValueError(f"evento {index} non valido: atteso un oggetto")
        findings = crosscheck_event(event)
        report.append(
            {
                "index": index,
                "city": event.get("city", event.get("città")),
                "timestamp": event.get("timestamp", event.get("data", event.get("date"))),
                "findings": [f.to_dict() for f in findings],
                "finding_count": len(findings),
            }
        )
    return report
