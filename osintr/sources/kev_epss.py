"""Client CISA KEV + EPSS: vulnerabilita' sfruttate (CTI, senza chiave).

- CISA KEV (Known Exploited Vulnerabilities): catalogo ufficiale USA
  delle CVE con sfruttamento attivo confermato, JSON pubblico senza
  chiave (verificato dal vivo il 12 dicembre 2026, 1826 voci).
- EPSS (FIRST.org): probabilita' stimata che una CVE venga sfruttata
  nei prossimi 30 giorni, API pubblica senza chiave.

Il catalogo KEV e' un file unico (~MB): viene scaricato solo quando
serve (lookup CVE o arricchimento di CVE gia' trovate), mai a vuoto.

Limiti onesti: KEV dice che una CVE e' sfruttata in natura, non che
questo sito sia vulnerabile o non patchato; EPSS e' una stima
statistica. Nel verdetto: CVE del target presente in KEV = +15 punti
una sola volta (segnale da valutare), EPSS informativo (0 punti).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
)

SOURCE_ID = "kev"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)

_NOTE = (
    "KEV = sfruttamento attivo confermato in natura (CISA), non prova "
    "che questo target sia vulnerabile/non patchato. EPSS = probabilita' "
    "stimata di sfruttamento entro 30 giorni (FIRST.org)."
)


@dataclass
class KevEpssConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_cves: int = 50


@dataclass
class KevEpssSource:
    """Client CISA KEV + EPSS dietro il port HTTP iniettato."""

    http: HttpClient
    config: KevEpssConfig = field(default_factory=KevEpssConfig)

    def _epss(self, cves: list[str]) -> dict[str, dict[str, Any]]:
        if not cves:
            return {}
        response = get_response(
            self.http, EPSS_URL, params={"cve": ",".join(cves)}
        )
        if http_failure(SOURCE_ID, response) is not None:
            return {}
        try:
            payload = parse_json(response)
        except ValueError:
            return {}
        out: dict[str, dict[str, Any]] = {}
        if isinstance(payload, Mapping):
            for item in payload.get("data") or []:
                if isinstance(item, Mapping) and item.get("cve"):
                    out[str(item["cve"]).upper()] = {
                        "epss": _as_float(item.get("epss")),
                        "percentile": _as_float(item.get("percentile")),
                        "date": item.get("date"),
                    }
        return out

    def _catalog(self) -> SourceResult[dict[str, dict[str, Any]]]:
        response = get_response(self.http, KEV_URL)
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure  # type: ignore[return-value]
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "catalogo KEV non valido")
        catalog: dict[str, dict[str, Any]] = {}
        for item in payload.get("vulnerabilities") or []:
            if isinstance(item, Mapping) and item.get("cveID"):
                catalog[str(item["cveID"]).upper()] = {
                    "cve": str(item["cveID"]).upper(),
                    "vendor": item.get("vendorProject"),
                    "product": item.get("product"),
                    "name": item.get("vulnerabilityName"),
                    "date_added": item.get("dateAdded"),
                    "due_date": item.get("dueDate"),
                    "ransomware_use": item.get(
                        "knownRansomwareCampaignUse"
                    ),
                    "description": str(
                        item.get("shortDescription") or ""
                    )[:300],
                }
        return ok_result(
            SOURCE_ID,
            catalog,
            raw={
                "catalogVersion": payload.get("catalogVersion"),
                "count": payload.get("count", len(catalog)),
            },
        )

    def lookup(self, cve: str) -> SourceResult[dict[str, Any]]:
        """Una CVE: presente in KEV? punteggio EPSS?"""
        code = (cve or "").strip().upper()
        if not _CVE.match(code):
            return error_result(
                SOURCE_ID,
                "CVE non valida: formato atteso CVE-AAAA-NNNN "
                "(es. CVE-2021-44228)",
            )
        return self.check([code], query=code)

    def check(
        self, cves: Iterable[str], query: str | None = None
    ) -> SourceResult[dict[str, Any]]:
        """Arricchisce una lista di CVE con KEV + EPSS."""
        codes: list[str] = []
        for cve in cves:
            code = str(cve).strip().upper()
            if _CVE.match(code) and code not in codes:
                codes.append(code)
        codes = codes[: self.config.max_cves]
        if not codes:
            return ok_result(
                SOURCE_ID,
                {
                    "query": query,
                    "checked": [],
                    "known_exploited": [],
                    "count": 0,
                    "_note": "nessuna CVE valida da controllare in KEV/EPSS",
                },
            )
        catalog_result = self._catalog()
        if not catalog_result.ok or catalog_result.data is None:
            return catalog_result  # type: ignore[return-value]
        catalog = catalog_result.data
        epss = self._epss(codes)
        known = [
            {**catalog[code], **epss.get(code, {})}
            for code in codes
            if code in catalog
        ]
        data: dict[str, Any] = {
            "query": query,
            "checked": codes,
            "known_exploited": known,
            "count": len(known),
            "epss": epss,
            "catalog_version": (catalog_result.raw or {}).get(
                "catalogVersion"
            ),
            "_source": "CISA KEV (cisa.gov) + EPSS (api.first.org), senza chiave",
            "_note": _NOTE,
        }
        return ok_result(SOURCE_ID, data, raw=catalog_result.raw)


def _as_float(value: Any) -> float | None:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def kev_lookup(cve: str, http: HttpClient) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: CVE in KEV + EPSS."""
    return KevEpssSource(http).lookup(cve)


__all__ = ["KevEpssConfig", "KevEpssSource", "kev_lookup"]
