"""Client SEC EDGAR: societa' quotate USA (FININT, senza chiave).

EDGAR e' il registro pubblico dei documenti societari depositati alla
SEC (bilanci 10-K, trimestrali 10-Q, eventi 8-K, partecipazioni...).
Nessuna chiave: la SEC chiede solo uno User-Agent dichiarativo con
nome e contatto e un ritmo educato (max 10 richieste/secondo);
verificato dal vivo il 12 dicembre 2026.

Ricerca societa' per nome via ``browse-edgar`` (output Atom), poi
dettagli e documenti recenti via ``data.sec.gov/submissions``.

Limiti onesti: copre solo emittenti con obblighi SEC (quotate USA e
alcune straniere); l'assenza da EDGAR non prova nulla su una societa'
ordinaria o non USA. Omonimi possibili. Informativo (0 punti).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    response_text,
)

SOURCE_ID = "edgar"
SEARCH_URL = "https://www.sec.gov/cgi-bin/browse-edgar"
SUBMISSIONS_URL = "https://data.sec.gov/submissions/CIK{cik:010d}.json"
# User-Agent dichiarativo richiesto dalla policy SEC (nome + contatto).
USER_AGENT = "osintr Analista Carollo osintr@example.invalid"
MAX_COMPANIES = 10
MAX_FILINGS = 10
_ATOM = "{http://www.w3.org/2005/Atom}"


@dataclass
class EdgarConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_companies: int = MAX_COMPANIES
    max_filings: int = MAX_FILINGS


@dataclass
class EdgarSource:
    """Client SEC EDGAR dietro il port HTTP iniettato."""

    http: HttpClient
    config: EdgarConfig = field(default_factory=EdgarConfig)

    def _headers(self) -> dict[str, str]:
        # Niente Accept-Encoding gzip: il client HTTP del tool non
        # decomprime e la SEC risponderebbe con corpo compresso.
        return {"User-Agent": USER_AGENT}

    def search(self, name: str) -> SourceResult[dict[str, Any]]:
        """Societa' EDGAR il cui nome contiene ``name``."""
        text = (name or "").strip()
        if len(text) < 2:
            return error_result(
                SOURCE_ID, "nome societa' troppo corto: minimo 2 caratteri"
            )
        response = get_response(
            self.http,
            SEARCH_URL,
            headers=self._headers(),
            params={
                "action": "getcompany",
                "company": text,
                "type": "",
                "dateb": "",
                "owner": "include",
                "count": "40",
                "output": "atom",
            },
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        companies = _parse_atom(response_text(response))
        data: dict[str, Any] = {
            "query": text,
            "companies": companies[: self.config.max_companies],
            "count": min(len(companies), self.config.max_companies),
            "total": len(companies),
            "_source": "SEC EDGAR (sec.gov, senza chiave)",
            "_note": (
                "Solo emittenti con obblighi SEC: l'assenza da EDGAR "
                "non prova nulla su societa' non quotate o non USA. "
                "Possibili omonimi, incrociare con il CIK."
            ),
        }
        return ok_result(SOURCE_ID, data)

    def submissions(self, cik: int | str) -> SourceResult[dict[str, Any]]:
        """Profilo e documenti recenti dell'emittente con questo CIK."""
        try:
            number = int(str(cik).strip())
        except ValueError:
            return error_result(SOURCE_ID, "CIK non valido: serve un numero")
        if number <= 0:
            return error_result(SOURCE_ID, "CIK non valido: serve un numero")
        response = get_response(
            self.http,
            SUBMISSIONS_URL.format(cik=number),
            headers=self._headers(),
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta EDGAR non valida")
        recent = (payload.get("filings") or {}).get("recent") or {}
        forms = recent.get("form") or []
        dates = recent.get("filingDate") or []
        docs = recent.get("primaryDocument") or []
        accessions = recent.get("accessionNumber") or []
        filings = [
            {
                "form": forms[i] if i < len(forms) else None,
                "filing_date": dates[i] if i < len(dates) else None,
                "document": docs[i] if i < len(docs) else None,
                "accession": accessions[i] if i < len(accessions) else None,
            }
            for i in range(min(len(forms), self.config.max_filings))
        ]
        addresses = payload.get("addresses") or {}
        business = addresses.get("business") or {}
        data: dict[str, Any] = {
            "cik": number,
            "name": payload.get("name"),
            "tickers": payload.get("tickers") or [],
            "exchanges": payload.get("exchanges") or [],
            "sic": payload.get("sic"),
            "sic_description": payload.get("sicDescription"),
            "state_of_incorporation": payload.get("stateOfIncorporation"),
            "city": business.get("city"),
            "state": business.get("stateOrCountry"),
            "former_names": [
                item.get("name")
                for item in payload.get("formerNames") or []
                if isinstance(item, Mapping)
            ],
            "recent_filings": filings,
            "count": len(filings),
            "_source": "SEC EDGAR submissions (data.sec.gov, senza chiave)",
            "_note": (
                "Documenti depositati alla SEC dall'emittente: dati "
                "dichiarati dalla societa', da leggere nel documento "
                "originale prima di usarli come evidenza."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)


def _parse_atom(text: str) -> list[dict[str, Any]]:
    companies: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return companies
    for entry in root.iter(f"{_ATOM}entry"):
        info = entry.find(f".//{_ATOM}company-info")
        if info is None:
            # Formato alternativo: nome nel titolo, CIK nel link/id.
            title = entry.findtext(f"{_ATOM}title") or ""
            ident = entry.findtext(f"{_ATOM}id") or ""
            match = re.search(r"cik=(\d+)", ident, re.I)
            if title and match:
                companies.append(
                    {"name": title.strip(), "cik": int(match.group(1))}
                )
            continue

        def field_text(tag: str) -> str | None:
            value = info.findtext(f"{_ATOM}{tag}")
            return value.strip() if value and value.strip() else None

        cik_text = field_text("cik")
        companies.append(
            {
                "name": field_text("name"),
                "cik": int(cik_text) if cik_text and cik_text.isdigit() else None,
                "sic": field_text("sic"),
                "state": field_text("state"),
                "state_of_incorporation": field_text(
                    "state-of-incorporation"
                ),
            }
        )
    return companies


def edgar_search(name: str, http: HttpClient) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: societa' EDGAR per nome."""
    return EdgarSource(http).search(name)


__all__ = ["EdgarConfig", "EdgarSource", "edgar_search"]
