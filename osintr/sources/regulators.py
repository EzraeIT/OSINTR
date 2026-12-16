"""Registri dei regolatori finanziari UE (senza chiave).

Due file ufficiali ESMA del registro interim MiCA, aggiornati
settimanalmente e scaricabili senza chiave:

* ``CASPS.csv`` — prestatori di servizi per cripto-attivita'
  autorizzati/notificati ai sensi del MiCA (circa 430 righe).
* ``NCASP.csv`` — entita' segnalate dalle autorita' nazionali per
  servizi crypto senza autorizzazione (circa 220 righe; la maggior
  parte sono decisioni CONSOB, con i siti oscurati).

La CONSOB non pubblica un elenco interrogabile via API: le sue
decisioni crypto confluiscono nel file NCASP di ESMA con autorita'
"Commissione Nazionale per le Societa e la Borsa (CONSOB)", ed e'
quella la lista nera machine-readable che interroghiamo. I
comunicati CONSOB restano la fonte primaria da citare a mano.

Limiti onesti: il registro ESMA e' interim e alimentato dalle
autorita' nazionali con ritardo; l'assenza dal registro CASP non
prova un illecito (chi opera solo sul patrimonio proprio non ha
bisogno di autorizzazione), ma per chi offre servizi crypto ai
clienti nell'UE dal 1 luglio 2026 l'autorizzazione CASP e'
obbligatoria. La presenza in NCASP e' invece un provvedimento di
un'autorita': segnale forte.
"""

from __future__ import annotations

import csv
import io
import copy
import re
import threading
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urlparse

from ..analysis.watchlist import assess_watchlist_candidate
from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    response_text,
)

SOURCE_ID = "regulators"
CASPS_URL = "https://www.esma.europa.eu/sites/default/files/2024-12/CASPS.csv"
NCASP_URL = "https://www.esma.europa.eu/sites/default/files/2024-12/NCASP.csv"
MAX_MATCHES = 10


@dataclass
class RegulatorsConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_matches: int = MAX_MATCHES


def _norm(value: str) -> str:
    text = unicodedata.normalize("NFKD", value or "")
    text = "".join(c for c in text if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def _host(value: str) -> str:
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    return (parsed.hostname or "").removeprefix("www.").rstrip(".")


def _row_match_basis(row: Mapping[str, str], query_norm: str, query_host: str) -> str:
    websites = " ".join(
        str(row.get(key) or "")
        for key in ("ae_website", "ae_website_platform")
    )
    if query_host:
        hosts = {_host(part) for part in re.split(r"[|;\s]+", websites) if part}
        if query_host in hosts:
            return "domain_exact"
    if query_norm and len(query_norm) >= 4:
        names = _norm(
            " ".join(
                str(row.get(key) or "")
                for key in ("ae_lei_name", "ae_commercial_name")
            )
        )
        # Match su nome intero; sequenza di parole solo per query di
        # almeno due parole o lunghe: "bank" da solo non deve
        # agganciare ogni banca del registro.
        if query_norm == names:
            return "name_exact"
        if (" " in query_norm or len(query_norm) >= 8) and (
            f" {query_norm} " in f" {names} "
        ):
            return "name_substring"
        if query_host and _norm(query_host.split(".")[0]) == names:
            return "domain_label"
    return ""


def _row_matches(row: Mapping[str, str], query_norm: str, query_host: str) -> bool:
    return bool(_row_match_basis(row, query_norm, query_host))


def _public_row(
    row: Mapping[str, str], kind: str, *, query: str = "",
    match_basis: str = "",
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": (row.get("ae_lei_name") or "").strip(),
        "commercial_name": (row.get("ae_commercial_name") or "").strip(),
        "authority": (row.get("ae_competentAuthority") or "").strip(),
        "home_member_state": (row.get("ae_homeMemberState") or "").strip(),
        "website": (row.get("ae_website") or "").strip(),
        "lei": (row.get("ae_lei") or "").strip(),
    }
    out["match_basis"] = match_basis
    assessment = assess_watchlist_candidate(
        query,
        {
            "name": out["name"] or out["commercial_name"],
            "aliases": [out["commercial_name"]],
            "category": "watchlist",
            "type": "organizzazione",
            "countries": [out["home_member_state"]],
            "identifiers": (
                [{"type": "lei", "value": out["lei"]}] if out["lei"] else []
            ),
        },
        entity_type="organizzazione",
    )
    if match_basis == "domain_exact":
        assessment = {
            **assessment, "classification": "corroborated",
            "match_strength": "corroborated", "points": 40,
            "corroboration": [*assessment["corroboration"], "dominio esatto"],
        }
    elif match_basis in {"name_substring", "domain_label"}:
        assessment = {
            **assessment, "classification": "weak_homonymy",
            "match_strength": "weak_homonymy", "points": 0,
        }
    elif assessment["classification"] in {"probable", "corroborated"}:
        assessment = {**assessment, "points": 40}
    elif assessment["classification"] == "possible":
        assessment = {**assessment, "points": 20}
    out["assessment"] = assessment
    if kind == "authorized":
        out["authorization_date"] = (
            row.get("ac_authorisationNotificationDate") or ""
        ).strip()
        out["authorization_end_date"] = (
            row.get("ac_authorisationEndDate") or ""
        ).strip()
        out["services"] = (row.get("ac_serviceCode") or "").strip()[:400]
    else:
        out["decision_date"] = (row.get("ae_decision_date") or "").strip()
        out["reason"] = (row.get("ae_reason") or "").strip()[:400]
    return out


@dataclass
class RegulatorsSource:
    """Client registri ESMA/CONSOB dietro il port HTTP iniettato."""

    http: HttpClient
    config: RegulatorsConfig = field(default_factory=RegulatorsConfig)
    _cache: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    _lock: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False
    )

    def _load(self, url: str) -> list[dict[str, str]] | SourceResult:
        # Lock sull'intero load: due thread non scaricano due volte lo
        # stesso registro; copie difensive contro mutazioni del caller.
        with self._lock:
            return self._load_locked(url)

    def _load_locked(self, url: str) -> list[dict[str, str]] | SourceResult:
        if url in self._cache:
            return copy.deepcopy(self._cache[url])
        response = get_response(self.http, url)
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        text = response_text(response)
        try:
            rows = list(csv.DictReader(io.StringIO(text.lstrip("\ufeff"))))
        except csv.Error as exc:
            return error_result(
                SOURCE_ID, f"registro ESMA non leggibile (CSV): {exc}"
            )
        if not rows or "ae_lei_name" not in (rows[0] or {}):
            return error_result(
                SOURCE_ID,
                "registro ESMA scaricato ma formato inatteso: "
                "colonne ae_* assenti, verifica manuale su esma.europa.eu",
            )
        self._cache[url] = copy.deepcopy(rows)
        return rows

    def search(self, query: str) -> SourceResult[dict[str, Any]]:
        """Cerca dominio o ragione sociale in CASP autorizzati e NCASP."""
        query = (query or "").strip()
        if not query:
            return error_result(SOURCE_ID, "nome o dominio non valido")
        query_host = _host(query) if "." in query and " " not in query else ""
        query_norm = _norm(query_host.split(".")[0] if query_host else query)
        authorized_rows = self._load(CASPS_URL)
        if isinstance(authorized_rows, SourceResult):
            return authorized_rows
        non_compliant_rows = self._load(NCASP_URL)
        if isinstance(non_compliant_rows, SourceResult):
            return non_compliant_rows
        authorized = [
            _public_row(
                row, "authorized", query=query,
                match_basis=_row_match_basis(row, query_norm, query_host),
            )
            for row in authorized_rows
            if _row_matches(row, query_norm, query_host)
        ][: self.config.max_matches]
        non_compliant = [
            _public_row(
                row, "non_compliant", query=query,
                match_basis=_row_match_basis(row, query_norm, query_host),
            )
            for row in non_compliant_rows
            if _row_matches(row, query_norm, query_host)
        ][: self.config.max_matches]
        consob = [
            row
            for row in non_compliant
            if "CONSOB" in row["authority"].upper()
        ]
        data: dict[str, Any] = {
            "query": query,
            "authorized_casp": authorized,
            "authorized_count": len(authorized),
            "non_compliant": non_compliant,
            "non_compliant_count": len(non_compliant),
            "consob_warnings": consob,
            "register_rows": {
                "casp_authorized": len(authorized_rows),
                "non_compliant": len(non_compliant_rows),
            },
            "_source": (
                "ESMA interim MiCA register (CASPS.csv + NCASP.csv, "
                "aggiornato settimanalmente; le righe CONSOB in NCASP "
                "sono le decisioni di oscuramento crypto della CONSOB)"
            ),
            "_note": (
                "Assenza dal registro CASP: non prova un illecito (chi "
                "opera solo sul patrimonio proprio non serve "
                "autorizzazione), ma dal 1 luglio 2026 i servizi "
                "crypto ai clienti nell'UE richiedono autorizzazione "
                "CASP MiCA. Presenza in NCASP/CONSOB: provvedimento "
                "di un'autorita' nazionale."
            ),
        }
        return ok_result(SOURCE_ID, data)


def regulators_search(
    query: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: ricerca nei registri ESMA/CONSOB."""
    return RegulatorsSource(http).search(query)


__all__ = ["RegulatorsConfig", "RegulatorsSource", "regulators_search"]
