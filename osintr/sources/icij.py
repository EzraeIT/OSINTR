"""Client ICIJ Offshore Leaks (Panama/Pandora Papers, senza chiave).

L'ICIJ pubblica il database Offshore Leaks (Panama Papers, Paradise
Papers, Pandora Papers, Bahamas Leaks, Offshore Leaks) con una
Reconciliation API pubblica e gratuita (POST /api/v1/reconcile): dato
un nome restituisce i candidati con punteggio di somiglianza, tipo di
nodo (entita', officer, intermediary) e leak di provenienza.

Limiti onesti, da riportare sempre: e' dato da leak giornalistico, non
un registro ufficiale; comparire nel database NON prova un illecito
(disclaimer ICIJ) e i match per nome possono essere omonimi. Per il
verdetto conta solo un match forte (score >= 90) e vale +15 con
avvertenza omonimia esplicita; match piu' deboli sono informativi.
"""

from __future__ import annotations

import json
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    http_failure,
    ok_result,
    parse_json,
    post_bytes,
)

SOURCE_ID = "icij"
API_URL = "https://offshoreleaks.icij.org/api/v1/reconcile"
MAX_MATCHES = 10
STRONG_SCORE = 90.0

DISCLAIMER = (
    "Dato da leak giornalistico ICIJ (Panama/Pandora/Paradise Papers): "
    "comparire nel database non prova un illecito e il match per nome "
    "puo' essere un omonimo. Va corroborato con altre fonti."
)


@dataclass
class IcijConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_matches: int = MAX_MATCHES


@dataclass
class IcijSource:
    """Client ICIJ Offshore Leaks dietro il port HTTP iniettato."""

    http: HttpClient
    config: IcijConfig = field(default_factory=IcijConfig)

    def search(self, name: str) -> SourceResult[dict[str, Any]]:
        """Candidati Offshore Leaks per ``name`` (persona o societa')."""
        name = (name or "").strip()
        if not name:
            return error_result(SOURCE_ID, "nome non valido")
        body = urllib.parse.urlencode(
            {"queries": json.dumps({"q0": {"query": name}})}
        ).encode()
        response = post_bytes(
            self.http,
            API_URL,
            body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta ICIJ non valida")
        result = ((payload.get("q0") or {}).get("result")) or []
        matches: list[dict[str, Any]] = []
        for item in result[: self.config.max_matches]:
            if not isinstance(item, Mapping):
                continue
            types = item.get("types") or []
            matches.append(
                {
                    "id": item.get("id"),
                    "name": item.get("name"),
                    "description": item.get("description"),
                    "score": item.get("score"),
                    "match": bool(item.get("match")),
                    "type": (
                        types[0].get("name")
                        if types and isinstance(types[0], Mapping)
                        else None
                    ),
                }
            )
        # Dedupe per nome normalizzato+tipo (varianti indirizzo dello
        # stesso record non sono match multipli).
        deduped: dict[tuple[str, str], dict[str, Any]] = {}
        for m in matches:
            key = (
                re.sub(r"[^A-Z0-9]+", " ", str(m.get("name") or "").upper()).strip(),
                str(m.get("type") or ""),
            )
            prev = deduped.get(key)
            if prev is None or float(m.get("score") or 0) > float(prev.get("score") or 0):
                deduped[key] = m
        matches = sorted(
            deduped.values(),
            key=lambda m: -float(m.get("score") or 0),
        )

        def _tokens(value: Any) -> set[str]:
            text = unicodedata.normalize("NFKD", str(value or ""))
            text = "".join(c for c in text if not unicodedata.combining(c))
            return set(re.findall(r"[A-Za-z0-9]+", text.upper()))

        # Match forte (0.18.9): score>=90 o match=true, tipo non
        # Address, e nome completo: tutti i token lunghi (>=5) della
        # query presenti nel candidato. Un acronimo breve (QZX) da
        # solo non e' mai forte: omonimi ovunque, niente +15.
        query_long = {t for t in _tokens(name) if len(t) >= 5}
        def _is_strong(m: Mapping[str, Any]) -> bool:
            if str(m.get("type") or "").lower() == "address":
                return False
            score_ok = bool(m.get("match")) or (
                isinstance(m.get("score"), (int, float))
                and float(m["score"]) >= STRONG_SCORE)
            if not score_ok:
                return False
            candidate = _tokens(m.get("name"))
            if query_long:
                return query_long <= candidate
            return _tokens(name) == candidate

        for m in matches:
            m["match_strength"] = "strong" if _is_strong(m) else "weak"
        strong = [m for m in matches if m["match_strength"] == "strong"]
        data: dict[str, Any] = {
            "query": name,
            "matches": matches,
            "count": len(matches),
            "strong_count": len(strong),
            "strong_match": bool(strong),
            "_source": "offshoreleaks.icij.org (Reconciliation API, senza chiave)",
            "_note": DISCLAIMER,
        }
        return ok_result(SOURCE_ID, data, raw=payload)


def icij_search(name: str, http: HttpClient) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: candidati ICIJ Offshore Leaks per nome."""
    return IcijSource(http).search(name)


__all__ = ["IcijConfig", "IcijSource", "icij_search"]
