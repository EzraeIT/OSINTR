"""Client Arctic Shift: archivio Reddit per username (senza chiave).

Arctic Shift archivia post e commenti Reddit pubblici e li rende
cercabili per autore senza chiave. Utile per collegare uno username a
contenuti pubblici (subreddit frequentati, temi, date di attivita').

Limiti onesti: stesso username non prova stessa persona (omonimia tra
piattaforme e dentro Reddit); l'archivio puo' essere incompleto e i
contenuti cancellati possono restare o sparire. Informativo per il
verdetto (0 punti), come Maigret/Sherlock.
"""

from __future__ import annotations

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
)

SOURCE_ID = "arcticshift"
API_BASE = "https://arctic-shift.photon-reddit.com/api"
MAX_ITEMS = 25


@dataclass
class ArcticShiftConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_items: int = MAX_ITEMS


@dataclass
class ArcticShiftSource:
    """Client Arctic Shift dietro il port HTTP iniettato."""

    http: HttpClient
    config: ArcticShiftConfig = field(default_factory=ArcticShiftConfig)

    def _fetch(
        self, kind: str, username: str
    ) -> list[dict[str, Any]] | SourceResult:
        response = get_response(
            self.http,
            f"{API_BASE}/{kind}/search",
            params={"author": username, "limit": self.config.max_items},
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta Arctic Shift non valida")
        items: list[dict[str, Any]] = []
        for item in payload.get("data") or []:
            if not isinstance(item, Mapping):
                continue
            items.append(
                {
                    "id": item.get("id"),
                    "subreddit": item.get("subreddit"),
                    "title": item.get("title"),
                    "created_utc": item.get("created_utc"),
                    "score": item.get("score"),
                    "permalink": item.get("permalink"),
                }
            )
        return items

    def lookup(self, username: str) -> SourceResult[dict[str, Any]]:
        """Post e commenti pubblici Reddit di ``username``."""
        username = (username or "").strip().lstrip("u/").strip()
        if not username:
            return error_result(SOURCE_ID, "username non valido")
        posts = self._fetch("posts", username)
        if isinstance(posts, SourceResult):
            return posts
        comments = self._fetch("comments", username)
        if isinstance(comments, SourceResult):
            comments = []
        subreddits = sorted(
            {
                str(item["subreddit"])
                for item in posts + comments
                if item.get("subreddit")
            }
        )
        data: dict[str, Any] = {
            "username": username,
            "posts": posts,
            "posts_count": len(posts),
            "comments_count": len(comments),
            "subreddits": subreddits[:30],
            "_source": "arctic-shift.photon-reddit.com (archivio Reddit, senza chiave)",
            "_note": (
                "Stesso username non prova stessa persona (omonimia); "
                "archivio pubblico potenzialmente incompleto."
            ),
        }
        return ok_result(SOURCE_ID, data)


def arcticshift_lookup(
    username: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: attivita' Reddit pubblica di uno username."""
    return ArcticShiftSource(http).lookup(username)


__all__ = ["ArcticShiftConfig", "ArcticShiftSource", "arcticshift_lookup"]
