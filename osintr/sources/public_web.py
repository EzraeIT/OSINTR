"""Passive public-web providers: search engines, Telegram previews and IntelX."""

from __future__ import annotations

import html
import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    post_bytes,
    response_status,
    response_text,
    skipped_result,
)


SEARCH_HEADERS = {"User-Agent": "osintr/1.0", "Accept": "text/html, */*"}


@dataclass(frozen=True)
class PublicWebConfig:
    intelx_api_key: str | None = None
    max_results: int = 5
    max_retries: int = 2
    retry_delay: float = 0.0
    user_agent: str = "osintr/1.0"


def _headers(config: PublicWebConfig) -> dict[str, str]:
    return {**SEARCH_HEADERS, "User-Agent": config.user_agent}


def _clean_title(value: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", value)).strip()


def _parse_results(text: str, pattern: str, max_results: int) -> list[dict[str, str]]:
    matches = re.findall(pattern, text, re.DOTALL)
    return [
        {"title": _clean_title(title), "url": html.unescape(url)}
        for url, title in matches[:max_results]
    ]


@dataclass
class PublicWebSources:
    http: HttpClient
    config: PublicWebConfig = field(default_factory=PublicWebConfig)

    def search(
        self, query: str, max_results: int | None = None
    ) -> SourceResult[dict[str, Any]]:
        result = self._search(query, max_results)
        match = re.match(r"\s*site:(\S+)", query)
        data = result.data
        if match is None or not isinstance(data, dict) or "results" not in data:
            return result
        host = match.group(1).lower().rstrip("/")
        def _item_host(item: Any) -> str:
            try:
                return (
                    urllib.parse.urlsplit(item.get("url", "")).hostname or ""
                ).lower()
            except (ValueError, AttributeError):
                return ""

        kept = [
            item
            for item in data["results"]
            if _item_host(item) == host or _item_host(item).endswith("." + host)
        ]
        dropped = len(data["results"]) - len(kept)
        if dropped:
            data["results"] = kept
            data["count"] = len(kept)
            data["_note"] = (
                f"{dropped} risultati estranei a {host} scartati: il motore ha ignorato "
                "l'operatore site:"
            )
        return result

    def _search(
        self, query: str, max_results: int | None = None
    ) -> SourceResult[dict[str, Any]]:
        source_id = "web_search"
        limit = max_results or self.config.max_results
        headers = _headers(self.config)
        last_error = "nessuna risposta dal motore di ricerca"

        for attempt in range(self.config.max_retries + 1):
            try:
                body = urllib.parse.urlencode({"q": query}).encode("utf-8")
                response = post_bytes(
                    self.http,
                    "https://html.duckduckgo.com/html/",
                    body,
                    headers={
                        **headers,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                if response_status(response) == 200:
                    results = _parse_results(
                        response_text(response),
                        r'class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>',
                        limit,
                    )
                    return ok_result(
                        source_id,
                        {
                            "query": query,
                            "results": results,
                            "count": len(results),
                            "_source": "html.duckduckgo.com",
                        },
                    )
                last_error = f"DuckDuckGo (html) status {response_status(response)}"
                # 429: mai retry immediato sullo stesso motore, si passa
                # al fallback. 202/503 transitori: attesa con backoff
                # anche se retry_delay e' 0 (niente raffica immediata).
                if response_status(response) not in (202, 503):
                    break
            except Exception as exc:
                last_error = str(exc)
            if attempt < self.config.max_retries:
                delay = self.config.retry_delay or 0.5
                time.sleep(delay * (2**attempt))

        try:
            response = get_response(
                self.http,
                "https://lite.duckduckgo.com/lite/",
                headers=headers,
                params={"q": query},
            )
            if response_status(response) == 200:
                results = _parse_results(
                    response_text(response),
                    r'class="result-link"[^>]*href="([^"]+)"[^>]*>(.*?)</a>',
                    limit,
                )
                return ok_result(
                    source_id,
                    {
                        "query": query,
                        "results": results,
                        "count": len(results),
                        "_source": "lite.duckduckgo.com (fallback)",
                    },
                )
            last_error = (
                f"{last_error} | DuckDuckGo (lite) status {response_status(response)}"
            )
        except Exception as exc:
            last_error = f"{last_error} | lite fallback: {exc}"

        try:
            response = get_response(
                self.http,
                "https://www.bing.com/search",
                headers=headers,
                params={"q": query},
            )
            if response_status(response) == 200:
                results = _parse_results(
                    response_text(response),
                    r'<li class="b_algo"[^>]*>.*?<h2[^>]*><a href="([^"]+)"[^>]*>(.*?)</a>',
                    limit,
                )
                return ok_result(
                    source_id,
                    {
                        "query": query,
                        "results": results,
                        "count": len(results),
                        "_source": "bing.com (fallback)",
                    },
                )
            last_error = f"{last_error} | Bing status {response_status(response)}"
        except Exception as exc:
            last_error = f"{last_error} | Bing fallback: {exc}"
        return error_result(source_id, last_error, data={"query": query})

    def telegram(self, target: str) -> SourceResult[dict[str, Any]]:
        source_id = "telegram"
        search = self.search(f'site:t.me "{target}"', max_results=8)
        candidate = re.sub(r"^https?://", "", target).split(".")[0].lstrip("@").strip()
        direct: dict[str, Any] = {}
        if candidate and re.fullmatch(r"[A-Za-z0-9_]{3,32}", candidate):
            response = get_response(
                self.http, f"https://t.me/{candidate}", headers=_headers(self.config)
            )
            if 200 <= response_status(response) < 300:
                text = response_text(response)
                exists = "tgme_page_title" in text or (
                    response_status(response) == 200 and "og:title" in text
                )
                direct = {
                    "checked_handle": candidate,
                    "url": f"https://t.me/{candidate}",
                    "page_found": exists,
                    "_note": "verifica euristica sulla pagina pubblica di preview, non conferma univoca",
                }
                if exists:
                    title = re.search(
                        r'<meta property="og:title" content="([^"]+)"', text
                    )
                    description = re.search(
                        r'<meta property="og:description" content="([^"]+)"', text
                    )
                    image = re.search(
                        r'<meta property="og:image" content="([^"]+)"', text
                    )
                    members = re.search(
                        r"(\d[\d,.]*)\s*(?:members|subscribers|iscritti|membri)",
                        text,
                        re.IGNORECASE,
                    )
                    direct.update(
                        {
                            "channel_title": html.unescape(title.group(1))
                            if title
                            else None,
                            "channel_description": html.unescape(description.group(1))
                            if description
                            else None,
                            "has_profile_image": bool(image),
                            "members_hint": members.group(1) if members else None,
                        }
                    )
            else:
                direct = {"error": f"Telegram status {response_status(response)}"}
        data = {"search_results": search.data, "direct_handle_check": direct}
        if search.status.status == "error":
            return error_result(
                source_id, search.status.error or "Telegram search failed", data=data
            )
        return ok_result(source_id, data)

    def intelligence_x(self, query: str) -> SourceResult[dict[str, Any]]:
        source_id = "intelligence_x"
        if not self.config.intelx_api_key:
            reason = "INTELX_API_KEY non configurata"
            return skipped_result(source_id, reason, data={"skipped": reason})
        headers = {
            "x-key": self.config.intelx_api_key,
            "User-Agent": self.config.user_agent,
        }
        search_payload = {"term": query, "maxresults": 10, "media": 0, "sort": 2}
        response = post_bytes(
            self.http,
            "https://free.intelx.io/intelligent/search",
            json.dumps(search_payload).encode("utf-8"),
            headers={**headers, "Content-Type": "application/json"},
        )
        failure: SourceResult[Any] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            search_data = parse_json(response)
            search_id = search_data.get("id")
            if not search_id:
                return error_result(
                    source_id, "IntelligenceX non ha restituito un id di ricerca valido"
                )
            # IntelX risponde "records": null e status 3 finche' la ricerca e' in
            # corso: si riprova qualche volta invece di iterare su None.
            records_data: dict[str, Any] = {}
            records: list[Any] = []
            for attempt in range(4):
                results_response = get_response(
                    self.http,
                    "https://free.intelx.io/intelligent/search/result",
                    headers=headers,
                    params={"id": search_id, "limit": 10},
                )
                failure = http_failure(source_id, results_response)
                if failure is not None:
                    return failure
                records_data = parse_json(results_response)
                records = records_data.get("records") or []
                if records or records_data.get("status") != 3 or attempt == 3:
                    break
                time.sleep(1.0)
            results = [
                {
                    "name": record.get("name"),
                    "date": record.get("date"),
                    "bucket": record.get("bucket"),
                    "media_type": record.get("media"),
                }
                for record in records
            ]
            return ok_result(
                source_id,
                {
                    "query": query,
                    "count": len(results),
                    "results": results,
                    "_note": "Copertura parziale (tier gratuito limitato) - assenza di risultati non è una garanzia.",
                },
                raw={"search": search_data, "results": records_data},
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))


PublicWebAdapter = PublicWebSources
web_search_engine = PublicWebSources.search
run_telegram_search = PublicWebSources.telegram
run_intelx = PublicWebSources.intelligence_x
