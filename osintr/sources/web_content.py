"""HTTP-backed content sources: page crawl, media metadata, email and profile checks.

All requests go through the injected ``HttpClient`` (SSRF-safe, per-hop
validation). Optional libraries (``pypdf``, ``exifread``) are imported lazily so
a missing library yields an explicit ``skipped``/``error`` status instead of a
silent empty result.
"""

from __future__ import annotations

import hashlib
import html as html_lib
import random
import re
from dataclasses import dataclass, field
from io import BytesIO
from typing import Any, Mapping
from urllib.parse import quote, urlsplit

from ..analysis.content import (
    COMMON_ADDITIONAL_PATHS,
    extract_company_ids,
    extract_crypto_addresses,
    extract_emails_clean,
    extract_page_assets,
    extract_phone_numbers,
    extract_social_media_links,
    generate_reverse_image_search_links,
    is_junk_email,
)
from ..analysis.watchlist import assess_watchlist_matches
from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    response_status,
    response_text,
    skipped_result,
)

# User-Agent rotanti per le richieste a DuckDuckGo (riduce probabilità di rate-limit/blocchi)
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
]


def random_headers(rng: random.Random | None = None) -> dict[str, str]:
    chooser = rng or random
    return {"User-Agent": chooser.choice(USER_AGENTS)}


BASIC_USERNAME_PLATFORMS = {
    "GitHub": "https://github.com/{u}",
    "Reddit": "https://www.reddit.com/user/{u}/about.json",
    "X (Twitter)": "https://x.com/{u}",
    "Instagram": "https://www.instagram.com/{u}/",
    "TikTok": "https://www.tiktok.com/@{u}",
}


# Formati immagine che il parser EXIF locale (solo JPEG) non legge:
# vanno dichiarati come skip per-file, mai come errore globale che
# perde l'intera sezione media (caso reale: logo .png/.svg).
_NON_JPEG_FORMATS = {
    ".png": "PNG",
    ".gif": "GIF",
    ".webp": "WebP",
    ".svg": "SVG",
    ".bmp": "BMP",
    ".tif": "TIFF",
    ".tiff": "TIFF",
    ".avif": "AVIF",
    ".ico": "ICO",
    ".heic": "HEIC",
    ".heif": "HEIF",
}


def _image_format_from_url(url: str) -> str | None:
    path = str(url or "").split("?", 1)[0].split("#", 1)[0].lower()
    for suffix, label in _NON_JPEG_FORMATS.items():
        if path.endswith(suffix):
            return label
    return None


def _image_format_from_bytes(body: bytes) -> str | None:
    """Formato dai magic byte (None se JPEG o sconosciuto)."""
    if body.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if body.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"
    if body.startswith(b"RIFF") and body[8:12] == b"WEBP":
        return "WebP"
    if body.startswith(b"BM"):
        return "BMP"
    if body.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF"
    head = body[:512].lstrip().lower()
    if head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head):
        return "SVG"
    if len(body) >= 12 and body[4:8] == b"ftyp" and body[8:12] in (
        b"avif", b"avis", b"heic", b"heix", b"mif1",
    ):
        return "AVIF/HEIC"
    return None


@dataclass(frozen=True)
class WebContentConfig:
    user_agent: str = "Mozilla/5.0 (compatible; osint-recon/1.0)"
    max_pages: int = 5
    trade_gov_api_key: str | None = None


@dataclass
class WebContentSources:
    http: HttpClient
    config: WebContentConfig = field(default_factory=WebContentConfig)

    def _headers(self) -> dict[str, str]:
        return {"User-Agent": self.config.user_agent}

    # -- site crawl ---------------------------------------------------
    def crawl_additional_pages(
        self, domain: str, max_pages: int | None = None
    ) -> SourceResult[dict[str, Any]]:
        limit = self.config.max_pages if max_pages is None else max_pages
        found_pages: list[str] = []
        emails: set[str] = set()
        phones: set[str] = set()
        crypto: dict[str, set[str]] = {
            "bitcoin": set(),
            "ethereum": set(),
            "tron": set(),
        }
        company: dict[str, set[str]] = {"cnpj": set(), "piva": set()}
        images: set[str] = set()
        pdfs: set[str] = set()
        social: dict[str, set[str]] = {}
        failures: list[str] = []
        tried = 0
        for path in COMMON_ADDITIONAL_PATHS:
            if tried >= limit:
                break
            for scheme in ("https", "http"):
                url = f"{scheme}://{domain}{path}"
                response = get_response(self.http, url, headers=self._headers())
                status = response_status(response)
                if status == 0:
                    failures.append(f"{url}: {getattr(response, 'error', '')}")
                    continue
                if status != 200:
                    continue
                tried += 1
                found_pages.append(url)
                text = response_text(response)
                from ..optional_libs import extract_html_contacts

                html_contacts = extract_html_contacts(text, url)
                emails.update(extract_emails_clean(text))
                emails.update(
                    email
                    for email in html_contacts["emails"]
                    if not is_junk_email(email)
                )
                phones.update(extract_phone_numbers(text))
                phones.update(html_contacts["phones"])
                page_crypto = extract_crypto_addresses(text)
                for key in crypto:
                    crypto[key].update(page_crypto.get(key, []))
                ids = extract_company_ids(text)
                for key in company:
                    company[key].update(ids.get(key, []))
                page_images, page_pdfs = extract_page_assets(url, text)
                images.update(page_images)
                pdfs.update(page_pdfs)
                for platform, handles in extract_social_media_links(text).items():
                    social.setdefault(platform, set()).update(handles)
                break
        data = {
            "pages_checked": tried,
            "pages_found": found_pages,
            "emails_found": sorted(emails),
            "phones_found": sorted(phones),
            "crypto_found": {k: sorted(v) for k, v in crypto.items() if v},
            "company_ids_found": {k: sorted(v) for k, v in company.items() if v},
            "image_urls_found": sorted(images)[:10],
            "pdf_urls_found": sorted(pdfs)[:5],
            "social_links_found": {k: sorted(v) for k, v in social.items()},
        }
        if failures:
            reasons = []
            for failure in failures:
                reason = failure.split(": ", 1)[-1].strip()
                reason = reason.replace("Il servizio il servizio", "Il sito")
                if reason and reason not in reasons:
                    reasons.append(reason)
            summary = (
                "Pagine aggiuntive non raggiungibili: "
                + "; ".join(reasons[:2])
                + f" ({len(failures)} tentativi)"
            )
            data["_errors"] = [summary]
            if not found_pages:
                return error_result("additional_pages", summary, data=data)
        return ok_result("additional_pages", data)

    # -- media -------------------------------------------------------------
    def _get_media_with_retry(self, url: str):
        """GET media con un solo retry prudente su transitori (0/5xx)."""
        response = get_response(self.http, url, headers=self._headers())
        status = response_status(response)
        if status == 0 or 500 <= status < 600:
            retry = get_response(self.http, url, headers=self._headers())
            # Usa il retry solo se e' migliorato o comunque risponde:
            # mai perdere la prima risposta per una seconda peggiore.
            if response_status(retry) != 0 or status == 0:
                return retry
        return response

    def pdf_metadata(self, url: str) -> SourceResult[dict[str, Any]]:
        source_id = "pdf_metadata"
        try:
            import pypdf
        except ImportError:
            return skipped_result(source_id, "libreria 'pypdf' non installata")
        response = self._get_media_with_retry(url)
        failure = http_failure(source_id, response, data={"url": url})
        if failure is not None:
            return failure
        try:
            reader = pypdf.PdfReader(BytesIO(response.body))
            meta: Any = reader.metadata or {}
            return ok_result(
                source_id,
                {
                    "url": url,
                    "author": meta.get("/Author"),
                    "creator": meta.get("/Creator"),
                    "producer": meta.get("/Producer"),
                    "creation_date": str(meta.get("/CreationDate"))
                    if meta.get("/CreationDate")
                    else None,
                    "modification_date": str(meta.get("/ModDate"))
                    if meta.get("/ModDate")
                    else None,
                    "page_count": len(reader.pages),
                },
            )
        except Exception as exc:
            return error_result(source_id, str(exc), data={"url": url})

    def image_metadata(self, url: str) -> SourceResult[dict[str, Any]]:
        source_id = "image_metadata"
        # Formato non-JPEG noto dall'URL: skip dichiarato per-file,
        # senza scaricare e senza errore (l'EXIF locale legge JPEG;
        # PNG/SVG/WebP di un sito sono normali, non un guasto).
        declared = _image_format_from_url(url)
        if declared is not None:
            reason = (
                f"formato {declared} non JPEG: estrazione EXIF locale "
                "saltata per questo file (supporta JPEG); gli altri "
                "media vengono comunque processati"
            )
            return skipped_result(
                source_id,
                reason,
                data={
                    "url": url,
                    "format": declared,
                    "skipped": True,
                    "has_exif": None,
                    "_note": reason,
                },
            )
        # Parser EXIF locale in Python puro (osintr.media.exif_local):
        # funziona anche senza 'exifread' e condivide la logica con i
        # file locali; exifread resta solo come ripiego interno.
        from ..media.exif_local import extract_exif_from_bytes

        response = self._get_media_with_retry(url)
        failure = http_failure(source_id, response, data={"url": url})
        if failure is not None:
            return failure
        # Magic byte: un .jpg dichiarato che in realta' e' PNG/WebP
        # e' uno skip di formato, non un errore di parsing.
        sniffed = _image_format_from_bytes(response.body or b"")
        if sniffed is not None:
            reason = (
                f"contenuto {sniffed} non JPEG (dai magic byte): "
                "estrazione EXIF locale saltata per questo file; gli "
                "altri media vengono comunque processati"
            )
            return skipped_result(
                source_id,
                reason,
                data={
                    "url": url,
                    "format": sniffed,
                    "skipped": True,
                    "has_exif": None,
                    "_note": reason,
                },
            )
        try:
            result: dict[str, Any] = {"url": url}
            result.update(extract_exif_from_bytes(response.body))
            return ok_result(source_id, result)
        except ValueError as exc:
            if "nessun metadato EXIF" in str(exc):
                return ok_result(
                    source_id,
                    {
                        "url": url,
                        "has_exif": False,
                        "_note": "nessun metadato EXIF presente (comune per immagini già ripulite da social/CMS)",
                    },
                )
            if "non è un'immagine JPEG" in str(exc) or "non e' un'immagine JPEG" in str(exc):
                reason = (
                    "file non JPEG: estrazione EXIF locale saltata per "
                    "questo file; gli altri media vengono comunque "
                    "processati"
                )
                return skipped_result(
                    source_id,
                    reason,
                    data={
                        "url": url,
                        "format": "non-JPEG",
                        "skipped": True,
                        "has_exif": None,
                        "_note": reason,
                    },
                )
            return error_result(source_id, str(exc), data={"url": url})
        except Exception as exc:
            return error_result(source_id, str(exc), data={"url": url})

    def local_image_metadata(self, path: str) -> SourceResult[dict[str, Any]]:
        """EXIF di un file immagine locale fornito dall'utente.

        Stesso formato di :meth:`image_metadata`, con ``"file"`` al
        posto di ``"url"``. File assente o non valido -> errore in
        italiano; immagine senza EXIF -> ok con ``has_exif: False``.
        """
        source_id = "local_image_metadata"
        from ..media.exif_local import extract_exif_from_file

        try:
            return ok_result(source_id, extract_exif_from_file(path))
        except ValueError as exc:
            if "nessun metadato EXIF" in str(exc):
                return ok_result(
                    source_id,
                    {
                        "file": path,
                        "has_exif": False,
                        "_note": "nessun metadato EXIF presente nel file",
                    },
                )
            return error_result(source_id, str(exc), data={"file": path})
        except Exception as exc:
            return error_result(source_id, str(exc), data={"file": path})

    def media_analysis(
        self, additional_pages: Mapping[str, Any]
    ) -> SourceResult[dict[str, Any]]:
        """Metadati media per-file: uno skip/errore non perde la sezione.

        Formati non-JPEG = skip dichiarato per file. Se almeno un
        media e' processato (ok) o saltato con motivo dichiarato, la
        sezione e' ok con ``_errors`` parziali elencati; errore
        globale solo se TUTTI i media tentati sono falliti davvero.
        """
        images = list(additional_pages.get("image_urls_found", []))
        pdfs = list(additional_pages.get("pdf_urls_found", []))
        pdf_results = [self.pdf_metadata(u) for u in pdfs[:3]]
        image_results = [self.image_metadata(u) for u in images[:5]]
        all_results = [*pdf_results, *image_results]
        skipped = [
            {
                "url": (r.data or {}).get("url") if isinstance(r.data, Mapping) else None,
                "format": (r.data or {}).get("format") if isinstance(r.data, Mapping) else None,
                "reason": r.status.reason,
            }
            for r in all_results
            if r.status.status == "skipped"
        ]
        errors = [
            r.status.error
            for r in all_results
            if r.status.status == "error" and r.status.error
        ]
        data: dict[str, Any] = {
            "reverse_image_search_links": generate_reverse_image_search_links(images),
            "pdf_metadata": [r.to_dict() for r in pdf_results],
            "image_metadata": [r.to_dict() for r in image_results],
            "skipped_media": skipped,
            "processed_count": sum(
                1 for r in all_results if r.status.status == "ok"
            ),
            "skipped_count": len(skipped),
            "error_count": len(errors),
        }
        if skipped:
            data["_note"] = (
                f"{len(skipped)} media saltati con motivo dichiarato "
                "(formato non JPEG o libreria assente): vedi "
                "skipped_media; gli altri media sono stati processati"
            )
        if errors:
            data["_errors"] = errors
            partial = data["processed_count"] > 0 or bool(skipped)
            if not partial:
                return error_result(
                    "media_analysis",
                    "tutti i media tentati sono falliti: "
                    + "; ".join(errors[:3]),
                    data=data,
                )
            data["_partial"] = True
        return ok_result("media_analysis", data)

    # -- email -------------------------------------------------------------
    def gravatar(self, email: str) -> SourceResult[dict[str, Any]]:
        source_id = "gravatar"
        digest = hashlib.md5(  # nosec B324 - Gravatar protocol requires MD5
            email.strip().lower().encode(), usedforsecurity=False
        ).hexdigest()
        response = get_response(
            self.http,
            f"https://www.gravatar.com/{digest}.json",
            headers=self._headers(),
        )
        if response_status(response) == 404:
            return ok_result(source_id, {"found": False})
        failure: SourceResult[dict[str, Any]] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            profile = (payload.get("entry") or [{}])[0]
            return ok_result(
                source_id,
                {
                    "found": True,
                    "display_name": profile.get("displayName"),
                    "profile_url": profile.get("profileUrl"),
                    "about_me": profile.get("aboutMe"),
                    "accounts_linked": [
                        a.get("url") for a in profile.get("accounts", [])
                    ],
                },
                raw=payload,
            )
        except (AttributeError, IndexError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def github_email(self, email: str) -> SourceResult[dict[str, Any]]:
        source_id = "github_email"
        response = get_response(
            self.http,
            "https://github.com/signup_check/email",
            headers=self._headers(),
            params={"value": email},
        )
        status = response_status(response)
        if status in (200, 422):
            text = response_text(response).lower()
            return ok_result(
                source_id,
                {
                    "likely_registered": "already" in text or "taken" in text,
                    "raw_status": status,
                    "_note": "tecnica sperimentale, potrebbe rompersi in futuro",
                },
            )
        return error_result(
            source_id,
            f"status {status}" if status else "richiesta HTTP bloccata",
            data={"_note": "endpoint potrebbe essere cambiato"},
        )

    def breaches(self, email: str) -> SourceResult[dict[str, Any]]:
        source_id = "breaches"
        response = get_response(
            self.http,
            f"https://api.xposedornot.com/v1/check-email/{email}",
            headers=self._headers(),
        )
        status = response_status(response)
        if status == 429:
            return error_result(
                source_id, "rate limit XposedOrNot raggiunto, riprova più tardi"
            )
        if status == 404:
            # XposedOrNot answers 404 for an address with no known breach.
            return ok_result(
                source_id,
                {
                    "found_in_breaches": False,
                    "breach_count": 0,
                    "breach_names": [],
                    "_source": "XposedOrNot (gratuito, copertura parziale rispetto a servizi a pagamento)",
                },
            )
        failure: SourceResult[dict[str, Any]] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            flat: list[Any] = []
            for item in payload.get("breaches", []):
                if isinstance(item, list):
                    flat.extend(item)
                else:
                    flat.append(item)
            return ok_result(
                source_id,
                {
                    "found_in_breaches": len(flat) > 0,
                    "breach_count": len(flat),
                    "breach_names": flat,
                    "_source": "XposedOrNot (gratuito, copertura parziale rispetto a servizi a pagamento)",
                },
                raw=payload,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    # -- username ----------------------------------------------------------
    def basic_username_check(self, username: str) -> SourceResult[dict[str, Any]]:
        """Fallback esistenza handle: mai attribuzione di identita'.

        Un 200 non basta su piattaforme con login-wall/soft-404
        (X/Instagram/TikTok): senza handle esatto in titolo/meta/canonical
        l'esito e' inconcludente, non "profilo trovato". 403/429/5xx e
        redirect sono inconcludenti; solo 404/410 sono assenza decisiva.
        """
        platforms: dict[str, Any] = {}
        safe_username = quote(str(username).strip().lstrip("@"), safe="._-")
        for platform, template in BASIC_USERNAME_PLATFORMS.items():
            url = template.format(u=safe_username)
            response = get_response(self.http, url, headers=random_headers())
            status = response_status(response)
            if status == 0:
                platforms[platform] = {
                    "url": url,
                    "status": "unavailable",
                    "likely_exists": False,
                    "error": getattr(response, "error", ""),
                }
                continue
            text = response_text(response) if status == 200 else ""
            lowered = text.casefold()
            handle = str(username).strip().lstrip("@").casefold()
            if status in {404, 410}:
                match_status = "not_found"
                reason = "risposta 404/410 della piattaforma"
            elif status == 429:
                match_status = "rate_limit"
                reason = "rate-limit: esito inconcludente"
            elif status in {401, 403} or status >= 500 or 300 <= status < 400:
                match_status = "unavailable"
                reason = "blocco/redirect/errore piattaforma: esito inconcludente"
            elif status == 200 and any(marker in lowered for marker in (
                "page not found", "user not found", "account not found",
                "this account doesn't exist", "this account does not exist",
                "sorry, this page isn't available", "couldn't find this account",
            )):
                match_status = "not_found"
                reason = "pagina 200 con messaggio esplicito di assenza (soft-404)"
            elif status == 200 and any(marker in lowered for marker in (
                "captcha", "verify you are human", "security check",
                "log in to continue", "login to continue", "sign in to continue",
            )):
                match_status = "unavailable"
                reason = "login-wall/challenge: esistenza non verificabile"
            elif status == 200 and platform in {"GitHub", "Reddit"}:
                match_status = "found"
                reason = "endpoint profilo decisivo con risposta 200"
            elif status == 200 and handle and (
                f"@{handle}" in lowered
                or f"/{handle}" in lowered
                or f'"{handle}"' in lowered
            ):
                match_status = "found"
                reason = "200 con handle esatto in pagina/meta/canonical"
            elif status == 200:
                match_status = "unavailable"
                reason = "200 senza handle esatto verificabile: possibile login-wall/soft-404"
            else:
                match_status = "unavailable"
                reason = f"status HTTP {status} non decisivo"
            platforms[platform] = {
                "url": url,
                "status_code": status,
                "status": match_status,
                "likely_exists": match_status == "found",
                "reason": reason,
                "identity_assertion": False,
            }
        return ok_result(
            "basic_username_check",
            {
                "_note": "esistenza handle euristica; stesso handle non prova stessa persona (omonimia possibile)",
                "platforms": platforms,
            },
        )

    def profile_contacts(self, url: str) -> SourceResult[dict[str, Any] | None]:
        source_id = "profile_contacts"
        response = get_response(self.http, url, headers=random_headers())
        status = response_status(response)
        if status == 0:
            return error_result(source_id, getattr(response, "error", "") or url)
        if status != 200:
            return ok_result(source_id, None)
        text = response_text(response)
        role_localparts = {
            "abuse", "admin", "contact", "hello", "info", "noreply",
            "no-reply", "postmaster", "privacy", "sales", "support",
            "webmaster",
        }
        emails = sorted({
            email for email in extract_emails_clean(text)
            if "*" not in email
            and email.split("@", 1)[0].casefold() not in role_localparts
        })
        title_match = re.search(
            r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)["\']',
            text, flags=re.IGNORECASE,
        ) or re.search(r"<title[^>]*>([^<]+)</title>", text, flags=re.IGNORECASE)
        name = html_lib.unescape(title_match.group(1)).strip() if title_match else None
        if name:
            name = re.sub(r"\s+", " ", name).strip(" -|·")
            # Rimuove suffissi piattaforma; un titolo generico/login
            # non e' un nome visualizzato e non deve diventare persona.
            name = re.sub(
                r"\s*(?:\||-|·|—)\s*(?:GitHub|GitLab|Instagram|TikTok|Reddit|X|Twitter|Facebook|YouTube|LinkedIn)\s*$",
                "", name, flags=re.IGNORECASE,
            ).strip()
            if name.casefold() in {
                "github", "gitlab", "instagram", "tiktok", "reddit", "x",
                "twitter", "facebook", "youtube", "linkedin", "login",
                "log in", "sign in", "page not found", "not found",
                "account suspended", "profile",
            } or len(name) < 2:
                name = None
        if not emails and not name:
            return ok_result(source_id, None)
        from ..analysis.content import _social_handle_from_url
        from ..analysis.social_match import normalize_platform_name

        parsed_social = _social_handle_from_url(url)
        if parsed_social:
            platform, handle = parsed_social
        else:
            # Piattaforma/handle restano utili come provenienza anche
            # se l'handle non rispetta le regole correnti della
            # piattaforma (account legacy/rinominato): non inventare
            # pero' un match, identity_assertion resta False.
            try:
                parts = urlsplit(url)
                platform = normalize_platform_name(parts.hostname or "") or None
            except ValueError:
                platform = None
                parts = urlsplit("")
            segments = [segment.lstrip("@") for segment in parts.path.split("/") if segment]
            handle = segments[-1] if segments else None
        return ok_result(
            source_id,
            {
                "url": url,
                "platform": platform,
                "handle": handle,
                "emails_found": emails,
                "possible_display_name": name,
                "identity_assertion": False,
                "_note": "contatti pubblici del profilo osservato; attribuzione al seed da corroborare (omonimia possibile)",
            },
        )

    # -- sanctions name screening -----------------------------------------
    def sanctions_screening(
        self,
        name: str | None,
        *,
        country: str | None = None,
        entity_type: str | None = None,
        date_of_birth: str | None = None,
        identifiers: Any = None,
    ) -> SourceResult[dict[str, Any]]:
        source_id = "sanctions_screening"
        key = self.config.trade_gov_api_key
        if not key:
            return skipped_result(
                source_id,
                "TRADE_GOV_API_KEY non impostata (registrazione gratuita su developer.trade.gov)",
            )
        if not name:
            return error_result(source_id, "nessun nome fornito per lo screening")
        # Nuova CSL API (developer.trade.gov, dal 2021): la chiave viaggia in
        # un'intestazione, non nell'URL.  Si inviano entrambi i nomi usati dal
        # gateway (subscription-key / Ocp-Apim-Subscription-Key).
        response = get_response(
            self.http,
            "https://data.trade.gov/consolidated_screening_list/v1/search",
            headers={
                **self._headers(),
                "subscription-key": key,
                "Ocp-Apim-Subscription-Key": key,
            },
            params={"name": name, "fuzzy_name": "true", "size": 10},
        )
        failure: SourceResult[dict[str, Any]] | None = http_failure(source_id, response)
        if failure is not None:
            return error_result(
                source_id,
                f"{failure.status.error or 'richiesta fallita'} - controlla la chiave CSL "
                "(developer.trade.gov): con 401/403 la chiave non e' valida o l'API non e' "
                "sottoscritta; con 400/404 il nome dei parametri puo' essere cambiato",
                metadata=failure.metadata,
            )
        try:
            payload = parse_json(response)
            if not isinstance(payload, dict):
                raise ValueError("payload CSL non e' un oggetto")
            raw_matches = payload.get("results", [])
            if not isinstance(raw_matches, list):
                raise ValueError("payload CSL: results non e' una lista")
            candidates = []
            for r in raw_matches[:10]:
                if not isinstance(r, dict):
                    continue
                addresses = r.get("addresses") or []
                candidates.append({
                    "id": r.get("entity_number") or r.get("id"),
                    "name": r.get("name"),
                    "aliases": r.get("alt_names") or r.get("aliases") or [],
                    "source": r.get("source"),
                    "programs": r.get("programs") or [],
                    "type": r.get("type"),
                    "countries": r.get("countries") or sorted({
                        str(a.get("country"))
                        for a in addresses
                        if isinstance(a, dict) and a.get("country")
                    }),
                    "identifiers": r.get("ids") or r.get("identifiers") or [],
                    "date_of_birth": r.get("date_of_birth") or r.get("birth_dates"),
                    "source_url": r.get("source_information_url"),
                    "start_date": r.get("start_date"),
                    "end_date": r.get("end_date"),
                })
            assessed = assess_watchlist_matches(
                str(name), candidates, country=country,
                entity_type=entity_type, date_of_birth=date_of_birth,
                identifiers=identifiers,
            )
            return ok_result(
                source_id,
                {
                    "query": name,
                    **assessed,
                    "_source": "Consolidated Screening List (trade.gov, dati ufficiali governo USA - OFAC/SDN e altre liste)",
                    "_note": assessed["note"],
                },
                raw=payload,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))
