"""Raccolta e confronto di evidenze web fornite dal chiamante.

Questo modulo lavora SOLO su dati gia' acquisiti (HTML, robots.txt, snapshot,
documenti) passati dal chiamante: non esegue richieste di rete, non legge il
filesystem e non contatta alcun servizio esterno. L'acquisizione resta
responsabilita' dei moduli in ``sources`` / ``use_cases``.

LIMITI INTERPRETATIVI (validi per tutto il modulo)
--------------------------------------------------
- Hosting condiviso, IP condivisi e certificati condivisi NON sono prove di
  proprieta' comune tra domini: sono indicatori deboli che richiedono
  revisione manuale e riscontri indipendenti.
- I risultati (metadati, differenze, punteggi) sono indicatori per la
  revisione manuale, non verdetti: un cambiamento di contenuto non prova
  da solo un cambio di titolarita' o di intento.
- Il controllo di robots.txt descrive solo cio' che il sito dichiara di
  consentire ai crawler: non e' un'autorizzazione legale e non sostituisce
  i termini d'uso del sito.
"""

from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urljoin, urlparse

from ..domain.timeparse import parse_iso_datetime

__all__ = [
    "LIMITS",
    "AccessCheck",
    "DocumentMetadataAnalysis",
    "DocumentQuery",
    "DocumentRecord",
    "DocumentSearchResult",
    "EvidenceCollector",
    "EvidenceItem",
    "RobotsPolicy",
    "SnapshotChange",
    "SnapshotStore",
    "WebContentDiff",
    "WebsiteMetadata",
    "WebsiteSnapshot",
    "analyze_document_metadata",
    "check_access",
    "compare_snapshots",
    "diff_content",
    "diff_snapshots",
    "extract_website_metadata",
    "parse_robots_txt",
    "search_documents",
]

LIMITS = (
    "Hosting condiviso, IP condivisi e certificati condivisi NON sono prove di "
    "proprieta' comune tra domini. I risultati di questo modulo sono indicatori "
    "per la revisione manuale, non verdetti."
)

_DOCUMENT_FILETYPES = (
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "txt",
    "csv",
    "html",
    "odt",
    "ods",
    "other",
)


def _require_str(value: Any, nome: str) -> str:
    """Restituisce ``value`` se e' una stringa non vuota, altrimenti ValueError."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{nome} non valido: attesa stringa non vuota")
    return value.strip()


def _require_url(value: Any, nome: str = "url") -> str:
    """Valida un URL http/https e lo restituisce normalizzato (senza frammento)."""
    url = _require_str(value, nome)
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{nome} non valido: atteso URL http/https, ricevuto {url!r}")
    return url.split("#", 1)[0]


def _parse_datetime(value: Any, nome: str) -> datetime:
    """Accetta datetime o stringa ISO 8601 e restituisce un datetime aware (UTC)."""
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str) and value.strip():
        try:
            result = parse_iso_datetime(value)
        except ValueError:
            raise ValueError(f"{nome} non valido: data ISO 8601 attesa, ricevuto {value!r}") from None
    else:
        raise ValueError(f"{nome} non valido: atteso datetime o stringa ISO 8601")
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result.astimezone(timezone.utc)


def _content_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _dedupe_preserve(items: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


# ---------------------------------------------------------------------------
# 1. Website metadata extractor
# ---------------------------------------------------------------------------


class _MetadataParser(HTMLParser):
    """Raccoglie title, meta, link, script e immagini da HTML fornito."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title_parts: list[str] = []
        self._in_title = False
        self.meta: dict[str, str] = {}
        self.open_graph: dict[str, str] = {}
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.inline_scripts = 0
        self.stylesheets: list[str] = []
        self.images: list[str] = []
        self.language: str | None = None
        self.canonical: str | None = None
        self.generator: str | None = None

    def _resolve(self, value: str | None) -> str | None:
        if not value or not value.strip():
            return None
        value = value.strip()
        if value.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
            return None
        return urljoin(self.base_url, value)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {key.lower(): (val or "") for key, val in attrs}
        if tag == "html" and data.get("lang"):
            self.language = data["lang"].strip().lower()
        elif tag == "title":
            self._in_title = True
        elif tag == "meta":
            name = (data.get("name") or data.get("property") or "").strip().lower()
            content = data.get("content", "").strip()
            if name and content:
                if name.startswith("og:"):
                    self.open_graph.setdefault(name, content)
                else:
                    self.meta.setdefault(name, content)
                if name == "generator":
                    self.generator = content
        elif tag == "a":
            resolved = self._resolve(data.get("href"))
            if resolved and resolved.startswith(("http://", "https://")):
                self.links.append(resolved)
        elif tag == "link":
            rel = data.get("rel", "").lower()
            resolved = self._resolve(data.get("href"))
            if not resolved:
                return
            if rel == "canonical":
                self.canonical = resolved
            elif "stylesheet" in rel:
                self.stylesheets.append(resolved)
        elif tag == "script":
            resolved = self._resolve(data.get("src"))
            if resolved:
                self.scripts.append(resolved)
            else:
                self.inline_scripts += 1
        elif tag == "img":
            resolved = self._resolve(data.get("src"))
            if resolved:
                self.images.append(resolved)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)


@dataclass(frozen=True)
class WebsiteMetadata:
    """Metadati strutturati estratti da una pagina HTML fornita."""

    url: str
    title: str | None
    description: str | None
    keywords: str | None
    language: str | None
    canonical_url: str | None
    generator: str | None
    meta: Mapping[str, str] = field(default_factory=dict)
    open_graph: Mapping[str, str] = field(default_factory=dict)
    links: tuple[str, ...] = ()
    scripts: tuple[str, ...] = ()
    inline_script_count: int = 0
    stylesheets: tuple[str, ...] = ()
    images: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "title": self.title,
            "description": self.description,
            "keywords": self.keywords,
            "language": self.language,
            "canonical_url": self.canonical_url,
            "generator": self.generator,
            "meta": dict(self.meta),
            "open_graph": dict(self.open_graph),
            "links": list(self.links),
            "scripts": list(self.scripts),
            "inline_script_count": self.inline_script_count,
            "stylesheets": list(self.stylesheets),
            "images": list(self.images),
        }


def extract_website_metadata(html: str, url: str) -> WebsiteMetadata:
    """Estrae title, meta, link, script, fogli di stile e immagini da HTML fornito.

    ``html`` e' il sorgente gia' acquisito, ``url`` e' l'URL di provenienza
    usato per risolvere i riferimenti relativi. Solleva ValueError se
    ``html`` e' vuoto o ``url`` non e' un URL http/https valido.
    """
    if not isinstance(html, str) or not html.strip():
        raise ValueError("html non valido: attesa stringa non vuota")
    base_url = _require_url(url)
    parser = _MetadataParser(base_url)
    try:
        parser.feed(html)
    except (AssertionError, ValueError, TypeError):
        # HTML malformato: si conserva quanto raccolto finora.
        pass
    title = re.sub(r"\s+", " ", "".join(parser.title_parts)).strip() or None
    return WebsiteMetadata(
        url=base_url,
        title=title,
        description=parser.meta.get("description"),
        keywords=parser.meta.get("keywords"),
        language=parser.language,
        canonical_url=parser.canonical,
        generator=parser.generator,
        meta=dict(parser.meta),
        open_graph=dict(parser.open_graph),
        links=_dedupe_preserve(parser.links),
        scripts=_dedupe_preserve(parser.scripts),
        inline_script_count=parser.inline_scripts,
        stylesheets=_dedupe_preserve(parser.stylesheets),
        images=_dedupe_preserve(parser.images),
    )


# ---------------------------------------------------------------------------
# 2. Robots & access policy checker
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RobotsPolicy:
    """Regole di un robots.txt fornito, raggruppate per user-agent."""

    groups: Mapping[str, Mapping[str, tuple[str, ...]]] = field(default_factory=dict)
    crawl_delays: Mapping[str, float] = field(default_factory=dict)
    sitemaps: tuple[str, ...] = ()
    raw: str = ""

    def agents(self) -> tuple[str, ...]:
        return tuple(self.groups)

    def rules_for(self, user_agent: str) -> Mapping[str, tuple[str, ...]]:
        """Regole applicabili a ``user_agent`` (gruppo specifico o ``*``)."""
        agent = _require_str(user_agent, "user_agent").lower()
        if agent in self.groups:
            return self.groups[agent]
        return self.groups.get("*", {"allow": (), "disallow": ()})

    def crawl_delay_for(self, user_agent: str) -> float | None:
        agent = _require_str(user_agent, "user_agent").lower()
        if agent in self.crawl_delays:
            return self.crawl_delays[agent]
        return self.crawl_delays.get("*")

    def is_allowed(self, path_or_url: str, user_agent: str = "*") -> bool:
        """True se il percorso e' consentito a ``user_agent``.

        Vince la regola (Allow o Disallow) con il prefisso corrispondente piu'
        lungo; a parita' di lunghezza vince Allow. Un Disallow vuoto non
        vieta nulla. Un robots.txt assente (policy vuota) consente tutto.
        """
        target = _require_str(path_or_url, "path_or_url")
        parsed = urlparse(target)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        rules = self.rules_for(user_agent)
        best_allow = -1
        best_disallow = -1
        for prefix in rules.get("allow", ()):  # type: ignore[union-attr]
            if prefix and path.startswith(prefix):
                best_allow = max(best_allow, len(prefix))
        for prefix in rules.get("disallow", ()):  # type: ignore[union-attr]
            if prefix and path.startswith(prefix):
                best_disallow = max(best_disallow, len(prefix))
        if best_disallow < 0:
            return True
        return best_allow >= best_disallow


@dataclass(frozen=True)
class AccessCheck:
    """Esito del controllo di accesso per un URL rispetto a un robots.txt."""

    url: str
    user_agent: str
    allowed: bool
    matched_rule: str | None
    crawl_delay: float | None
    sitemaps: tuple[str, ...]
    notes: tuple[str, ...] = ()


def parse_robots_txt(text: str) -> RobotsPolicy:
    """Esegue il parsing di un robots.txt fornito.

    Riconosce User-agent, Allow, Disallow, Crawl-delay e Sitemap (con
    commenti ``#`` e direttive case-insensitive). Solleva ValueError se
    ``text`` non e' una stringa. Un testo vuoto produce una policy vuota
    (nessun divieto dichiarato).
    """
    if not isinstance(text, str):
        raise ValueError("robots.txt non valido: attesa stringa")
    groups: dict[str, dict[str, list[str]]] = {}
    delays: dict[str, float] = {}
    sitemaps: list[str] = []
    current_agents: list[str] = []
    seen_rule = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            agent = value.lower() or "*"
            if seen_rule:
                current_agents = [agent]
                seen_rule = False
            elif agent not in current_agents:
                current_agents.append(agent)
            groups.setdefault(agent, {"allow": [], "disallow": []})
        elif key in ("allow", "disallow"):
            if not current_agents:
                current_agents = ["*"]
            seen_rule = True
            for agent in current_agents:
                groups.setdefault(agent, {"allow": [], "disallow": []})
                if value:
                    groups[agent][key].append(value)
        elif key == "crawl-delay":
            if not current_agents:
                current_agents = ["*"]
            try:
                delay = float(value)
            except ValueError:
                continue
            if delay < 0:
                continue
            for agent in current_agents:
                delays[agent] = delay
        elif key == "sitemap":
            if value:
                sitemaps.append(value)
    frozen_groups = {
        agent: {
            "allow": tuple(rules["allow"]),
            "disallow": tuple(rules["disallow"]),
        }
        for agent, rules in groups.items()
    }
    return RobotsPolicy(
        groups=frozen_groups,
        crawl_delays=dict(delays),
        sitemaps=tuple(dict.fromkeys(sitemaps)),
        raw=text,
    )


def check_access(
    policy: RobotsPolicy, url: str, user_agent: str = "*"
) -> AccessCheck:
    """Valuta se ``url`` e' consentito a ``user_agent`` secondo ``policy``.

    Non e' un'autorizzazione legale: descrive solo quanto dichiarato nel
    robots.txt fornito. Se la policy e' vuota (robots.txt assente o vuoto)
    l'URL risulta consentito, con nota esplicita.
    """
    if not isinstance(policy, RobotsPolicy):
        raise ValueError("policy non valida: atteso RobotsPolicy")
    target = _require_url(url)
    agent = _require_str(user_agent, "user_agent")
    allowed = policy.is_allowed(target, agent)
    rules = policy.rules_for(agent)
    parsed = urlparse(target)
    path = parsed.path or "/"
    matched: str | None = None
    best = -1
    for kind in ("disallow", "allow"):
        for prefix in rules.get(kind, ()):  # type: ignore[union-attr]
            if prefix and path.startswith(prefix) and len(prefix) > best:
                best = len(prefix)
                matched = f"{kind}: {prefix}"
    notes: list[str] = []
    if not policy.groups:
        notes.append("robots.txt assente o vuoto: nessun divieto dichiarato")
    if not allowed:
        notes.append(
            "URL vietato dal robots.txt fornito: rispettare la dichiarazione "
            "del sito e i suoi termini d'uso"
        )
    delay = policy.crawl_delay_for(agent)
    if delay is not None:
        notes.append(f"crawl-delay dichiarato: {delay} s")
    return AccessCheck(
        url=target,
        user_agent=agent,
        allowed=allowed,
        matched_rule=matched,
        crawl_delay=delay,
        sitemaps=policy.sitemaps,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# 3. Website snapshot manager
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WebsiteSnapshot:
    """Copia acquisita di una pagina, con provenienza, timestamp e hash.

    L'hash SHA-256 del contenuto permette di rilevare modifiche senza
    conservare confronti ambigui sul testo grezzo.
    """

    url: str
    captured_at: datetime
    content: str
    content_hash: str = ""
    source: str = "acquisizione manuale"
    content_type: str = "text/html"
    notes: str = ""

    def __post_init__(self) -> None:
        url = _require_url(self.url)
        object.__setattr__(self, "url", url)
        if not isinstance(self.content, str):
            raise ValueError("content non valido: attesa stringa")
        captured = _parse_datetime(self.captured_at, "captured_at")
        object.__setattr__(self, "captured_at", captured)
        expected = _content_hash(self.content)
        if self.content_hash:
            if not re.fullmatch(r"[0-9a-f]{64}", self.content_hash):
                raise ValueError("content_hash non valido: atteso SHA-256 esadecimale")
            if self.content_hash != expected:
                raise ValueError("content_hash non coerente con content")
        else:
            object.__setattr__(self, "content_hash", expected)
        source = _require_str(self.source, "source")
        object.__setattr__(self, "source", source)
        if not isinstance(self.content_type, str) or not self.content_type.strip():
            raise ValueError("content_type non valido: attesa stringa non vuota")
        if not isinstance(self.notes, str):
            raise ValueError("notes non valido: attesa stringa")

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "captured_at": self.captured_at.isoformat(),
            "content": self.content,
            "content_hash": self.content_hash,
            "source": self.source,
            "content_type": self.content_type,
            "notes": self.notes,
        }


class SnapshotStore:
    """Raccolta in memoria di snapshot, indicizzata per URL.

    Non tocca il filesystem: la persistenza spetta ai moduli dedicati.
    Snapshot identici (stesso URL e stesso hash) non vengono duplicati.
    """

    def __init__(self) -> None:
        self._by_url: dict[str, list[WebsiteSnapshot]] = {}

    def add(self, snapshot: WebsiteSnapshot) -> bool:
        """Aggiunge uno snapshot; False se uno identico esiste gia'."""
        if not isinstance(snapshot, WebsiteSnapshot):
            raise ValueError("snapshot non valido: atteso WebsiteSnapshot")
        existing = self._by_url.setdefault(snapshot.url, [])
        if any(item.content_hash == snapshot.content_hash for item in existing):
            return False
        existing.append(snapshot)
        existing.sort(key=lambda item: item.captured_at)
        return True

    def snapshots_for(self, url: str) -> tuple[WebsiteSnapshot, ...]:
        return tuple(self._by_url.get(_require_url(url), ()))

    def latest(self, url: str) -> WebsiteSnapshot | None:
        items = self._by_url.get(_require_url(url), [])
        return items[-1] if items else None

    def count(self, url: str | None = None) -> int:
        if url is None:
            return sum(len(items) for items in self._by_url.values())
        return len(self._by_url.get(_require_url(url), ()))

    def urls(self) -> tuple[str, ...]:
        return tuple(sorted(self._by_url))


# ---------------------------------------------------------------------------
# 4. Web source monitor e 5. web content diff
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SnapshotChange:
    """Esito del confronto tra due snapshot dello stesso URL."""

    url: str
    changed: bool
    hash_changed: bool
    old_hash: str
    new_hash: str
    old_captured_at: datetime
    new_captured_at: datetime
    content_length_change: int
    changed_fields: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "changed": self.changed,
            "hash_changed": self.hash_changed,
            "old_hash": self.old_hash,
            "new_hash": self.new_hash,
            "old_captured_at": self.old_captured_at.isoformat(),
            "new_captured_at": self.new_captured_at.isoformat(),
            "content_length_change": self.content_length_change,
            "changed_fields": list(self.changed_fields),
        }


def compare_snapshots(old: WebsiteSnapshot, new: WebsiteSnapshot) -> SnapshotChange:
    """Rileva modifiche tra due snapshot; solleva ValueError se gli URL differiscono."""
    if not isinstance(old, WebsiteSnapshot) or not isinstance(new, WebsiteSnapshot):
        raise ValueError("snapshot non validi: attesi WebsiteSnapshot")
    if old.url != new.url:
        raise ValueError(
            f"snapshot di URL diversi: {old.url!r} e {new.url!r}"
        )
    changed_fields: list[str] = []
    if old.content_hash != new.content_hash:
        changed_fields.append("content")
    if old.content_type != new.content_type:
        changed_fields.append("content_type")
    if old.source != new.source:
        changed_fields.append("source")
    return SnapshotChange(
        url=old.url,
        changed=bool(changed_fields),
        hash_changed=old.content_hash != new.content_hash,
        old_hash=old.content_hash,
        new_hash=new.content_hash,
        old_captured_at=old.captured_at,
        new_captured_at=new.captured_at,
        content_length_change=len(new.content) - len(old.content),
        changed_fields=tuple(changed_fields),
    )


@dataclass(frozen=True)
class WebContentDiff:
    """Confronto riga per riga tra due versioni di un contenuto testuale."""

    has_changes: bool
    similarity: float
    added_lines: tuple[str, ...] = ()
    removed_lines: tuple[str, ...] = ()
    unified_diff: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "has_changes": self.has_changes,
            "similarity": self.similarity,
            "added_lines": list(self.added_lines),
            "removed_lines": list(self.removed_lines),
            "unified_diff": list(self.unified_diff),
        }


def diff_content(old_text: str, new_text: str) -> WebContentDiff:
    """Confronta due versioni di testo (righe) con difflib.

    Restituisce righe aggiunte/rimosse, diff unificato e similarita' 0-1.
    Una similarita' alta non prova che il contenuto sia "lo stesso" ai fini
    dell'indagine: e' solo una misura di somiglianza testuale.
    """
    if not isinstance(old_text, str) or not isinstance(new_text, str):
        raise ValueError("testi non validi: attese stringhe")
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    added = [line[1:] for line in difflib.unified_diff(old_lines, new_lines, lineterm="") if line.startswith("+") and not line.startswith("+++")]
    removed = [line[1:] for line in difflib.unified_diff(old_lines, new_lines, lineterm="") if line.startswith("-") and not line.startswith("---")]
    unified = tuple(
        difflib.unified_diff(old_lines, new_lines, fromfile="vecchia", tofile="nuova", lineterm="")
    )
    return WebContentDiff(
        has_changes=old_text != new_text,
        similarity=round(matcher.ratio(), 4),
        added_lines=tuple(added),
        removed_lines=tuple(removed),
        unified_diff=unified,
    )


def diff_snapshots(old: WebsiteSnapshot, new: WebsiteSnapshot) -> WebContentDiff:
    """Confronta il contenuto di due snapshot dello stesso URL."""
    if not isinstance(old, WebsiteSnapshot) or not isinstance(new, WebsiteSnapshot):
        raise ValueError("snapshot non validi: attesi WebsiteSnapshot")
    if old.url != new.url:
        raise ValueError(f"snapshot di URL diversi: {old.url!r} e {new.url!r}")
    return diff_content(old.content, new.content)


# ---------------------------------------------------------------------------
# 6. Public document search (su documenti forniti)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DocumentRecord:
    """Un documento pubblico gia' individuato, con i suoi riferimenti."""

    url: str
    title: str
    filetype: str
    snippet: str = ""
    source: str = ""
    published_at: datetime | None = None
    size_bytes: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "url", _require_url(self.url))
        object.__setattr__(self, "title", _require_str(self.title, "title"))
        filetype = _require_str(self.filetype, "filetype").lower()
        if filetype not in _DOCUMENT_FILETYPES:
            raise ValueError(
                f"filetype non valido: {filetype!r} (attesi: {', '.join(_DOCUMENT_FILETYPES)})"
            )
        object.__setattr__(self, "filetype", filetype)
        if not isinstance(self.snippet, str) or not isinstance(self.source, str):
            raise ValueError("snippet/source non validi: attese stringhe")
        if self.published_at is not None:
            object.__setattr__(
                self, "published_at", _parse_datetime(self.published_at, "published_at")
            )
        if self.size_bytes is not None:
            if not isinstance(self.size_bytes, int) or self.size_bytes < 0:
                raise ValueError("size_bytes non valido: atteso intero >= 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "title": self.title,
            "filetype": self.filetype,
            "snippet": self.snippet,
            "source": self.source,
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class DocumentQuery:
    """Criteri di ricerca tra documenti forniti (nessuna ricerca in rete)."""

    keywords: tuple[str, ...]
    filetype: str | None = None
    site: str | None = None
    source: str | None = None

    def __post_init__(self) -> None:
        if not self.keywords or not isinstance(self.keywords, (list, tuple)):
            raise ValueError("keywords non valide: attesa sequenza non vuota")
        cleaned = tuple(kw.strip().lower() for kw in self.keywords if isinstance(kw, str) and kw.strip())
        if not cleaned:
            raise ValueError("keywords non valide: attesa almeno una parola chiave")
        object.__setattr__(self, "keywords", cleaned)
        if self.filetype is not None:
            filetype = self.filetype.strip().lower()
            if filetype not in _DOCUMENT_FILETYPES:
                raise ValueError(f"filetype non valido: {filetype!r}")
            object.__setattr__(self, "filetype", filetype)
        if self.site is not None:
            object.__setattr__(self, "site", _require_str(self.site, "site").lower())
        if self.source is not None:
            object.__setattr__(self, "source", _require_str(self.source, "source"))


@dataclass(frozen=True)
class DocumentSearchResult:
    """Un documento fornito che soddisfa la query, con punteggio di pertinenza."""

    document: DocumentRecord
    score: int
    matched_keywords: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "document": self.document.to_dict(),
            "score": self.score,
            "matched_keywords": list(self.matched_keywords),
        }


def search_documents(
    query: DocumentQuery, documents: Iterable[DocumentRecord]
) -> list[DocumentSearchResult]:
    """Cerca tra documenti forniti: filtra per filetype/sito/fonte e ordina
    per numero di parole chiave trovate in titolo e snippet.

    Il punteggio conta solo le occorrenze testuali: non prova la rilevanza
    investigativa del documento, che va valutata manualmente.
    """
    if not isinstance(query, DocumentQuery):
        raise ValueError("query non valida: atteso DocumentQuery")
    if isinstance(documents, (str, bytes)) or not isinstance(documents, Iterable):
        raise ValueError("documents non valido: attesa sequenza di DocumentRecord")
    results: list[DocumentSearchResult] = []
    for doc in documents:
        if not isinstance(doc, DocumentRecord):
            raise ValueError("documents non valido: attesi DocumentRecord")
        if query.filetype and doc.filetype != query.filetype:
            continue
        if query.site and not ((urlparse(doc.url).hostname or "") == query.site.lower().lstrip(".") or (urlparse(doc.url).hostname or "").endswith("." + query.site.lower().lstrip("."))):
            continue
        if query.source and query.source.lower() not in doc.source.lower():
            continue
        haystack = f"{doc.title} {doc.snippet}".lower()
        matched = tuple(kw for kw in query.keywords if kw in haystack)
        if not matched:
            continue
        score = sum(haystack.count(kw) for kw in matched)
        if any(kw in doc.title.lower() for kw in matched):
            score += len(matched)
        results.append(DocumentSearchResult(document=doc, score=score, matched_keywords=matched))
    results.sort(key=lambda item: (-item.score, item.document.title.lower()))
    return results


# ---------------------------------------------------------------------------
# 7. Document metadata analyzer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DocumentMetadataAnalysis:
    """Metadati normalizzati di un documento fornito, con completezza e avvisi."""

    filename: str
    filetype: str
    size_bytes: int | None
    title: str | None
    author: str | None
    creator: str | None
    created_at: datetime | None
    modified_at: datetime | None
    page_count: int | None
    keywords: tuple[str, ...]
    source_url: str | None
    completeness: float
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "filetype": self.filetype,
            "size_bytes": self.size_bytes,
            "title": self.title,
            "author": self.author,
            "creator": self.creator,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "modified_at": self.modified_at.isoformat() if self.modified_at else None,
            "page_count": self.page_count,
            "keywords": list(self.keywords),
            "source_url": self.source_url,
            "completeness": self.completeness,
            "warnings": list(self.warnings),
        }


def analyze_document_metadata(data: Mapping[str, Any]) -> DocumentMetadataAnalysis:
    """Normalizza e valuta i metadati di un documento gia' acquisito.

    ``data`` e' una mappa fornita dal chiamante (es. da un parser PDF):
    nessuna lettura di file avviene qui. Gli avvisi segnalano solo
    incongruenze o assenze (autore mancante, data di modifica precedente
    alla creazione): non sono prove di falsificazione.
    """
    if not isinstance(data, Mapping):
        raise ValueError("data non valido: attesa mappa di metadati")
    filename = _require_str(data.get("filename"), "filename")
    filetype = _require_str(data.get("filetype"), "filetype").lower()
    if filetype not in _DOCUMENT_FILETYPES:
        raise ValueError(f"filetype non valido: {filetype!r}")
    size = data.get("size_bytes")
    if size is not None and (not isinstance(size, int) or isinstance(size, bool) or size < 0):
        raise ValueError("size_bytes non valido: atteso intero >= 0")
    pages = data.get("page_count")
    if pages is not None and (not isinstance(pages, int) or isinstance(pages, bool) or pages < 0):
        raise ValueError("page_count non valido: atteso intero >= 0")
    created = data.get("created_at")
    modified = data.get("modified_at")
    created_dt = _parse_datetime(created, "created_at") if created else None
    modified_dt = _parse_datetime(modified, "modified_at") if modified else None
    source_url = data.get("source_url")
    if source_url:
        source_url = _require_url(source_url, "source_url")
    keywords_raw = data.get("keywords") or ()
    if isinstance(keywords_raw, str):
        keywords = tuple(kw.strip() for kw in keywords_raw.split(",") if kw.strip())
    elif isinstance(keywords_raw, Iterable):
        keywords = tuple(str(kw).strip() for kw in keywords_raw if str(kw).strip())
    else:
        raise ValueError("keywords non valide: attesa stringa o sequenza")

    def _optional_str(key: str) -> str | None:
        value = data.get(key)
        if value is None:
            return None
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{key} non valido: attesa stringa")
        return value.strip()

    title = _optional_str("title")
    author = _optional_str("author")
    creator = _optional_str("creator")
    present = [
        bool(title),
        bool(author),
        bool(creator),
        created_dt is not None,
        modified_dt is not None,
        pages is not None,
        bool(keywords),
        size is not None,
    ]
    completeness = round(sum(present) / len(present), 2)
    warnings: list[str] = []
    if not title:
        warnings.append("titolo assente nei metadati")
    if not author:
        warnings.append("autore assente nei metadati")
    if created_dt and modified_dt and modified_dt < created_dt:
        warnings.append("data di modifica precedente alla data di creazione")
    if size == 0:
        warnings.append("dimensione dichiarata pari a zero")
    if pages == 0:
        warnings.append("numero di pagine dichiarato pari a zero")
    return DocumentMetadataAnalysis(
        filename=filename,
        filetype=filetype,
        size_bytes=size,
        title=title,
        author=author,
        creator=creator,
        created_at=created_dt,
        modified_at=modified_dt,
        page_count=pages,
        keywords=keywords,
        source_url=source_url,
        completeness=completeness,
        warnings=tuple(warnings),
    )


# ---------------------------------------------------------------------------
# 8. Web evidence collector
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvidenceItem:
    """Singola evidenza web registrata: URL, contenuto, hash, provenienza."""

    url: str
    captured_at: datetime
    content: str
    content_hash: str
    content_type: str
    source: str
    item_id: str
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "url": self.url,
            "captured_at": self.captured_at.isoformat(),
            "content": self.content,
            "content_hash": self.content_hash,
            "content_type": self.content_type,
            "source": self.source,
            "notes": self.notes,
        }


class EvidenceCollector:
    """Registro in memoria di evidenze web, con deduplicazione per URL+hash.

    Ogni voce conserva URL, contenuto, timestamp e provenienza, cosi' che
    l'evidenza resti verificabile. Non esegue rete ne' scrive su disco.
    """

    def __init__(self) -> None:
        self._items: list[EvidenceItem] = []

    def add(
        self,
        url: str,
        content: str,
        source: str,
        content_type: str = "text/html",
        captured_at: datetime | str | None = None,
        notes: str = "",
    ) -> EvidenceItem:
        """Registra un'evidenza; se URL+hash esistono gia' restituisce la voce esistente."""
        target = _require_url(url)
        if not isinstance(content, str):
            raise ValueError("content non valido: attesa stringa")
        provenance = _require_str(source, "source")
        if not isinstance(content_type, str) or not content_type.strip():
            raise ValueError("content_type non valido: attesa stringa non vuota")
        if not isinstance(notes, str):
            raise ValueError("notes non valido: attesa stringa")
        moment = _parse_datetime(captured_at, "captured_at") if captured_at is not None else datetime.now(timezone.utc)
        digest = _content_hash(content)
        item_id = hashlib.sha256(f"{target}|{digest}".encode("utf-8")).hexdigest()[:12]
        for existing in self._items:
            if existing.item_id == item_id:
                return existing
        item = EvidenceItem(
            url=target,
            captured_at=moment,
            content=content,
            content_hash=digest,
            content_type=content_type.strip(),
            source=provenance,
            item_id=item_id,
            notes=notes,
        )
        self._items.append(item)
        return item

    def items(self) -> tuple[EvidenceItem, ...]:
        return tuple(self._items)

    def count(self) -> int:
        return len(self._items)

    def find_by_url(self, url: str) -> tuple[EvidenceItem, ...]:
        return tuple(item for item in self._items if item.url == _require_url(url))

    def find_by_hash(self, content_hash: str) -> tuple[EvidenceItem, ...]:
        digest = _require_str(content_hash, "content_hash").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("content_hash non valido: atteso SHA-256 esadecimale")
        return tuple(item for item in self._items if item.content_hash == digest)

    def to_list(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self._items]
