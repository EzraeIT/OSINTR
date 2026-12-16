"""Composition root: builds adapters from configuration and wires use cases.

Nothing else in the package creates concrete HTTP clients or process runners;
the CLI and tests ask ``build_runtime`` for them (or inject doubles).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Callable

from .config import Config
from .ports.clock import Clock, SystemClock
from .ports.http import HttpClient
from .ports.processes import ProcessRunner
from .scanners._common import ScannerConfig, ScannerServices
from .sources.blockchain import BlockchainSources
from .sources.gemini import GeminiSource
from .sources.ai_chain import AIChain
from .sources.openai_chat import GroqSource, OpenRouterSource
from .sources.geocoding import GeocodingConfig, GeocodingSources
from .sources.http_client import HttpClientAdapter
from .sources.infrastructure import InfrastructureConfig, InfrastructureSources
from .sources.process_runner import SubprocessRunner
from .sources.public_web import PublicWebConfig, PublicWebSources
from .sources.registries import RegistrySources
from .sources.sanctions import SanctionsCache
from .sources.web_content import WebContentConfig, WebContentSources
from .use_cases.forensic_case import ForensicCase
from .use_cases.scan_target import ScanDispatcher

SECRET_KEYS = (
    "ETHERSCAN_API_KEY",
    "OPENCORPORATES_API_KEY",
    "COMPANIES_HOUSE_KEY",
    "OPENSANCTIONS_API_KEY",
)


@dataclass
class Runtime:
    """Everything a command needs, with injectable HTTP/process/clock."""

    config: Config
    http: HttpClient
    runner: ProcessRunner
    clock: Clock = field(default_factory=SystemClock)
    heartbeat: Callable[[str], None] | None = None
    # Optional low-level probes (DNS/TLS/AXFR/host lookup); tests inject doubles
    # so that no scan ever reaches the network. ``None`` keeps the real probes.
    probes: dict[str, Any] = field(default_factory=dict)
    # Provider AI preferito per la sintesi ("auto" = catena Gemini -> Groq ->
    # OpenRouter; "gemini"/"groq"/"openrouter" = solo quel provider). La CLI
    # lo imposta da --ai-provider; i test possono impostarlo direttamente.
    ai_provider: str = "auto"
    # Cartella di output con i report già raccolti (impostata dalla CLI da
    # --output): abilita il pivot dai registri negli scanner
    # telefono/email/persona. ``None`` = pivot disattivato.
    prior_reports_dir: str | None = None
    # Concorrenza prudente (provider indipendenti/pivot) e cache HTTP
    # locale: la CLI li imposta da --workers/--no-cache/--refresh.
    workers: int = 4
    fast: bool = False
    cache_mode: str = "on"  # on | refresh | off
    scan_progress: Callable[[str], None] | None = None
    scan_partial: Callable[[Any], None] | None = None
    _cache_applied: bool = field(default=False, repr=False)
    _cache_lock: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False
    )

    def apply_cache(self) -> None:
        """Avvolge il client HTTP con la cache SQLite (una sola volta).

        Solo GET idempotenti, mai segreti (vedi sources/cache.py).
        Con --no-cache resta il client diretto.
        """

        with self._cache_lock:
            if self._cache_applied or self.cache_mode == "off":
                return
            from .sources.cache import CachedHttpClient, HttpCache

            if not isinstance(self.http, CachedHttpClient):
                self.http = CachedHttpClient(
                    inner=self.http, cache=HttpCache(), mode=self.cache_mode
                )
            self._cache_applied = True

    def cache_stats(self) -> dict[str, Any] | None:
        from .sources.cache import CachedHttpClient

        if isinstance(self.http, CachedHttpClient):
            stats = self.http.stats.to_dict()
            stats["voci_in_cache"] = self.http.cache.count()
            stats["modalita"] = self.http.mode
            return stats
        return None

    def provider_health(self) -> dict[str, Any]:
        """Salute provider per host (cooldown/quota), senza segreti."""
        http = getattr(self.http, "inner", self.http)
        snapshot = getattr(http, "provider_health", None)
        if not callable(snapshot):
            return {}
        try:
            data = snapshot()
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def api_key(self, name: str) -> str | None:
        return self.config.api_key(name)

    def _env_models(self, env_name: str) -> dict[str, Any]:
        raw = self.api_key(env_name)
        if not raw:
            return {}
        models = tuple(m for m in raw.split(",") if m)
        return {"models": models} if models else {}

    def ai_sources(self) -> AIChain:
        """Catena di fallback AI (Gemini -> Groq -> OpenRouter).

        Ogni provider senza chiave viene saltato dalla catena senza errore:
        l'integrazione funziona anche senza chiavi Groq/OpenRouter.
        """

        key = self.api_key
        return AIChain(
            providers=[
                (
                    "gemini",
                    GeminiSource(
                        self.http,
                        key("GOOGLE_API_KEY"),
                        **self._env_models("GEMINI_MODELS"),
                    ),
                ),
                (
                    "groq",
                    GroqSource(
                        self.http,
                        key("GROQ_API_KEY"),
                        **self._env_models("GROQ_MODELS"),
                    ),
                ),
                (
                    "openrouter",
                    OpenRouterSource(
                        self.http,
                        key("OPENROUTER_API_KEY"),
                        **self._env_models("OPENROUTER_MODELS"),
                    ),
                ),
            ],
            preferred=self.ai_provider,
        )

    def scanner_config(self) -> ScannerConfig:
        return ScannerConfig(
            instagram_session_id=self.api_key("INSTAGRAM_SESSION_ID"),
            workers=self.workers,
            fast=self.fast,
            source_timeout=60.0 if self.fast else 180.0,
            scan_deadline=0.0,
            theharvester_timeout=60.0 if self.fast else 180.0,
        )

    def services(self, sanctions: SanctionsCache | None = None) -> ScannerServices:
        key = self.api_key
        return ScannerServices(
            infrastructure=InfrastructureSources(
                http=self.http,
                process_runner=self.runner,
                config=InfrastructureConfig(
                    abuseipdb_api_key=key("ABUSEIPDB_API_KEY"),
                    censys_api_token=key("CENSYS_API_TOKEN"),
                    netlas_api_key=key("NETLAS_API_KEY"),
                    shodan_api_key=key("SHODAN_API_KEY"),
                    virustotal_api_key=key("VIRUSTOTAL_API_KEY"),
                    otx_api_key=key("OTX_API_KEY"),
                    urlscan_api_key=key("URLSCAN_API_KEY"),
                    greynoise_api_key=key("GREYNOISE_API_KEY"),
                    abusech_api_key=key("ABUSECH_API_KEY"),
                    securitytrails_api_key=key("SECURITYTRAILS_API_KEY"),
                    etherscan_api_key=key("ETHERSCAN_API_KEY"),
                    tronscan_api_key=key("TRONSCAN_API_KEY"),
                    mapillary_api_key=key("MAPILLARY_API_KEY"),
                    hunter_api_key=key("HUNTER_API_KEY"),
                    opencellid_api_key=key("OPENCELLID_API_KEY"),
                ),
                **self.probes,
            ),
            public_web=PublicWebSources(
                self.http, PublicWebConfig(intelx_api_key=key("INTELX_API_KEY"))
            ),
            registries=RegistrySources(self.http),
            process_runner=self.runner,
            http=self.http,
            clock=self.clock,
            blockchain=BlockchainSources(self.http),
            sanctions=sanctions,
            web_content=WebContentSources(
                self.http, WebContentConfig(trade_gov_api_key=key("TRADE_GOV_API_KEY"))
            ),
            gemini=GeminiSource(
                self.http,
                key("GOOGLE_API_KEY"),
                **(
                    {"models": tuple(m for m in (key("GEMINI_MODELS") or "").split(",") if m)}
                    if key("GEMINI_MODELS")
                    else {}
                ),
            ),
            ai_chain=self.ai_sources(),
            prior_reports_dir=self.prior_reports_dir,
            progress=self.scan_progress,
            partial_snapshot=self.scan_partial,
        )

    def dispatcher(self, sanctions: SanctionsCache | None = None) -> ScanDispatcher:
        return ScanDispatcher.from_services(
            self.services(sanctions), self.scanner_config()
        )

    def forensic_case(self, sanctions: SanctionsCache | None = None) -> ForensicCase:
        keys = {name: v for name in SECRET_KEYS if (v := self.api_key(name))}
        return ForensicCase(
            blockchain=BlockchainSources(self.http),
            sanctions=sanctions,
            registries=RegistrySources(self.http),
            geocoding=GeocodingSources(self.http, GeocodingConfig()),
            http=self.http,
            keys=keys,
        )

    def load_sanctions(
        self, cache_dir: str = ".osintr_cache", blocklists: list[str] | None = None
    ) -> SanctionsCache:
        """OFAC cache (explicit state) plus optional user blocklist files."""

        cache = SanctionsCache()
        cache.load(self.http, cache_dir)
        for path in blocklists or ():
            cache.load_file(path)
        return cache


def build_runtime(
    config: Config | None = None,
    *,
    http: HttpClient | None = None,
    runner: ProcessRunner | None = None,
    clock: Clock | None = None,
    delay: float = 0.4,
    heartbeat: Callable[[str], None] | None = None,
    probes: dict[str, Any] | None = None,
) -> Runtime:
    return Runtime(
        config=config or Config(),
        http=http if http is not None else HttpClientAdapter(timeout=10, retries=0, delay=delay),
        runner=runner if runner is not None else SubprocessRunner(heartbeat=heartbeat),
        clock=clock or SystemClock(),
        heartbeat=heartbeat,
        probes=dict(probes or {}),
    )
