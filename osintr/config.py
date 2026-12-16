"""Persistent configuration and API keys (``~/.osintr/config.json``).

Keys are read from the environment first, then from the file written by the
setup wizard.  Nothing here is global state: callers build a ``Config`` and
pass explicit settings to the source adapters.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, TextIO

CONFIG_KEYS: list[tuple[str, str, str]] = [
    (
        "GOOGLE_API_KEY",
        "Google AI Studio (sintesi Gemini)",
        "https://aistudio.google.com",
    ),
    (
        "GROQ_API_KEY",
        "Groq (sintesi AI di riserva, gratis: gpt-oss-120b 1.000 richieste/giorno)",
        "https://console.groq.com",
    ),
    (
        "OPENROUTER_API_KEY",
        "OpenRouter (sintesi AI di riserva, gratis: modelli :free, 50 richieste/giorno)",
        "https://openrouter.ai/keys",
    ),
    ("ABUSEIPDB_API_KEY", "AbuseIPDB (reputazione IP)", "https://www.abuseipdb.com"),
    ("INTELX_API_KEY", "IntelligenceX (dark web/leak)", "https://intelx.io/signup"),
    (
        "ETHERSCAN_API_KEY",
        "Etherscan (saldo wallet Ethereum e BNB Chain: API V2 unificata, chainid 56 per BscScan)",
        "https://etherscan.io/apis",
    ),
    (
        "TRADE_GOV_API_KEY",
        "Trade.gov (screening sanzioni)",
        "https://developer.trade.gov (account gratuito, sottoscrivi la CSL API)",
    ),
    (
        "CENSYS_API_TOKEN",
        "Censys (porte/servizi esposti - a pagamento)",
        "https://accounts.censys.io/register",
    ),
    (
        "NETLAS_API_KEY",
        "Netlas (porte/servizi esposti, gratis: piano Community 50 richieste/giorno)",
        "https://app.netlas.io/profile/",
    ),
    (
        "SHODAN_API_KEY",
        "Shodan (porte, servizi e CVE di un IP)",
        "https://account.shodan.io",
    ),
    (
        "VIRUSTOTAL_API_KEY",
        "VirusTotal (reputazione dominio/IP/URL/hash, gratis: 500 richieste/giorno, 4/minuto)",
        "https://www.virustotal.com",
    ),
    (
        "OTX_API_KEY",
        "AlienVault OTX (IOC, DNS passivo, pulse, gratis: circa 10.000 richieste/giorno)",
        "https://otx.alienvault.com",
    ),
    (
        "URLSCAN_API_KEY",
        "urlscan.io (scansioni sito, opzionale: la ricerca funziona senza chiave)",
        "https://urlscan.io/user/signup/",
    ),
    (
        "GREYNOISE_API_KEY",
        "GreyNoise Community (rumore di massa, opzionale: 10 ricerche/giorno senza chiave)",
        "https://viz.greynoise.io/signup",
    ),
    (
        "ABUSECH_API_KEY",
        "abuse.ch (URLhaus, ThreatFox, MalwareBazaar - gratis, OBBLIGATORIA dal giugno 2025: senza chiave risponde 401)",
        "https://auth.abuse.ch",
    ),
    (
        "SECURITYTRAILS_API_KEY",
        "SecurityTrails (DNS storico, sottodomini, WHOIS storico - a pagamento)",
        "https://securitytrails.com/app/account/credentials",
    ),
    (
        "TRONSCAN_API_KEY",
        "Tronscan (saldo TRX e token TRC-20 di un indirizzo, gratis)",
        "https://tronscan.org/#/api",
    ),
    (
        "MAPILLARY_API_KEY",
        "Mapillary (foto a livello strada intorno a coordinate, gratis)",
        "https://www.mapillary.com/dashboard/developers",
    ),
    (
        "HUNTER_API_KEY",
        "Hunter.io (email pubbliche di un dominio, gratis: piccola quota mensile)",
        "https://hunter.io/api-keys",
    ),
    (
        "OPENCELLID_API_KEY",
        "OpenCelliD (celle telefoniche pubbliche, gratis con registrazione)",
        "https://opencellid.org",
    ),
    (
        "COMPANIES_HOUSE_KEY",
        "Companies House (ricerca società GB)",
        "https://developer.company-information.service.gov.uk",
    ),
    (
        "OPENSANCTIONS_API_KEY",
        "OpenSanctions (match sanzioni/PEP)",
        "https://www.opensanctions.org",
    ),
    (
        "OPENCORPORATES_API_KEY",
        "OpenCorporates (ricerca società - API a pagamento)",
        "https://opencorporates.com",
    ),
    (
        "INSTAGRAM_SESSION_ID",
        "Instagram (Toutatis - cookie sessionid del tuo login)",
        "vedi documentazione Toutatis",
    ),
]

# Chiavi disabilitate per scelta dell'utente: non vengono mai chieste nel
# wizard e non contano come mancanti (né in --setup né in --doctor).
# INSTAGRAM_SESSION_ID: L'utente ha deciso il 10 dicembre 2026 di NON
# fornire il cookie sessionid di Instagram; il modulo Instagram resta
# spento per sua scelta, non per mancanza di configurazione.
DISABLED_BY_CHOICE = frozenset({"INSTAGRAM_SESSION_ID"})


def is_disabled_by_choice(name: str) -> bool:
    """True se la chiave è disabilitata per scelta dell'utente."""

    return name in DISABLED_BY_CHOICE


# Chiavi che il wizard chiede e che contano come attive/mancanti.
ACTIVE_CONFIG_KEYS: list[tuple[str, str, str]] = [
    key for key in CONFIG_KEYS if key[0] not in DISABLED_BY_CHOICE
]

ISO_COUNTRIES = {
    "IT", "ES", "PT", "FR", "DE", "NL", "BE", "IE", "GB", "CH", "AT", "LU", "MT",
    "CY", "LT", "EE", "PL", "CZ", "SE", "DK", "NO", "FI", "GR", "US", "CA", "MX",
    "BR", "AR", "CL", "CO", "AU", "NZ", "SG", "HK", "JP", "KR", "IN", "AE", "TR",
    "ZA", "NG", "SC", "VC", "VG", "KY", "RO", "BG", "HR", "SI", "SK", "LV",
}  # fmt: skip


def default_config_dir() -> str:
    return os.path.expanduser("~/.osintr")


@dataclass
class Config:
    """Configuration store with environment-first key lookup."""

    directory: str = field(default_factory=default_config_dir)
    environ: Mapping[str, str] = field(default_factory=lambda: os.environ)

    @property
    def path(self) -> str:
        return os.path.join(self.directory, "config.json")

    def load(self, *, strict: bool = False) -> dict[str, Any]:
        if not os.path.exists(self.path):
            return {}
        try:
            with open(self.path, encoding="utf-8") as handle:
                value = json.load(handle)
        except (OSError, ValueError):
            if strict:
                raise
            return {}
        if not isinstance(value, dict):
            if strict:
                raise ValueError("config.json non contiene un oggetto JSON")
            return {}
        return value

    def save(self, values: Mapping[str, Any]) -> None:
        # Chiavi locali: directory 0700 e file creato gia' 0600 (mai
        # finestra world-readable), scrittura atomica via rename.
        os.makedirs(self.directory, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        if os.path.islink(self.path):
            raise OSError("rifiuto scrittura config su symlink")
        fd, tmp = tempfile.mkstemp(prefix=".config.", dir=self.directory)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(dict(values), handle, indent=2, allow_nan=False)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass  # some filesystems (e.g. iSH) do not support chmod fully

    @staticmethod
    def _clean_key(value: Any) -> str | None:
        """Una chiave API non contiene mai spazi: toglie a capo e spazi incollati
        per errore (terminali che spezzano le righe lunghe, es. iSH)."""
        text = "".join(str(value).split())
        return text or None

    def api_key(self, name: str) -> str | None:
        # Disabilitata per scelta dell'utente: resta spenta anche se un
        # vecchio valore fosse rimasto nel file di configurazione.
        if name in DISABLED_BY_CHOICE:
            return None
        value = self.environ.get(name)
        if value:
            return self._clean_key(value)
        stored = self.load().get(name)
        return self._clean_key(stored) if stored else None

    def reporter_country(
        self,
        *,
        interactive: bool | None = None,
        ask: Callable[[str], str] | None = None,
        out: TextIO | None = None,
    ) -> str | None:
        """Reporter country for the PDF; never inferred from the IP address."""

        stream = out or sys.stdout
        ask = ask or input
        env_value = self.environ.get("OSINTR_REPORTER_COUNTRY")
        if env_value:
            return env_value.strip().upper()
        config = self.load()
        saved = config.get("REPORTER_COUNTRY")
        if saved:
            return str(saved)
        if interactive is None:
            interactive = sys.stdin.isatty()
        if not interactive:
            return None
        print(
            "\nPer sapere a quali autorita' indicare nel rapporto PDF, serve il tuo paese (es. IT, ES, BR).",
            file=stream,
        )
        print(
            "Te lo chiedo una volta sola: verra' salvato per le prossime scansioni (modificabile con --setup).",
            file=stream,
        )
        try:
            value = (
                ask("Il tuo paese (codice ISO a 2 lettere, INVIO per saltare): ")
                .strip()
                .upper()
            )
        except (EOFError, KeyboardInterrupt):
            print(file=stream)
            return None
        if not value:
            return None
        if value not in ISO_COUNTRIES:
            print(
                f"[!] '{value}' non è tra i codici noti; lo salvo comunque così come l'hai scritto.",
                file=stream,
            )
        config["REPORTER_COUNTRY"] = value
        self.save(config)
        return value

    def run_setup_wizard(
        self, ask: Callable[[str], str] | None = None, out: TextIO | None = None
    ) -> dict[str, Any]:
        stream = out or sys.stdout
        ask = ask or input

        def say(text: str = "") -> None:
            print(text, file=stream)

        say("=" * 60)
        say("CONFIGURAZIONE OSINTR")
        say("=" * 60)
        say(f"Le chiavi verranno salvate in: {self.path}")
        say("(file leggibile solo dal tuo utente, mai condiviso con nessuno)")
        say(
            "Premi INVIO per saltare una chiave che non hai o non vuoi impostare ora.\n"
        )
        say(
            "Per cancellare una chiave già impostata, digita «rimuovi» quando "
            "te la chiede: viene cancellata solo se lo digiti esplicitamente, "
            "mai da sola.\n"
        )
        try:
            config = self.load(strict=True)
        except (OSError, ValueError):
            say(
                "\n[!] config.json esistente ma illeggibile/non valido: "
                "wizard interrotto, nessuna chiave sovrascritta. "
                "Correggi o sposta il file e riprova."
            )
            return {}
        current_country = config.get("REPORTER_COUNTRY")
        say(
            "\nIl tuo paese, per le autorita' competenti nel rapporto PDF"
            + (
                f" [attualmente: {current_country}]"
                if current_country
                else " [non impostato]"
            )
        )
        try:
            country = (
                ask("  Codice ISO a 2 lettere (es. IT), INVIO per mantenere/saltare: ")
                .strip()
                .upper()
            )
        except (EOFError, KeyboardInterrupt):
            country = ""
        if country:
            config["REPORTER_COUNTRY"] = country
        for key_name, description, signup_url in CONFIG_KEYS:
            if key_name in DISABLED_BY_CHOICE:
                say(
                    f"\n{description}\n"
                    "  [disabilitato per scelta dell'utente: modulo spento, "
                    "non viene chiesto]"
                )
                continue
            status = (
                " [già impostata, INVIO per mantenerla, «rimuovi» per cancellarla]"
                if config.get(key_name)
                else " [non impostata]"
            )
            say(f"\n{description}{status}")
            say(f"  Registrazione: {signup_url}")
            try:
                value = ask(f"  {key_name}: ").strip()
            except (EOFError, KeyboardInterrupt):
                say("\nConfigurazione interrotta.")
                break
            if value:
                if value.lower() == "rimuovi":
                    # Rimozione esplicita: solo se l'utente digita "rimuovi".
                    # INVIO mantiene, un valore nuovo sostituisce.
                    if config.pop(key_name, None) is not None:
                        say("  [chiave rimossa dalla configurazione]")
                    else:
                        say("  [chiave non impostata: niente da rimuovere]")
                else:
                    config[key_name] = value
        self.save(config)
        say(f"\nConfigurazione salvata in {self.path}")
        configured = [name for name, _, _ in ACTIVE_CONFIG_KEYS if config.get(name)]
        say(f"Chiavi attive: {len(configured)}/{len(ACTIVE_CONFIG_KEYS)}")
        if configured:
            say("  - " + "\n  - ".join(configured))
        return config
