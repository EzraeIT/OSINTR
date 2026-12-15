"""Preset di scansione trasparenti per la CLI di osintr.

Un preset è solo un insieme dichiarato di valori per attributi ``args``
già esistenti (più ``external_tools``/``external_preset``): non attiva
nulla di nascosto e non cambia le regole di verdetto. La CLI può
stampare :func:`describe_preset` prima della scansione così l'utente
vede esattamente cosa verrà applicato.

Precedenza: un valore esplicito dell'utente vince sempre sul preset,
purché sia davvero presente: ``None`` non vince mai e, per
``export_format``/``external_tools``, una lista vuota non vince
(è il default tipico di argparse per le opzioni ripetibili).
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

__all__ = [
    "PRESETS",
    "preset_names",
    "resolve_preset",
    "describe_preset",
    "apply_preset_to_args",
]

# Chiavi lista: una lista vuota esplicita è "non impostata", non un override.
_LIST_KEYS = frozenset({"export_format", "external_tools"})

PRESETS: dict[str, dict[str, Any]] = {
    "crypto-company": {
        "description": (
            "Società o piattaforma crypto: pivot di rete, bundle di prove, "
            "grafo HTML, spiegazione ed entità IA, export STIX e tool "
            "esterni passivi."
        ),
        "settings": {
            "pivot": True,
            "depth": 2,
            "max_targets": 25,
            "evidence_bundle": True,
            "html_network": "auto",
            "ai_explain": True,
            "ai_entities": True,
            "export_format": ["stix"],
            "external_preset": "passive",
        },
        "notes": [
            "L'IA richiede una chiave configurata e resta consultiva: "
            "propone e spiega, ma punteggio e verdetto restano delle regole.",
            "I tool esterni passivi vengono usati solo se presenti sul "
            "sistema; se mancano vengono saltati e segnalati.",
            "Il bundle di prove conserva gli artefatti raccolti: "
            "controlla cosa contiene prima di condividerlo.",
            "L'assenza da una lista nera o da un registro non prova che "
            "la società sia legittima.",
        ],
    },
    "scam-domain": {
        "description": (
            "Dominio sospetto o possibile truffa: pivot di rete, bundle "
            "di prove, grafo HTML, controllo watch per i cambiamenti, "
            "spiegazione IA e tool esterni passivi."
        ),
        "settings": {
            "pivot": True,
            "depth": 2,
            "max_targets": 25,
            "evidence_bundle": True,
            "html_network": "auto",
            "watch_check": True,
            "ai_explain": True,
            "external_preset": "passive",
        },
        "notes": [
            "Il controllo watch confronta con uno snapshot precedente: "
            "senza snapshot segnala solo lo stato attuale, non un cambiamento.",
            "L'IA richiede una chiave configurata e resta consultiva: "
            "propone e spiega, ma punteggio e verdetto restano delle regole.",
            "I tool esterni passivi vengono usati solo se presenti sul "
            "sistema; se mancano vengono saltati e segnalati.",
            "Un dominio giovane o con privacy WHOIS è un segnale debole, "
            "non una prova di truffa da solo.",
        ],
    },
    "person": {
        "description": (
            "Persona o username: pivot limitato a un livello, grafo HTML, "
            "entità IA e ricerca username con sherlock e maigret."
        ),
        "settings": {
            "pivot": True,
            "depth": 1,
            "max_targets": 15,
            "html_network": "auto",
            "ai_entities": True,
            "external_tools": ["sherlock", "maigret"],
        },
        "notes": [
            "Attenzione all'omonimia: account con lo stesso nome o username "
            "possono appartenere a persone diverse; serve una correlazione "
            "indipendente prima di attribuirli alla stessa persona.",
            "sherlock e maigret vengono usati solo se presenti sul sistema; "
            "se mancano vengono saltati e segnalati.",
            "L'IA richiede una chiave configurata e resta consultiva: "
            "le entità proposte vanno verificate sulle fonti.",
            "Usa questo preset solo per ricerche lecite e proporzionate.",
        ],
    },
    "company": {
        "description": (
            "Società in generale: pivot di rete, bundle di prove, grafo "
            "HTML, spiegazione IA e tool esterni passivi."
        ),
        "settings": {
            "pivot": True,
            "depth": 2,
            "max_targets": 25,
            "evidence_bundle": True,
            "html_network": "auto",
            "ai_explain": True,
            "external_preset": "passive",
        },
        "notes": [
            "L'IA richiede una chiave configurata e resta consultiva: "
            "propone e spiega, ma punteggio e verdetto restano delle regole.",
            "I tool esterni passivi vengono usati solo se presenti sul "
            "sistema; se mancano vengono saltati e segnalati.",
            "Dati societari omonimi o di un altro paese non vanno "
            "attribuiti alla società cercata senza una correlazione.",
            "Il bundle di prove conserva gli artefatti raccolti: "
            "controlla cosa contiene prima di condividerlo.",
        ],
    },
    "wallet": {
        "description": (
            "Indirizzo wallet crypto: pivot limitato a un livello, grafo "
            "HTML e spiegazione IA delle correlazioni."
        ),
        "settings": {
            "pivot": True,
            "depth": 1,
            "max_targets": 15,
            "html_network": "auto",
            "ai_explain": True,
        },
        "notes": [
            "Le correlazioni on-chain sono euristiche, non attribuzione: "
            "un collegamento tra indirizzi non prova chi li controlla.",
            "L'IA richiede una chiave configurata e resta consultiva: "
            "propone e spiega, ma punteggio e verdetto restano delle regole.",
            "Mixer, exchange e indirizzi condivisi possono creare "
            "collegamenti apparenti tra soggetti non correlati.",
        ],
    },
    "email": {
        "description": (
            "Indirizzo email: pivot limitato a un livello, grafo HTML ed "
            "entità IA per nomi e domini collegati."
        ),
        "settings": {
            "pivot": True,
            "depth": 1,
            "max_targets": 15,
            "html_network": "auto",
            "ai_entities": True,
        },
        "notes": [
            "Un'email presente in una fuga di dati o in un registro non "
            "prova che il titolare abbia compiuto le attività collegate.",
            "Attenzione all'omonimia e agli alias: indirizzi simili possono "
            "appartenere a persone diverse.",
            "L'IA richiede una chiave configurata e resta consultiva: "
            "le entità proposte vanno verificate sulle fonti.",
        ],
    },
}


def preset_names() -> list[str]:
    """Restituisce i nomi dei preset disponibili, in ordine di definizione."""
    return list(PRESETS)


def _canonical_name(name: Any) -> str:
    if isinstance(name, str):
        candidate = name.strip().lower()
        if candidate in PRESETS:
            return candidate
    raise ValueError(
        f"Preset sconosciuto: {name!r}. "
        f"Preset disponibili: {', '.join(preset_names())}."
    )


def _explicit_wins(key: str, value: Any) -> bool:
    """True se il valore esplicito deve vincere sul preset."""
    if value is None:
        return False
    if key in _LIST_KEYS and isinstance(value, (list, tuple)) and not value:
        return False
    return True


def _copy_value(key: str, value: Any) -> Any:
    copied = copy.deepcopy(value)
    if key in _LIST_KEYS and isinstance(copied, tuple):
        copied = list(copied)
    return copied


def resolve_preset(
    name: str,
    explicit: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Risolvi ``name`` applicando gli override espliciti dell'utente.

    Restituisce un dict con:

    - ``name``: nome canonico del preset;
    - ``description``: descrizione italiana;
    - ``settings``: impostazioni finali (preset + override vincenti,
      incluse eventuali chiavi esplicite non presenti nel preset);
    - ``applied``: sole impostazioni provenienti dal preset e non
      sovrascritte da un valore esplicito;
    - ``overridden``: chiavi del preset dove il valore esplicito vince;
    - ``notes``: avvertenze italiane del preset.

    Un valore esplicito vince solo se non è ``None`` e, per
    ``export_format``/``external_tools``, se la lista non è vuota.
    ``PRESETS`` non viene mai mutato: liste e note sono copie profonde.
    """
    canonical = _canonical_name(name)
    preset = PRESETS[canonical]
    preset_settings: dict[str, Any] = preset["settings"]

    if explicit is None:
        explicit = {}
    if not isinstance(explicit, Mapping):
        raise TypeError(
            "explicit deve essere una mappa chiave->valore oppure None."
        )

    winning: dict[str, Any] = {
        key: _copy_value(key, value)
        for key, value in explicit.items()
        if _explicit_wins(key, value)
    }

    overridden = [key for key in preset_settings if key in winning]
    applied = {
        key: _copy_value(key, value)
        for key, value in preset_settings.items()
        if key not in winning
    }

    settings: dict[str, Any] = {}
    for key, value in preset_settings.items():
        if key in winning:
            settings[key] = _copy_value(key, winning[key])
        else:
            settings[key] = _copy_value(key, value)
    for key, value in winning.items():
        if key not in settings:
            settings[key] = _copy_value(key, value)

    return {
        "name": canonical,
        "description": preset["description"],
        "settings": settings,
        "applied": applied,
        "overridden": overridden,
        "notes": copy.deepcopy(preset["notes"]),
    }


def describe_preset(name: str) -> list[str]:
    """Righe italiane leggibili che descrivono il preset per la CLI.

    Pensate per essere stampate prima della scansione: nome,
    descrizione, ogni impostazione come ``chiave = valore`` e note.
    """
    resolution = resolve_preset(name)
    lines = [
        f"Preset: {resolution['name']}",
        resolution["description"],
        "Impostazioni applicate dal preset "
        "(un valore esplicito in CLI vince sempre):",
    ]
    for key, value in resolution["settings"].items():
        lines.append(f"  {key} = {value}")
    if resolution["notes"]:
        lines.append("Note:")
        lines.extend(f"  - {note}" for note in resolution["notes"])
    return lines


def apply_preset_to_args(
    args: Any,
    explicit_keys: set[str] | None = None,
    name: str | None = None,
) -> dict[str, Any]:
    """Applica un preset agli attributi di ``args`` e restituisce la risoluzione.

    Il nome del preset viene da ``name`` se dato, altrimenti da
    ``args.preset`` (o ``args.preset_name``). ``explicit_keys`` contiene
    le chiavi impostate esplicitamente dall'utente in CLI: quelle non
    vengono mai sovrascritte se il loro valore vince secondo le regole
    di :func:`resolve_preset` (non ``None``; liste non vuote per
    ``export_format``/``external_tools``). In particolare, se
    ``export_format`` non è tra le chiavi esplicite vincenti, viene
    impostata la lista del preset (una copia, mai l'oggetto in
    ``PRESETS``).
    """
    if name is None:
        name = getattr(args, "preset", None)
    if name is None:
        name = getattr(args, "preset_name", None)
    if name is None:
        raise ValueError(
            "Nessun preset indicato: imposta args.preset oppure passa "
            f"name. Preset disponibili: {', '.join(preset_names())}."
        )

    explicit_key_set = set(explicit_keys) if explicit_keys else set()
    explicit = {
        key: getattr(args, key)
        for key in explicit_key_set
        if hasattr(args, key)
    }

    resolution = resolve_preset(name, explicit)

    # Solo le impostazioni davvero provenienti dal preset vengono
    # scritte su args; gli override espliciti restano intatti.
    for key, value in resolution["applied"].items():
        setattr(args, key, _copy_value(key, value))

    return resolution
