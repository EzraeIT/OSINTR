"""Plugin system opt-in: discovery, manifest validato, esecuzione isolata.

Regole di sicurezza (default sicuri, niente attivazioni implicite):

* I plugin sono scoperti in ``~/.osintr/plugins/<nome>/plugin.json``
  oppure in directory esplicite passate dal chiamante. La discovery
  NON esegue codice e NON abilita nulla: un plugin e' disabilitato
  finche' il suo nome non compare in una enable list esplicita
  (argomento ``enabled=`` oppure file ``~/.osintr/plugins_enabled.json``
  letto con :func:`read_enable_list`).
* Il manifest JSON dichiara ``name``, ``version``, ``entrypoint``
  (file ``.py`` relativo, dentro la directory del plugin),
  ``permissions``, ``timeout_seconds`` e ``target_types``.
* Permessi dichiarabili: ``read_report``, ``network``, ``filesystem``.
  ``network`` e ``filesystem`` NON sono concessi automaticamente:
  anche un plugin abilitato che li dichiara viene rifiutato finche'
  il chiamante non passa esplicitamente ``allow_network=True`` /
  ``allow_filesystem=True`` per quella singola esecuzione.
* Senza ``read_report`` il plugin riceve solo tipo e valore del
  target, mai il report. Con ``read_report`` il report viene ripulito
  ricorsivamente da chiavi che sembrano segreti (api key, token,
  password, cookie, ...).
* Esecuzione in subprocess separato: ``python -I`` (isolato: niente
  PYTHONPATH, niente user site), ambiente minimo senza chiavi API,
  cwd in directory temporanea vuota, input JSON su stdin, output JSON
  su stdout, timeout con uccisione dell'intero process group, limiti
  di dimensione su input/output/stderr, limiti rlimit dove disponibili.
* Un bootstrap installa un audit hook (``sys.addaudithook``, non
  rimuovibile dal plugin) che blocca per quanto possibile rete
  (eventi ``socket.*``), scritture/letture fuori da tmp+directory del
  plugin+stdlib, spawn di processi ed ``exec``/``system``/``ctypes``,
  salvo permessi esplicitamente concessi per quella esecuzione.

Limiti onesti: un subprocess Python con audit hook NON e' una sandbox
del sistema operativo. Un plugin malevolo determinato puo' cercare vie
di fuga (bug dell'interprete, syscall dirette via estensioni native
gia' caricate, side channel). Abilitare un plugin significa fidarsi
del suo autore: questi controlli riducono gli incidenti e gli abusi
banali, non sostituiscono container/VM/permessi OS per codice non
fidato. Per questo il default e' disabilitato e i permessi sensibili
richiedono un consenso esplicito separato.

Protocollo I/O (schema versionato):

Input su stdin::

    {"schema_version": 1,
     "plugin": {"name": "...", "version": "..."},
     "target_type": "domain", "target": "example.com",
     "report": {...} oppure {} senza permesso read_report}

Output su stdout: ``{"findings": [{...}, ...]}`` (o lista nuda).
Ogni finding: ``code`` (slug), ``severity``
(critical|high|medium|low|info), ``confidence``
(high|medium-high|medium|low, anche alta/media/bassa), ``title``,
``detail`` opzionali, ``kind`` opzionale. Un ``kind: "fact"``
dichiarato dal plugin viene declassato a ``"interpretation"``:
l'output di un plugin non e' un fatto verificato da osintr.
"""

from __future__ import annotations

import json
import math
import os
import re
import signal
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from .domain.findings import Finding

PLUGIN_SCHEMA_VERSION = 1
PERMISSIONS = ("read_report", "network", "filesystem")
DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_TIMEOUT_SECONDS = 120.0
MAX_OUTPUT_BYTES = 256 * 1024
MAX_INPUT_BYTES = 1024 * 1024
MAX_FINDINGS = 100
MAX_STDERR_BYTES = 256 * 1024
MAX_WORK_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
MAX_PLUGINS = 100
DEFAULT_TOTAL_TIMEOUT_SECONDS = 600.0
_MANIFEST_NAME = "plugin.json"
_ENABLE_FILE = "plugins_enabled.json"

_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_CODE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_TARGET_TYPE_RE = re.compile(r"^(\*|[a-z][a-z0-9_-]{0,63})$")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_CONFIDENCES = {
    "high": "high",
    "alta": "high",
    "medium-high": "medium-high",
    "medium": "medium",
    "media": "medium",
    "low": "low",
    "bassa": "low",
}
_KINDS = ("fact", "interpretation", "limit")
_SECRET_KEY_MARKERS = (
    "api_key",
    "apikey",
    "token",
    "password",
    "passwd",
    "secret",
    "authorization",
    "cookie",
    "session",
    "private_key",
    "credential",
)
_MANIFEST_FIELDS = frozenset(
    {
        "name",
        "version",
        "entrypoint",
        "permissions",
        "timeout_seconds",
        "target_types",
        "description",
    }
)


class PluginError(ValueError):
    """Errore plugin (manifest, permessi, esecuzione), in italiano."""


@dataclass(frozen=True)
class PluginManifest:
    name: str
    version: str
    entrypoint: str
    permissions: tuple[str, ...] = ()
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    target_types: tuple[str, ...] = ("*",)
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "entrypoint": self.entrypoint,
            "permissions": list(self.permissions),
            "timeout_seconds": self.timeout_seconds,
            "target_types": list(self.target_types),
            "description": self.description,
        }


@dataclass(frozen=True)
class PluginInfo:
    manifest: PluginManifest
    directory: Path
    entrypoint_path: Path
    enabled: bool = False

    @property
    def name(self) -> str:
        return self.manifest.name

    def to_dict(self) -> dict[str, Any]:
        data = self.manifest.to_dict()
        data.update(
            {
                "directory": str(self.directory),
                "enabled": self.enabled,
            }
        )
        return data


@dataclass(frozen=True)
class DiscoveryResult:
    plugins: tuple[PluginInfo, ...] = ()
    errors: tuple[str, ...] = ()

    def by_name(self, name: str) -> PluginInfo | None:
        for plugin in self.plugins:
            if plugin.name == name:
                return plugin
        return None


@dataclass(frozen=True)
class PluginResult:
    plugin: str
    version: str
    findings: tuple[Finding, ...] = ()
    warnings: tuple[str, ...] = ()
    duration_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin": self.plugin,
            "version": self.version,
            "findings": [finding.to_dict() for finding in self.findings],
            "warnings": list(self.warnings),
            "duration_seconds": round(self.duration_seconds, 3),
        }


@dataclass(frozen=True)
class PluginRunReport:
    results: tuple[PluginResult, ...] = ()
    errors: tuple[Mapping[str, str], ...] = ()
    skipped: tuple[str, ...] = ()


def default_plugins_dir() -> Path:
    return Path.home() / ".osintr" / "plugins"


def default_enable_list_path() -> Path:
    return Path.home() / ".osintr" / _ENABLE_FILE


def read_enable_list(
    path: str | os.PathLike[str] | None = None,
) -> tuple[str, ...]:
    """Legge l'enable list esplicita. File assente: nessun plugin abilitato.

    Formati: ``{"enabled": ["nome", ...]}`` oppure lista nuda di nomi.
    Contenuto malformato: errore, mai abilitazioni indovinate.
    """
    target = Path(path).expanduser() if path is not None else default_enable_list_path()
    try:
        if target.stat().st_size > MAX_MANIFEST_BYTES:
            raise PluginError(f"enable list plugin troppo grande ({target})")
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ()
    except OSError as exc:
        raise PluginError(f"enable list plugin non leggibile ({target}): {exc}") from exc
    try:
        payload = json.loads(raw)
    except ValueError:
        raise PluginError(f"enable list plugin non valida ({target}): JSON illeggibile") from None
    names = payload.get("enabled") if isinstance(payload, Mapping) else payload
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise PluginError(
            'enable list plugin non valida: atteso {"enabled": ["nome", ...]}'
        )
    cleaned = []
    for name in names:
        if not _NAME_RE.match(name.strip()):
            raise PluginError(f"enable list plugin: nome non valido: {name!r}")
        if name.strip() not in cleaned:
            cleaned.append(name.strip())
    return tuple(cleaned)


def save_enable_list(
    enabled: Iterable[str],
    path: str | os.PathLike[str] | None = None,
) -> Path:
    """Scrive l'enable list in modo atomico con permessi 0600."""
    names = []
    for name in enabled:
        if not isinstance(name, str) or not _NAME_RE.match(name.strip()):
            raise PluginError(f"nome plugin non valido per enable list: {name!r}")
        if name.strip() not in names:
            names.append(name.strip())
    target = Path(path).expanduser() if path is not None else default_enable_list_path()
    parent = target.parent
    created = not parent.exists()
    parent.mkdir(parents=True, exist_ok=True)
    if created:
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    content = (json.dumps({"enabled": names}, indent=2) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(parent)
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return target


def validate_manifest(raw: Any, context: str = "manifest plugin") -> PluginManifest:
    """Valida un manifest gia' decodificato. Errori in italiano."""
    if not isinstance(raw, Mapping):
        raise PluginError(f"{context}: atteso oggetto JSON")
    unknown = set(raw) - _MANIFEST_FIELDS
    if unknown:
        raise PluginError(
            f"{context}: campi sconosciuti: {', '.join(sorted(map(str, unknown)))} "
            f"(ammessi: {', '.join(sorted(_MANIFEST_FIELDS))})"
        )
    name = raw.get("name")
    if not isinstance(name, str) or not _NAME_RE.match(name.strip()):
        raise PluginError(
            f"{context}: name obbligatorio, slug minuscolo (es. mio-plugin)"
        )
    version = raw.get("version")
    if not isinstance(version, str) or not _VERSION_RE.match(version.strip()):
        raise PluginError(f"{context}: version obbligatoria in forma X.Y.Z")
    entrypoint = raw.get("entrypoint")
    if not isinstance(entrypoint, str) or not entrypoint.strip():
        raise PluginError(f"{context}: entrypoint obbligatorio (file .py relativo)")
    entrypoint = entrypoint.strip()
    entry_path = Path(entrypoint)
    if entry_path.is_absolute() or ".." in entry_path.parts:
        raise PluginError(
            f"{context}: entrypoint deve restare dentro la directory del plugin"
        )
    if entry_path.suffix != ".py":
        raise PluginError(f"{context}: entrypoint deve essere un file .py")

    permissions_raw = raw.get("permissions", [])
    if not isinstance(permissions_raw, list) or not all(
        isinstance(item, str) for item in permissions_raw
    ):
        raise PluginError(f"{context}: permissions deve essere una lista di stringhe")
    permissions = []
    for item in permissions_raw:
        permission = item.strip().lower()
        if permission not in PERMISSIONS:
            raise PluginError(
                f"{context}: permesso sconosciuto {item!r} "
                f"(ammessi: {', '.join(PERMISSIONS)})"
            )
        if permission not in permissions:
            permissions.append(permission)

    timeout_raw = raw.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, (int, float)):
        raise PluginError(f"{context}: timeout_seconds deve essere un numero")
    timeout = float(timeout_raw)
    if not (0.1 <= timeout <= MAX_TIMEOUT_SECONDS):
        raise PluginError(
            f"{context}: timeout_seconds fuori intervallo 0.1-{MAX_TIMEOUT_SECONDS:g}"
        )

    target_types_raw = raw.get("target_types", ["*"])
    if (
        not isinstance(target_types_raw, list)
        or not target_types_raw
        or not all(isinstance(item, str) for item in target_types_raw)
    ):
        raise PluginError(
            f"{context}: target_types deve essere una lista non vuota di stringhe"
        )
    target_types = []
    for item in target_types_raw:
        target_type = item.strip().lower()
        if not _TARGET_TYPE_RE.match(target_type):
            raise PluginError(f"{context}: target_type non valido: {item!r}")
        if target_type not in target_types:
            target_types.append(target_type)

    description = raw.get("description", "")
    if not isinstance(description, str) or len(description) > 300:
        raise PluginError(f"{context}: description deve essere testo (max 300)")

    return PluginManifest(
        name=name.strip(),
        version=version.strip(),
        entrypoint=entrypoint,
        permissions=tuple(permissions),
        timeout_seconds=timeout,
        target_types=tuple(target_types),
        description=description.strip(),
    )


def _load_plugin_dir(
    directory: Path, enabled: frozenset[str]
) -> PluginInfo:
    manifest_path = directory / _MANIFEST_NAME
    try:
        if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
            raise PluginError(f"manifest troppo grande ({manifest_path})")
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PluginError(f"manifest non leggibile ({manifest_path}): {exc}") from exc
    except ValueError:
        raise PluginError(f"manifest non valido ({manifest_path}): JSON illeggibile") from None
    manifest = validate_manifest(raw, f"manifest {directory.name}")
    base = directory.resolve()
    entrypoint_path = (base / manifest.entrypoint).resolve()
    try:
        entrypoint_path.relative_to(base)
    except ValueError:
        raise PluginError(
            f"plugin {manifest.name}: entrypoint fuori dalla directory del plugin"
        ) from None
    if not entrypoint_path.is_file():
        raise PluginError(
            f"plugin {manifest.name}: entrypoint non trovato: {manifest.entrypoint}"
        )
    return PluginInfo(
        manifest=manifest,
        directory=base,
        entrypoint_path=entrypoint_path,
        enabled=manifest.name in enabled,
    )


def discover_plugins(
    extra_dirs: Iterable[str | os.PathLike[str]] | None = None,
    *,
    enabled: Iterable[str] = (),
    include_default_dir: bool = True,
) -> DiscoveryResult:
    """Scopre i plugin senza eseguirli e senza abilitarli.

    Ogni directory cercata puo' essere un plugin (contiene
    ``plugin.json``) oppure un contenitore di plugin (sottodirectory
    con ``plugin.json``). Directory assenti vengono ignorate; manifest
    malformati finiscono in ``errors`` senza bloccare gli altri.
    Nomi duplicati: vince il primo trovato, gli altri sono errori.
    """
    enabled_set = frozenset(
        name.strip() for name in enabled if isinstance(name, str) and name.strip()
    )
    roots: list[Path] = []
    if include_default_dir:
        roots.append(default_plugins_dir())
    for item in extra_dirs or ():
        roots.append(Path(item).expanduser())

    plugins: list[PluginInfo] = []
    errors: list[str] = []
    seen: dict[str, Path] = {}
    for root in roots:
        if not root.is_dir():
            continue
        candidates: list[Path] = []
        if (root / _MANIFEST_NAME).is_file():
            candidates.append(root)
        else:
            candidates.extend(
                child
                for child in sorted(root.iterdir(), key=lambda p: p.name)
                if child.is_dir() and (child / _MANIFEST_NAME).is_file()
            )
        for candidate in candidates:
            try:
                plugin = _load_plugin_dir(candidate, enabled_set)
            except PluginError as exc:
                errors.append(str(exc))
                continue
            if plugin.name in seen:
                errors.append(
                    f"plugin duplicato {plugin.name!r}: tenuto {seen[plugin.name]}, "
                    f"ignorato {candidate}"
                )
                continue
            seen[plugin.name] = candidate
            plugins.append(plugin)
            if len(plugins) >= MAX_PLUGINS:
                errors.append(
                    f"troppi plugin: discovery fermata a {MAX_PLUGINS}"
                )
                return DiscoveryResult(
                    plugins=tuple(plugins), errors=tuple(errors[:50])
                )
    return DiscoveryResult(plugins=tuple(plugins), errors=tuple(errors[:50]))


_SECRET_VALUE_PATTERNS = (
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer [redatto]"),
    (re.compile(
        r"(?i)\b(api[_-]?key|apikey|secret|password|passwd|token|"
        r"access[_-]?token|authorization|cookie)\b(\s*[:=]\s*)(\S+)"
    ), r"\1\2[redatto]"),
    (re.compile(r"(https?://)[^/@\s:]+:[^/@\s]+@"), r"\1[redatto]@"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[redatto]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[redatto]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[redatto]"),
    (re.compile(r"\bsk-(?:live|test|proj|ant)?-?[A-Za-z0-9_\-]{16,}\b"), "[redatto]"),
    (re.compile(
        r"-----BEGIN[^-]*PRIVATE KEY-----.*?-----END[^-]*PRIVATE KEY-----", re.S
    ), "[chiave privata redatta]"),
)


def _redact_secret_values(text: str) -> str:
    for pattern, replacement in _SECRET_VALUE_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def _strip_secrets(value: Any) -> Any:
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            lowered = key_text.lower()
            if any(marker in lowered for marker in _SECRET_KEY_MARKERS):
                continue
            cleaned[key_text] = _strip_secrets(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_strip_secrets(item) for item in value]
    if isinstance(value, str):
        # Anche sotto chiavi innocue: "detail: Bearer ..." o URL con
        # credenziali non devono raggiungere il plugin/report.
        return _redact_secret_values(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)


def _validate_finding(
    raw: Any, plugin: PluginInfo, index: int
) -> tuple[Finding, list[str]]:
    context = f"plugin {plugin.name}: finding[{index}]"
    if not isinstance(raw, Mapping):
        raise PluginError(f"{context}: atteso oggetto")
    warnings: list[str] = []
    code = raw.get("code")
    if not isinstance(code, str) or not _CODE_RE.match(code.strip().lower()):
        raise PluginError(f"{context}: code obbligatorio, slug minuscolo")
    code = code.strip().lower()
    severity = raw.get("severity", "info")
    if not isinstance(severity, str) or severity.strip().lower() not in _SEVERITIES:
        raise PluginError(
            f"{context}: severity deve essere una di {', '.join(_SEVERITIES)}"
        )
    confidence_raw = raw.get("confidence", "low")
    if not isinstance(confidence_raw, str) or (
        confidence_raw.strip().lower() not in _CONFIDENCES
    ):
        raise PluginError(
            f"{context}: confidence deve essere high|medium-high|medium|low"
        )
    kind = raw.get("kind", "interpretation")
    if not isinstance(kind, str) or kind.strip().lower() not in _KINDS:
        raise PluginError(f"{context}: kind deve essere fact|interpretation|limit")
    kind = kind.strip().lower()
    if kind == "fact":
        kind = "interpretation"
        warnings.append(
            f"{context}: kind 'fact' declassato a 'interpretation' "
            "(output plugin non verificato da osintr)"
        )
    title = raw.get("title", code)
    detail = raw.get("detail", "")
    basis = raw.get("basis", "")
    for field_name, value, limit in (
        ("title", title, 300),
        ("detail", detail, 4000),
        ("basis", basis, 1000),
    ):
        if not isinstance(value, str) or len(value) > limit:
            raise PluginError(
                f"{context}: {field_name} deve essere testo (max {limit})"
            )
    params = raw.get("params", {})
    if params is None:
        params = {}
    if not isinstance(params, Mapping):
        raise PluginError(f"{context}: params deve essere un oggetto")
    params = _strip_secrets(dict(params))
    try:
        params_size = len(json.dumps(params, ensure_ascii=False))
    except (TypeError, ValueError):
        raise PluginError(f"{context}: params non serializzabile in JSON") from None
    if params_size > 4000:
        raise PluginError(f"{context}: params troppo grande (max 4000 caratteri JSON)")

    finding = Finding(
        code=f"plugin:{plugin.name}:{code}",
        severity=severity.strip().lower(),
        confidence=_CONFIDENCES[confidence_raw.strip().lower()],
        kind=kind,
        area=f"plugin:{plugin.name}",
        basis=_redact_secret_values(basis.strip())
        or f"plugin {plugin.name} v{plugin.manifest.version}",
        params=params,
        title=_redact_secret_values(title.strip()),
        detail=_redact_secret_values(detail.strip()),
    )
    return finding, warnings


def _validate_output(raw_bytes: bytes, plugin: PluginInfo) -> PluginResult:
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise PluginError(
            f"plugin {plugin.name}: output non e' JSON valido su stdout"
        ) from None
    warnings: list[str] = []
    if isinstance(payload, list):
        raw_findings = payload
    elif isinstance(payload, Mapping):
        unknown = set(payload) - {"findings", "warnings", "schema_version"}
        if unknown:
            raise PluginError(
                f"plugin {plugin.name}: campi output sconosciuti: "
                f"{', '.join(sorted(map(str, unknown)))}"
            )
        raw_findings = payload.get("findings")
        raw_warnings = payload.get("warnings", [])
        if isinstance(raw_warnings, list):
            warnings.extend(
                _redact_secret_values(str(item)[:300])
                for item in raw_warnings if isinstance(item, str)
            )
    else:
        raise PluginError(
            f'plugin {plugin.name}: output atteso {{"findings": [...]}} o lista'
        )
    if not isinstance(raw_findings, list):
        raise PluginError(f"plugin {plugin.name}: findings deve essere una lista")
    if len(raw_findings) > MAX_FINDINGS:
        raise PluginError(
            f"plugin {plugin.name}: troppi finding ({len(raw_findings)}, max {MAX_FINDINGS})"
        )
    findings: list[Finding] = []
    for index, raw in enumerate(raw_findings):
        finding, finding_warnings = _validate_finding(raw, plugin, index)
        findings.append(finding)
        warnings.extend(finding_warnings)
    return PluginResult(
        plugin=plugin.name,
        version=plugin.manifest.version,
        findings=tuple(findings),
        warnings=tuple(warnings),
    )


# Bootstrap eseguito nel subprocess: installa l'audit hook e poi avvia
# l'entrypoint. Argomenti: entrypoint, permessi concessi (JSON),
# radici di lettura consentite (JSON), directory temporanea di lavoro.
_BOOTSTRAP = r"""
import json
import math
import os
import runpy
import sys

entrypoint = sys.argv[1]
granted = set(json.loads(sys.argv[2]))
read_roots = [os.path.realpath(p) for p in json.loads(sys.argv[3])]
work_dir = os.path.realpath(sys.argv[4])
plugin_dir = os.path.realpath(os.path.dirname(entrypoint))
if plugin_dir not in read_roots:
    read_roots.append(plugin_dir)
read_roots.append(work_dir)
DEV_OK = {"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"}
WRITE_FLAGS = 0
for _name in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"):
    WRITE_FLAGS |= getattr(os, _name, 0)


def _under(path, roots):
    for root in roots:
        if path == root or path.startswith(root + os.sep):
            return True
    return False


def _deny(what):
    raise PermissionError(
        "permesso negato dal runtime plugin osintr: " + what
    )


def _hook(event, args):
    if event.startswith("socket."):
        if "network" not in granted:
            _deny("rete non concessa (" + event + ")")
        return
    if event in (
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.spawn",
        "os.fork",
        "os.forkpty",
        "os.kill",
        "os.killpg",
        "os.pthread_kill",
        "signal.pthread_kill",
        "ctypes.dlopen",
        "ctypes.dlsym",
    ):
        _deny("operazione non consentita ai plugin (" + event + ")")
    if event in ("os.listdir", "os.scandir"):
        if "filesystem" in granted:
            return
        path = args[0] if args else None
        if path is None:
            return  # cwd = directory temporanea
        if isinstance(path, int):
            _deny("elenco directory non verificabile")
        resolved = os.path.realpath(
            os.fsdecode(path)
            if os.path.isabs(os.fsdecode(path))
            else os.path.join(os.getcwd(), os.fsdecode(path))
        )
        if not _under(resolved, read_roots):
            _deny("elenco directory fuori dalle radici consentite: " + resolved)
        return
    if event == "open":
        path = args[0] if args else None
        if path is None or isinstance(path, int):
            return
        try:
            path = os.fsdecode(path)
        except Exception:
            _deny("apertura file non verificabile")
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 and isinstance(args[2], int) else 0
        writing = bool(flags & WRITE_FLAGS) or (
            isinstance(mode, str) and any(c in mode for c in "wax+")
        )
        resolved = os.path.realpath(
            path if os.path.isabs(path) else os.path.join(os.getcwd(), path)
        )
        if resolved in DEV_OK:
            return
        if "filesystem" in granted:
            return
        if writing:
            if not _under(resolved, [work_dir]):
                _deny("scrittura fuori dalla directory temporanea: " + resolved)
        elif not _under(resolved, read_roots):
            _deny("lettura fuori dalle radici consentite: " + resolved)
        return
    if event in (
        "os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.truncate",
        "os.chmod", "os.chown", "os.link", "os.symlink", "os.utime",
        "os.mknod", "os.mkfifo",
    ):
        if "filesystem" in granted:
            return
        for arg in args:
            if isinstance(arg, (str, bytes, os.PathLike)):
                resolved = os.path.realpath(os.fsdecode(arg))
                if not _under(resolved, [work_dir]):
                    _deny("modifica filesystem fuori dalla directory temporanea")


sys.addaudithook(_hook)
sys.path = [p for p in sys.path if p not in ("", os.getcwd())]
if plugin_dir not in sys.path:
    sys.path.insert(0, plugin_dir)
sys.argv = [entrypoint]
runpy.run_path(entrypoint, run_name="__main__")
"""


def _allowed_read_roots(plugin: PluginInfo) -> list[str]:
    roots = {str(plugin.directory)}
    for candidate in (
        sys.prefix,
        sys.base_prefix,
        sysconfig.get_path("stdlib"),
        sysconfig.get_path("platlib"),
        sysconfig.get_path("purelib"),
    ):
        if candidate:
            roots.add(str(Path(candidate).resolve()))
    return sorted(roots)


def _minimal_env(work_dir: str) -> dict[str, str]:
    # Nessuna chiave API, nessun token: solo il minimo per l'interprete.
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": work_dir,
        "TMPDIR": work_dir,
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "OSINTR_PLUGIN": "1",
    }


def _rlimit_preexec(timeout: float, max_output_bytes: int):  # noqa: ANN202
    def apply() -> None:  # pragma: no cover - eseguito nel figlio
        try:
            import resource

            cpu = max(1, int(timeout) + 2)
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
            fsize = max_output_bytes + 1024 * 1024
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        except Exception:
            pass

    return apply


def run_plugin(
    plugin: PluginInfo,
    report: Mapping[str, Any] | None = None,
    *,
    enabled: Iterable[str] | None = None,
    target_type: str | None = None,
    target: str | None = None,
    allow_network: bool = False,
    allow_filesystem: bool = False,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
    max_input_bytes: int = MAX_INPUT_BYTES,
    timeout_cap: float | None = None,
) -> PluginResult:
    """Esegue un plugin abilitato in subprocess isolato.

    Solleva :class:`PluginError` (italiano) se il plugin non e'
    abilitato, dichiara permessi sensibili non concessi per questa
    esecuzione, il target_type non e' tra quelli dichiarati, va in
    timeout, supera i limiti o produce output non conforme.
    """
    manifest = plugin.manifest
    is_enabled = (
        manifest.name in {str(name).strip() for name in enabled}
        if enabled is not None
        else plugin.enabled
    )
    if not is_enabled:
        raise PluginError(
            f"plugin {manifest.name} disabilitato: aggiungilo esplicitamente "
            "all'enable list per eseguirlo"
        )
    if "network" in manifest.permissions and not allow_network:
        raise PluginError(
            f"plugin {manifest.name} dichiara il permesso network, non concesso "
            "automaticamente: passa allow_network=True solo se ti fidi dell'autore"
        )
    if "filesystem" in manifest.permissions and not allow_filesystem:
        raise PluginError(
            f"plugin {manifest.name} dichiara il permesso filesystem, non concesso "
            "automaticamente: passa allow_filesystem=True solo se ti fidi dell'autore"
        )
    if (
        isinstance(max_output_bytes, bool)
        or isinstance(max_input_bytes, bool)
        or not (0 < max_output_bytes <= 4 * 1024 * 1024)
        or not (0 < max_input_bytes <= 8 * 1024 * 1024)
    ):
        raise PluginError("limiti input/output plugin fuori intervallo consentito")
    # Rivalida l'entrypoint al momento dell'esecuzione (symlink
    # sostituito dopo la discovery non deve uscire dalla directory).
    base = plugin.directory.resolve()
    entrypoint_now = (base / manifest.entrypoint).resolve()
    try:
        entrypoint_now.relative_to(base)
    except ValueError:
        raise PluginError(
            f"plugin {manifest.name}: entrypoint fuori dalla directory del plugin"
        ) from None
    if not entrypoint_now.is_file():
        raise PluginError(
            f"plugin {manifest.name}: entrypoint non trovato: {manifest.entrypoint}"
        )

    report_dict: Mapping[str, Any] = report or {}
    resolved_target_type = (
        target_type
        or report_dict.get("target_type")
        or report_dict.get("type")
        or ""
    )
    resolved_target_type = str(resolved_target_type).strip().lower()
    if "*" not in manifest.target_types:
        if not resolved_target_type:
            raise PluginError(
                f"plugin {manifest.name}: target_type sconosciuto, "
                f"dichiara solo {', '.join(manifest.target_types)}"
            )
        if resolved_target_type not in manifest.target_types:
            raise PluginError(
                f"plugin {manifest.name}: target_type {resolved_target_type!r} "
                f"non tra quelli dichiarati ({', '.join(manifest.target_types)})"
            )
    resolved_target = target
    if resolved_target is None:
        raw_target = report_dict.get("target", "")
        resolved_target = raw_target if isinstance(raw_target, str) else str(raw_target)

    granted: list[str] = []
    if allow_network and "network" in manifest.permissions:
        granted.append("network")
    if allow_filesystem and "filesystem" in manifest.permissions:
        granted.append("filesystem")

    payload = {
        "schema_version": PLUGIN_SCHEMA_VERSION,
        "plugin": {"name": manifest.name, "version": manifest.version},
        "target_type": resolved_target_type,
        "target": resolved_target,
        # Senza read_report il report non lascia questo processo.
        "report": _strip_secrets(dict(report_dict))
        if "read_report" in manifest.permissions
        else {},
    }
    input_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(input_bytes) > max_input_bytes:
        raise PluginError(
            f"plugin {manifest.name}: input troppo grande "
            f"({len(input_bytes)} byte, max {max_input_bytes})"
        )

    timeout = manifest.timeout_seconds
    if timeout_cap is not None:
        if not math.isfinite(float(timeout_cap)):
            raise PluginError(f"plugin {manifest.name}: timeout non valido")
        timeout = min(timeout, float(timeout_cap))
    if not math.isfinite(timeout) or timeout <= 0:
        raise PluginError(f"plugin {manifest.name}: timeout non positivo")

    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="osintr-plugin-work-") as work_dir, \
            tempfile.TemporaryDirectory(prefix="osintr-plugin-io-") as io_dir:
        stdout_path = Path(io_dir) / "stdout.json"
        stderr_path = Path(io_dir) / "stderr.txt"
        command = [
            sys.executable,
            "-I",
            "-c",
            _BOOTSTRAP,
            str(entrypoint_now),
            json.dumps(granted),
            json.dumps(_allowed_read_roots(plugin)),
            work_dir,
        ]
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "cwd": work_dir,
            "env": _minimal_env(work_dir),
            "close_fds": True,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
            popen_kwargs["preexec_fn"] = _rlimit_preexec(timeout, max_output_bytes)
        with stdout_path.open("wb") as stdout_handle, \
                stderr_path.open("wb") as stderr_handle:
            popen_kwargs["stdout"] = stdout_handle
            popen_kwargs["stderr"] = stderr_handle
            try:
                process = subprocess.Popen(command, **popen_kwargs)
            except OSError as exc:
                raise PluginError(
                    f"plugin {manifest.name}: avvio subprocess fallito: {exc}"
                ) from exc

            def feed_stdin() -> None:
                try:
                    if process.stdin is not None:
                        process.stdin.write(input_bytes)
                        process.stdin.close()
                except (BrokenPipeError, OSError, ValueError):
                    pass

            feeder = threading.Thread(target=feed_stdin, daemon=True)
            feeder.start()
            deadline = started + timeout
            failure: str | None = None
            last_work_check = 0.0
            while process.poll() is None:
                if stderr_path.stat().st_size > MAX_STDERR_BYTES:
                    failure = (
                        f"plugin {manifest.name}: stderr oltre il limite "
                        f"di {MAX_STDERR_BYTES} byte, esecuzione interrotta"
                    )
                    break
                now = time.monotonic()
                if now - last_work_check >= 0.5:
                    last_work_check = now
                    work_bytes = sum(
                        item.stat().st_size
                        for item in Path(work_dir).rglob("*")
                        if item.is_file() and not item.is_symlink()
                    )
                    if work_bytes > MAX_WORK_BYTES:
                        failure = (
                            f"plugin {manifest.name}: file temporanei oltre "
                            f"il limite di {MAX_WORK_BYTES} byte, "
                            "esecuzione interrotta"
                        )
                        break
                if stdout_path.stat().st_size > max_output_bytes:
                    failure = (
                        f"plugin {manifest.name}: output oltre il limite "
                        f"di {max_output_bytes} byte, esecuzione interrotta"
                    )
                    break
                if time.monotonic() > deadline:
                    failure = (
                        f"plugin {manifest.name}: timeout dopo "
                        f"{timeout:g} secondi, esecuzione interrotta"
                    )
                    break
                time.sleep(0.02)
            if failure is not None:
                _kill_process_group(process)
                raise PluginError(failure)
            process.wait()
            feeder.join(timeout=1.0)

        duration = time.monotonic() - started
        if stderr_path.stat().st_size > MAX_STDERR_BYTES:
            raise PluginError(
                f"plugin {manifest.name}: stderr oltre il limite "
                f"di {MAX_STDERR_BYTES} byte, esecuzione interrotta"
            )
        output_bytes = stdout_path.read_bytes()[: max_output_bytes + 1]
        if len(output_bytes) > max_output_bytes:
            raise PluginError(
                f"plugin {manifest.name}: output oltre il limite "
                f"di {max_output_bytes} byte"
            )
        if process.returncode != 0:
            stderr_text = stderr_path.read_bytes()[:4000].decode(
                "utf-8", errors="replace"
            ).strip()
            detail = (
                f": {_redact_secret_values(stderr_text[-1000:])}"
                if stderr_text else ""
            )
            raise PluginError(
                f"plugin {manifest.name}: uscito con codice "
                f"{process.returncode}{detail}"
            )
        result = _validate_output(output_bytes, plugin)
        return PluginResult(
            plugin=result.plugin,
            version=result.version,
            findings=result.findings,
            warnings=result.warnings,
            duration_seconds=duration,
        )


def _kill_process_group(process: "subprocess.Popen[bytes]") -> None:
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        else:  # pragma: no cover
            process.kill()
    except (ProcessLookupError, PermissionError, OSError):
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover
        pass


def run_plugins(
    plugins: Iterable[PluginInfo],
    report: Mapping[str, Any] | None = None,
    *,
    enabled: Iterable[str] = (),
    target_type: str | None = None,
    target: str | None = None,
    allow_network: bool = False,
    allow_filesystem: bool = False,
    total_timeout: float = DEFAULT_TOTAL_TIMEOUT_SECONDS,
) -> PluginRunReport:
    """Esegue i plugin abilitati e pertinenti; un errore non blocca gli altri.

    ``total_timeout`` limita l'intera serie: senza, N plugin da 120 s
    terrebbero occupata la scansione per N*120 s.

    Plugin disabilitati o con target_type non pertinente finiscono in
    ``skipped``; permessi sensibili non concessi e altri errori in
    ``errors`` con messaggio italiano.
    """
    enabled_set = {str(name).strip() for name in enabled}
    report_dict: Mapping[str, Any] = report or {}
    resolved_target_type = str(
        target_type or report_dict.get("target_type") or report_dict.get("type") or ""
    ).strip().lower()

    if not math.isfinite(total_timeout) or total_timeout <= 0:
        total_timeout = DEFAULT_TOTAL_TIMEOUT_SECONDS
    deadline = time.monotonic() + min(
        float(total_timeout), DEFAULT_TOTAL_TIMEOUT_SECONDS * 6
    )
    results: list[PluginResult] = []
    errors: list[Mapping[str, str]] = []
    skipped: list[str] = []
    for plugin in plugins:
        # Enable list esplicita: decide lei. Altrimenti vale lo stato
        # di discovery (che a sua volta nasce da un'enable list).
        if enabled_set:
            if plugin.name not in enabled_set:
                skipped.append(plugin.name)
                continue
        elif not plugin.enabled:
            skipped.append(plugin.name)
            continue
        if (
            resolved_target_type
            and "*" not in plugin.manifest.target_types
            and resolved_target_type not in plugin.manifest.target_types
        ):
            skipped.append(plugin.name)
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            errors.append({
                "plugin": plugin.name,
                "error": (
                    f"plugin {plugin.name} non eseguito: tempo totale "
                    "plugin esaurito"
                ),
            })
            continue
        try:
            results.append(
                run_plugin(
                    plugin,
                    report_dict,
                    enabled=enabled_set if enabled_set else None,
                    target_type=target_type,
                    target=target,
                    allow_network=allow_network,
                    allow_filesystem=allow_filesystem,
                    timeout_cap=remaining,
                )
            )
        except PluginError as exc:
            errors.append({"plugin": plugin.name, "error": str(exc)})
    return PluginRunReport(
        results=tuple(results), errors=tuple(errors), skipped=tuple(skipped)
    )


__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_TOTAL_TIMEOUT_SECONDS",
    "MAX_FINDINGS",
    "MAX_INPUT_BYTES",
    "MAX_OUTPUT_BYTES",
    "MAX_TIMEOUT_SECONDS",
    "PERMISSIONS",
    "PLUGIN_SCHEMA_VERSION",
    "DiscoveryResult",
    "PluginError",
    "PluginInfo",
    "PluginManifest",
    "PluginResult",
    "PluginRunReport",
    "default_enable_list_path",
    "default_plugins_dir",
    "discover_plugins",
    "read_enable_list",
    "run_plugin",
    "run_plugins",
    "save_enable_list",
    "validate_manifest",
]
