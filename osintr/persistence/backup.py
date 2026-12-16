"""Backup/ripristino locale di configurazione e archivio casi.

Formato ZIP v1, solo libreria standard:

- ``manifest.json``: metadati e SHA-256 dei payload, mai valori segreti;
- ``config.public.json``: sole impostazioni non segrete in allowlist;
- ``cases.db``: snapshot SQLite coerente, con valori segreti noti e
  pattern di credenziali redatti nella copia;
- ``config.secrets.enc`` (opzionale): chiavi API cifrate e autenticate
  con passphrase. La passphrase non e' mai un argomento CLI e non viene
  salvata o stampata.

Il ripristino valida archivio, manifest, hash, JSON e SQLite prima di
toccare le destinazioni. Senza ``overwrite`` rifiuta destinazioni gia'
presenti; con ``overwrite`` crea copie di sicurezza 0600 e, se il backup
non contiene segreti, preserva le chiavi gia' presenti.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .. import __version__
from ..config import CONFIG_KEYS, Config, default_config_dir
from .cases import default_cases_db

FORMAT = "osintr.backup"
FORMAT_VERSION = 1
MANIFEST_NAME = "manifest.json"
PUBLIC_CONFIG_NAME = "config.public.json"
CASES_NAME = "cases.db"
SECRETS_NAME = "config.secrets.enc"
_ALLOWED_ENTRIES = {MANIFEST_NAME, PUBLIC_CONFIG_NAME, CASES_NAME, SECRETS_NAME}
_PUBLIC_CONFIG_KEYS = {
    "REPORTER_COUNTRY",
    "GEMINI_MODELS",
    "GROQ_MODELS",
    "OPENROUTER_MODELS",
}
_SECRET_CONFIG_KEYS = {name for name, _desc, _url in CONFIG_KEYS}
_MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
_MAX_ENTRY_BYTES = 1024 * 1024 * 1024
_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
_PBKDF2_ITERATIONS = 600_000
_ENCRYPTED_MAGIC = b"OSINTR-BACKUP-SECRETS-V1\n"
_REQUIRED_CASE_TABLES = {
    "cases",
    "case_notes",
    "case_targets",
    "case_events",
    "watch_snapshots",
}


class BackupError(ValueError):
    """Errore backup/ripristino con messaggio sicuro da mostrare."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value: Mapping[str, Any]) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def _is_secret_config_key(name: str) -> bool:
    upper = str(name).upper()
    return upper in _SECRET_CONFIG_KEYS or any(
        marker in upper
        for marker in (
            "API_KEY",
            "APIKEY",
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "PASSWD",
            "SESSION",
            "PRIVATE_KEY",
            "CREDENTIAL",
        )
    )


def _load_config_strict(config_dir: Path) -> tuple[dict[str, Any], bool]:
    path = config_dir / "config.json"
    if not path.exists():
        return {}, False
    if path.is_symlink() or not path.is_file():
        raise BackupError("config.json non e' un file regolare: backup interrotto")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError(
            "config.json illeggibile o JSON non valido: backup interrotto, "
            "nessun dato sovrascritto"
        ) from exc
    if not isinstance(value, dict):
        raise BackupError("config.json non contiene un oggetto JSON: backup interrotto")
    return value, True


def _split_config(
    config: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    public: dict[str, Any] = {}
    secret: dict[str, Any] = {}
    omitted: list[str] = []
    for raw_name, value in config.items():
        name = str(raw_name)
        if name in _PUBLIC_CONFIG_KEYS and isinstance(value, (str, int, float, bool)):
            public[name] = value
        elif _is_secret_config_key(name):
            if value not in (None, ""):
                secret[name] = value
        else:
            # Chiavi sconosciute: mai in chiaro nel backup. Con passphrase
            # viaggiano nel payload cifrato; senza, vengono dichiarate
            # omesse per nome e non ripristinate.
            omitted.append(name)
            if value not in (None, ""):
                secret[name] = value
    return public, secret, sorted(omitted)


def _known_secret_values(config: Mapping[str, Any]) -> list[str]:
    values: set[str] = set()
    merged = dict(config)
    for name, _desc, _url in CONFIG_KEYS:
        if os.environ.get(name):
            merged[name] = os.environ[name]
    for name, value in merged.items():
        if _is_secret_config_key(str(name)) and isinstance(value, str):
            cleaned = "".join(value.split())
            if len(cleaned) >= 8:
                values.add(value)
                values.add(cleaned)
    return sorted(values, key=len, reverse=True)


def _redact_text_unbounded(text: str, known_values: list[str]) -> tuple[str, int]:
    from ..analysis.graph_model import _SECRET_PATTERNS

    redactions = 0
    out = text
    for value in known_values:
        count = out.count(value)
        if count:
            out = out.replace(value, "[redatto]")
            redactions += count
    for pattern, replacement in _SECRET_PATTERNS:
        out, count = pattern.subn(replacement, out)
        redactions += count
    return out, redactions


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _snapshot_cases(source: Path, known_values: list[str]) -> tuple[bytes, int, dict[str, int]]:
    if source.is_symlink() or not source.is_file():
        raise BackupError("archivio casi non e' un file regolare: backup interrotto")
    with tempfile.TemporaryDirectory(prefix="osintr-backup-") as tmp:
        snapshot = Path(tmp) / CASES_NAME
        try:
            src = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
            try:
                dst = sqlite3.connect(str(snapshot), timeout=5.0)
                try:
                    src.backup(dst)
                finally:
                    dst.close()
            finally:
                src.close()
        except sqlite3.Error as exc:
            raise BackupError("archivio casi SQLite illeggibile: backup interrotto") from exc

        redactions = 0
        counts: dict[str, int] = {}
        try:
            conn = sqlite3.connect(str(snapshot), timeout=5.0)
            try:
                conn.execute("PRAGMA busy_timeout=5000")
                integrity = conn.execute("PRAGMA integrity_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    raise BackupError("archivio casi SQLite non integro: backup interrotto")
                table_sql = {
                    str(row[0]): str(row[1] or "")
                    for row in conn.execute(
                        "SELECT name, sql FROM sqlite_master WHERE type='table' "
                        "AND name NOT LIKE 'sqlite_%' ORDER BY name"
                    )
                }
                tables = list(table_sql)
                missing = _REQUIRED_CASE_TABLES.difference(tables)
                if missing:
                    raise BackupError(
                        "archivio casi senza tabelle attese: " + ", ".join(sorted(missing))
                    )
                for table in tables:
                    counts[table] = int(
                        conn.execute(f"SELECT COUNT(*) FROM {_quote_ident(table)}").fetchone()[0]
                    )
                    columns = [
                        str(row[1])
                        for row in conn.execute(f"PRAGMA table_info({_quote_ident(table)})")
                    ]
                    if not columns:
                        continue
                    select_cols = ", ".join(_quote_ident(c) for c in columns)
                    without_rowid = "WITHOUT ROWID" in table_sql[table].upper()
                    if without_rowid:
                        rows = [
                            (None, *row)
                            for row in conn.execute(
                                f"SELECT {select_cols} FROM {_quote_ident(table)}"
                            ).fetchall()
                        ]
                    else:
                        rows = conn.execute(
                            f"SELECT rowid, {select_cols} FROM {_quote_ident(table)}"
                        ).fetchall()
                    for row in rows:
                        rowid = row[0]
                        updates: dict[str, Any] = {}
                        for column, value in zip(columns, row[1:]):
                            if isinstance(value, str):
                                cleaned, count = _redact_text_unbounded(value, known_values)
                                if count:
                                    updates[column] = cleaned
                                    redactions += count
                            elif isinstance(value, bytes):
                                try:
                                    text = value.decode("utf-8")
                                except UnicodeDecodeError:
                                    continue
                                cleaned, count = _redact_text_unbounded(text, known_values)
                                if count:
                                    updates[column] = cleaned.encode("utf-8")
                                    redactions += count
                        if updates:
                            assignments = ", ".join(
                                f"{_quote_ident(c)}=?" for c in updates
                            )
                            if rowid is None:
                                where = " AND ".join(
                                    f"{_quote_ident(c)} IS ?" for c in columns
                                )
                                conn.execute(
                                    f"UPDATE {_quote_ident(table)} SET {assignments} WHERE {where}",
                                    (*updates.values(), *row[1:]),
                                )
                            else:
                                conn.execute(
                                    f"UPDATE {_quote_ident(table)} SET {assignments} WHERE rowid=?",
                                    (*updates.values(), rowid),
                                )
                conn.commit()
                conn.execute("VACUUM")
                integrity = conn.execute("PRAGMA integrity_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    raise BackupError("snapshot casi non integro dopo redazione")
            finally:
                conn.close()
        except BackupError:
            raise
        except sqlite3.Error as exc:
            raise BackupError("snapshot casi SQLite non valido: backup interrotto") from exc
        return snapshot.read_bytes(), redactions, counts


def _derive_keys(passphrase: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iterations, dklen=64
    )
    return material[:32], material[32:]


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    produced = 0
    while produced < length:
        block = hmac.new(
            key,
            b"osintr-backup-stream-v1\0" + nonce + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()
        blocks.append(block)
        produced += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _encrypt_secrets(payload: Mapping[str, Any], passphrase: str) -> bytes:
    if len(passphrase) < 12:
        raise BackupError("passphrase troppo corta: servono almeno 12 caratteri")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    header = {
        "format": "osintr.backup-secrets",
        "version": 1,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": _PBKDF2_ITERATIONS,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "cipher": "HMAC-SHA256-CTR",
        "mac": "HMAC-SHA256",
    }
    header_bytes = _json_bytes(header)
    plaintext = _json_bytes(payload)
    enc_key, mac_key = _derive_keys(passphrase, salt, _PBKDF2_ITERATIONS)
    ciphertext = _xor(plaintext, _keystream(enc_key, nonce, len(plaintext)))
    tag = hmac.new(
        mac_key,
        b"osintr-backup-secrets-v1\0" + header_bytes + ciphertext,
        hashlib.sha256,
    ).digest()
    return (
        _ENCRYPTED_MAGIC
        + len(header_bytes).to_bytes(4, "big")
        + header_bytes
        + tag
        + ciphertext
    )


def _decrypt_secrets(data: bytes, passphrase: str | None) -> dict[str, Any]:
    if not passphrase:
        raise BackupError(
            "backup con chiavi cifrate: passphrase richiesta "
            "(prompt o OSINTR_BACKUP_PASSPHRASE)"
        )
    try:
        if not data.startswith(_ENCRYPTED_MAGIC):
            raise ValueError("magic")
        offset = len(_ENCRYPTED_MAGIC)
        header_len = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        if header_len <= 0 or header_len > 8192:
            raise ValueError("header")
        header_bytes = data[offset : offset + header_len]
        offset += header_len
        header = json.loads(header_bytes.decode("utf-8"))
        tag = data[offset : offset + 32]
        ciphertext = data[offset + 32 :]
        if len(tag) != 32 or not ciphertext:
            raise ValueError("payload")
        if (
            header.get("format") != "osintr.backup-secrets"
            or header.get("version") != 1
            or header.get("kdf") != "PBKDF2-HMAC-SHA256"
            or header.get("cipher") != "HMAC-SHA256-CTR"
            or header.get("mac") != "HMAC-SHA256"
        ):
            raise ValueError("schema")
        iterations = int(header["iterations"])
        if iterations < 100_000 or iterations > 2_000_000:
            raise ValueError("iterations")
        salt = bytes.fromhex(str(header["salt"]))
        nonce = bytes.fromhex(str(header["nonce"]))
        if len(salt) != 16 or len(nonce) != 16:
            raise ValueError("salt/nonce")
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError("payload chiavi cifrate non valido") from exc
    enc_key, mac_key = _derive_keys(passphrase, salt, iterations)
    expected = hmac.new(
        mac_key,
        b"osintr-backup-secrets-v1\0" + header_bytes + ciphertext,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(tag, expected):
        raise BackupError("passphrase errata o backup chiavi alterato")
    plaintext = _xor(ciphertext, _keystream(enc_key, nonce, len(ciphertext)))
    try:
        value = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError("payload chiavi decifrato non valido") from exc
    if not isinstance(value, dict):
        raise BackupError("payload chiavi decifrato non e' un oggetto JSON")
    return value


def _atomic_write(path: Path, data: bytes, *, overwrite: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        raise BackupError(f"file gia' presente, non sovrascrivo: {path}")
    if path.is_symlink():
        raise BackupError(f"rifiuto scrittura su symlink: {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def create_backup(
    output: str | Path,
    *,
    config_dir: str | Path | None = None,
    cases_db: str | Path | None = None,
    include_secrets: bool = False,
    passphrase: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Crea un backup locale; il riepilogo non contiene valori segreti."""

    out = Path(output).expanduser()
    if out.exists() and not overwrite:
        raise BackupError(f"backup gia' presente, non sovrascrivo: {out}")
    cfg_dir = Path(config_dir).expanduser() if config_dir else Path(default_config_dir())
    cases_path = Path(cases_db).expanduser() if cases_db else default_cases_db()
    if out.resolve() in {(cfg_dir / "config.json").resolve(), cases_path.resolve()}:
        raise BackupError("output backup coincide con config/casi sorgente: rifiutato")
    config, config_present = _load_config_strict(cfg_dir)
    cases_present = cases_path.exists()
    if not config_present and not cases_present:
        raise BackupError("nessuna configurazione e nessun archivio casi da salvare")
    if include_secrets and not passphrase:
        raise BackupError(
            "per includere le chiavi serve una passphrase "
            "(prompt o OSINTR_BACKUP_PASSPHRASE)"
        )

    public, secret, omitted = _split_config(config)
    entries: dict[str, bytes] = {PUBLIC_CONFIG_NAME: _json_bytes(public)}
    redactions = 0
    case_counts: dict[str, int] = {}
    if cases_present:
        cases_bytes, redactions, case_counts = _snapshot_cases(
            cases_path, _known_secret_values(config)
        )
        entries[CASES_NAME] = cases_bytes
    secret_names = sorted(
        name for name in secret if _is_secret_config_key(name)
    )
    encrypted_names: list[str] = []
    if include_secrets:
        entries[SECRETS_NAME] = _encrypt_secrets(secret, passphrase or "")
        encrypted_names = sorted(secret)

    created = _now()
    manifest: dict[str, Any] = {
        "format": FORMAT,
        "version": FORMAT_VERSION,
        "created_at": created.isoformat(),
        "osintr_version": __version__,
        "config_present": config_present,
        "cases_present": cases_present,
        "public_config_keys": sorted(public),
        "secret_config_keys_encrypted": encrypted_names,
        "secret_config_keys_excluded": [] if include_secrets else secret_names,
        "unknown_config_keys_omitted": [] if include_secrets else omitted,
        "cases_redactions": redactions,
        "case_counts": case_counts,
        "entries": [
            {
                "name": name,
                "size": len(data),
                "sha256": _sha256(data),
                "encrypted": name == SECRETS_NAME,
            }
            for name, data in sorted(entries.items())
        ],
        "warnings": [
            "Il backup contiene dati di indagine sensibili: conservarlo cifrato o in luogo sicuro.",
            "Le chiavi API non sono mai in chiaro nel manifest o nel riepilogo.",
        ],
    }
    manifest_bytes = _json_bytes(manifest)

    # Costruisci in memoria/temp e pubblica atomicamente: un errore a
    # meta' non lascia un backup parziale con nome definitivo.
    with tempfile.TemporaryDirectory(prefix="osintr-backup-zip-") as tmp:
        tmp_zip = Path(tmp) / "backup.zip"
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in [(MANIFEST_NAME, manifest_bytes), *sorted(entries.items())]:
                info = zipfile.ZipInfo(
                    name, date_time=created.timetuple()[:6]
                )
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o600 << 16
                archive.writestr(info, data)
        _atomic_write(out, tmp_zip.read_bytes(), overwrite=overwrite)

    return {
        "backup": str(out),
        "created_at": manifest["created_at"],
        "manifest_sha256": _sha256(manifest_bytes),
        "config_present": config_present,
        "cases_present": cases_present,
        "public_config_keys": sorted(public),
        "secret_config_keys_encrypted": encrypted_names,
        "secret_config_keys_excluded": manifest["secret_config_keys_excluded"],
        "unknown_config_keys_omitted": manifest["unknown_config_keys_omitted"],
        "cases_redactions": redactions,
        "case_counts": case_counts,
        "chiavi_in_chiaro": False,
        "nota": "Backup della sola config su file: chiavi solo in variabili d'ambiente non sono incluse.",
    }


def _read_archive(path: Path) -> tuple[dict[str, Any], dict[str, bytes]]:
    if path.is_symlink() or not path.is_file():
        raise BackupError("backup non trovato o non e' un file regolare")
    if path.stat().st_size > _MAX_ARCHIVE_BYTES:
        raise BackupError("backup troppo grande")
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                raise BackupError("backup con voci duplicate")
            if not set(names).issubset(_ALLOWED_ENTRIES):
                raise BackupError("backup con voci non previste")
            if MANIFEST_NAME not in names or PUBLIC_CONFIG_NAME not in names:
                raise BackupError("backup incompleto: manifest/config mancanti")
            total = 0
            payloads: dict[str, bytes] = {}
            for info in infos:
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise BackupError("backup con symlink rifiutato")
                if info.file_size > _MAX_ENTRY_BYTES:
                    raise BackupError("voce backup troppo grande")
                total += info.file_size
                if total > _MAX_TOTAL_BYTES:
                    raise BackupError("backup espanso troppo grande")
                if info.compress_size and info.file_size / info.compress_size > 1000:
                    raise BackupError("backup con rapporto di compressione anomalo")
                payloads[info.filename] = archive.read(info)
    except BackupError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        raise BackupError("backup ZIP illeggibile") from exc

    try:
        manifest = json.loads(payloads[MANIFEST_NAME].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError("manifest backup non valido") from exc
    if not isinstance(manifest, dict):
        raise BackupError("manifest backup non e' un oggetto JSON")
    if manifest.get("format") != FORMAT or manifest.get("version") != FORMAT_VERSION:
        raise BackupError("formato backup non supportato")
    for field in (
        "public_config_keys",
        "secret_config_keys_encrypted",
        "secret_config_keys_excluded",
        "unknown_config_keys_omitted",
    ):
        value = manifest.get(field, [])
        if not isinstance(value, list) or any(
            not isinstance(item, str)
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", item)
            for item in value
        ):
            raise BackupError(f"manifest backup con {field} non valido")
    for field in ("created_at", "osintr_version"):
        if field in manifest and (
            not isinstance(manifest[field], str) or len(manifest[field]) > 80
        ):
            raise BackupError(f"manifest backup con {field} non valido")
    declared = manifest.get("entries")
    if not isinstance(declared, list):
        raise BackupError("manifest backup senza elenco voci")
    declared_map: dict[str, Mapping[str, Any]] = {}
    for item in declared:
        if not isinstance(item, Mapping) or not isinstance(item.get("name"), str):
            raise BackupError("manifest backup con voce malformata")
        name = str(item["name"])
        if name in declared_map or name not in _ALLOWED_ENTRIES - {MANIFEST_NAME}:
            raise BackupError("manifest backup con voce duplicata o non prevista")
        declared_map[name] = item
    actual = set(payloads) - {MANIFEST_NAME}
    if set(declared_map) != actual:
        raise BackupError("manifest backup incoerente con le voci ZIP")
    for name, item in declared_map.items():
        data = payloads[name]
        if item.get("size") != len(data) or item.get("sha256") != _sha256(data):
            raise BackupError(f"hash/dimensione non validi per {name}")
        if bool(item.get("encrypted")) != (name == SECRETS_NAME):
            raise BackupError(f"marcatura cifratura incoerente per {name}")
    if bool(manifest.get("cases_present")) != (CASES_NAME in payloads):
        raise BackupError("manifest backup incoerente su presenza casi")
    if bool(manifest.get("secret_config_keys_encrypted")) != (SECRETS_NAME in payloads):
        raise BackupError("manifest backup incoerente su chiavi cifrate")
    if set(manifest.get("secret_config_keys_encrypted", [])).intersection(
        manifest.get("secret_config_keys_excluded", [])
    ):
        raise BackupError("manifest backup con chiavi sia cifrate sia escluse")
    return manifest, payloads


def _validate_public_config(data: bytes) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError("config pubblica nel backup non valida") from exc
    if not isinstance(value, dict):
        raise BackupError("config pubblica nel backup non e' un oggetto JSON")
    unexpected = set(value).difference(_PUBLIC_CONFIG_KEYS)
    if unexpected:
        raise BackupError(
            "config pubblica con chiavi non consentite: " + ", ".join(sorted(unexpected))
        )
    for name, item in value.items():
        if not isinstance(item, (str, int, float, bool)) or (
            isinstance(item, float) and not math.isfinite(item)
        ):
            raise BackupError(f"valore config pubblica non valido: {name}")
    return value


def _validate_cases_bytes(data: bytes) -> dict[str, int]:
    with tempfile.TemporaryDirectory(prefix="osintr-backup-verify-") as tmp:
        path = Path(tmp) / CASES_NAME
        path.write_bytes(data)
        try:
            conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
            try:
                integrity = conn.execute("PRAGMA integrity_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    raise BackupError("archivio casi nel backup non integro")
                tables = {
                    str(row[0])
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                missing = _REQUIRED_CASE_TABLES.difference(tables)
                if missing:
                    raise BackupError(
                        "archivio casi nel backup senza tabelle attese: "
                        + ", ".join(sorted(missing))
                    )
                return {
                    table: int(
                        conn.execute(
                            f"SELECT COUNT(*) FROM {_quote_ident(table)}"
                        ).fetchone()[0]
                    )
                    for table in sorted(_REQUIRED_CASE_TABLES)
                }
            finally:
                conn.close()
        except BackupError:
            raise
        except sqlite3.Error as exc:
            raise BackupError("archivio casi nel backup SQLite non valido") from exc


def _validate_decrypted(
    manifest: Mapping[str, Any], decrypted: Mapping[str, Any]
) -> None:
    if sorted(str(name) for name in decrypted) != sorted(
        manifest.get("secret_config_keys_encrypted", [])
    ):
        raise BackupError("manifest backup incoerente sui nomi chiavi cifrate")

    def walk(value: Any) -> None:
        if isinstance(value, float) and not math.isfinite(value):
            raise BackupError("payload chiavi con numero non finito")
        if isinstance(value, Mapping):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(decrypted)


def verify_backup(
    archive_path: str | Path,
    *,
    passphrase: str | None = None,
    check_secrets: bool = False,
) -> dict[str, Any]:
    """Verifica integrita' senza ripristinare e senza stampare segreti."""

    path = Path(archive_path).expanduser()
    manifest, payloads = _read_archive(path)
    public = _validate_public_config(payloads[PUBLIC_CONFIG_NAME])
    if sorted(public) != sorted(manifest.get("public_config_keys", [])):
        raise BackupError("manifest backup incoerente su config pubblica")
    counts = _validate_cases_bytes(payloads[CASES_NAME]) if CASES_NAME in payloads else {}
    secrets_checked = False
    secret_names: list[str] = []
    if SECRETS_NAME in payloads and check_secrets:
        decrypted = _decrypt_secrets(payloads[SECRETS_NAME], passphrase)
        _validate_decrypted(manifest, decrypted)
        secret_names = sorted(str(name) for name in decrypted)
        secrets_checked = True
    return {
        "backup": str(path),
        "valido": True,
        "created_at": manifest.get("created_at"),
        "osintr_version": manifest.get("osintr_version"),
        "manifest_sha256": _sha256(payloads[MANIFEST_NAME]),
        "public_config_keys": sorted(public),
        "secret_config_keys_encrypted": manifest.get("secret_config_keys_encrypted", []),
        "secret_config_keys_excluded": manifest.get("secret_config_keys_excluded", []),
        "cases_present": CASES_NAME in payloads,
        "case_counts": counts,
        "secrets_checked": secrets_checked,
        "secret_names_decrypted": secret_names,
        "chiavi_in_chiaro": False,
    }


def _safety_copy(path: Path) -> Path | None:
    if not path.exists():
        return None
    stamp = _now().strftime("%Y%m%dT%H%M%SZ")
    candidate = path.with_name(f"{path.name}.pre-restore-{stamp}")
    counter = 1
    while candidate.exists():
        candidate = path.with_name(f"{path.name}.pre-restore-{stamp}-{counter}")
        counter += 1
    _atomic_write(candidate, path.read_bytes(), overwrite=False)
    return candidate


def restore_backup(
    archive_path: str | Path,
    *,
    config_dir: str | Path | None = None,
    cases_db: str | Path | None = None,
    passphrase: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Ripristina dopo validazione completa; riepilogo senza segreti."""

    path = Path(archive_path).expanduser()
    manifest, payloads = _read_archive(path)
    public = _validate_public_config(payloads[PUBLIC_CONFIG_NAME])
    if sorted(public) != sorted(manifest.get("public_config_keys", [])):
        raise BackupError("manifest backup incoerente su config pubblica")
    case_counts = (
        _validate_cases_bytes(payloads[CASES_NAME]) if CASES_NAME in payloads else {}
    )
    decrypted: dict[str, Any] = {}
    if SECRETS_NAME in payloads:
        decrypted = _decrypt_secrets(payloads[SECRETS_NAME], passphrase)
        _validate_decrypted(manifest, decrypted)

    cfg_dir = Path(config_dir).expanduser() if config_dir else Path(default_config_dir())
    cases_path = Path(cases_db).expanduser() if cases_db else default_cases_db()
    config_path = cfg_dir / "config.json"
    existing_config, config_exists = _load_config_strict(cfg_dir)
    cases_exists = cases_path.exists()
    if (config_exists or (CASES_NAME in payloads and cases_exists)) and not overwrite:
        raise BackupError(
            "destinazione gia' presente: usa --overwrite per sostituirla "
            "(verra' creata una copia di sicurezza)"
        )
    if cases_path.is_symlink() or config_path.is_symlink():
        raise BackupError("rifiuto ripristino su symlink")

    restored_config: dict[str, Any] = dict(public)
    omitted_secret_names: list[str] = []
    if SECRETS_NAME in payloads:
        # Payload autenticato dalla passphrase: ripristina anche eventuali
        # impostazioni future/sconosciute, mai stampandone i valori.
        restored_config.update(decrypted)
    elif config_exists:
        # Backup senza segreti: non cancellare le chiavi gia' sul device.
        for name, value in existing_config.items():
            if _is_secret_config_key(name) and value not in (None, ""):
                restored_config[name] = value

    safety: list[str] = []
    # Copie di sicurezza prima di qualunque sostituzione.
    if overwrite and config_exists:
        copy = _safety_copy(config_path)
        if copy:
            safety.append(str(copy))
    if overwrite and CASES_NAME in payloads and cases_exists:
        copy = _safety_copy(cases_path)
        if copy:
            safety.append(str(copy))

    original_config = config_path.read_bytes() if config_exists else None
    original_cases = (
        cases_path.read_bytes() if CASES_NAME in payloads and cases_exists else None
    )
    try:
        Config(directory=str(cfg_dir)).save(restored_config)
        if CASES_NAME in payloads:
            _atomic_write(cases_path, payloads[CASES_NAME], overwrite=True)
    except BaseException:
        # Rollback best-effort: mai lasciare config nuova + casi vecchi
        # (o viceversa) senza tentare di tornare allo stato precedente.
        try:
            if original_config is None:
                config_path.unlink(missing_ok=True)
            else:
                _atomic_write(config_path, original_config, overwrite=True)
        except OSError:
            pass
        try:
            if CASES_NAME in payloads:
                if original_cases is None:
                    cases_path.unlink(missing_ok=True)
                else:
                    _atomic_write(cases_path, original_cases, overwrite=True)
        except OSError:
            pass
        raise

    return {
        "backup": str(path),
        "ripristinato": True,
        "config_path": str(config_path),
        "cases_path": str(cases_path) if CASES_NAME in payloads else None,
        "public_config_keys": sorted(public),
        "secret_config_keys_restored": sorted(
            name for name in restored_config if _is_secret_config_key(name)
        ),
        "secret_config_keys_from_backup": sorted(
            name for name in decrypted if _is_secret_config_key(name)
        ),
        "unknown_config_keys_omitted": sorted(omitted_secret_names),
        "case_counts": case_counts,
        "safety_copies": safety,
        "manifest_sha256": _sha256(payloads[MANIFEST_NAME]),
        "chiavi_in_chiaro": False,
        "nota": (
            "Se il backup escludeva le chiavi, quelle gia' presenti sono state "
            "preservate; in caso contrario reimpostale con osintr --setup."
            if SECRETS_NAME not in payloads
            else "Chiavi ripristinate dal payload cifrato."
        ),
    }


__all__ = ["BackupError", "create_backup", "restore_backup", "verify_backup"]
