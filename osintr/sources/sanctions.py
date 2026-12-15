"""Persistent OFAC SDN cache with explicit freshness and failure states.

Ported from the legacy ``Blocklists`` class (T07/T13 hardening preserved):
atomic generation + manifest commit point, OS-level inter-process lock, strict
CSV validation, legacy pair/CSV-only cache reading, ``stale`` fallback and
BTC/LTC/DOGE/SOL address support.  A failed or outdated check is never a
"no match": the explicit state lives in ``source_status['ofac']``.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - exercised only on Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - exercised only on POSIX
    msvcrt = None  # type: ignore[assignment]

OFAC_URL = "https://www.treasury.gov/ofac/downloads/sdn.csv"
_OFAC_SDN_COLUMNS = 12  # sdn.csv ufficiale: nessuna intestazione, 12 colonne
OFAC_URLS = [
    OFAC_URL,
    "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV",
]


class SanctionsCache:
    """Insiemi di indirizzi noti come sanzionati o segnalati (lowercase)."""

    def __init__(self) -> None:
        self.sets: dict[str, set[str]] = {}
        self.source_status: dict[str, dict[str, Any]] = {}

    def load(
        self,
        http,
        cache_dir: str = ".osintr_cache",
        max_age_h: int = 24,
        lock_timeout_s: float = 30.0,
    ) -> bool:
        """Load OFAC SDN once, validating the CSV before it becomes usable.

        The CSV and its JSON metadata are replaced atomically.  An expired but
        valid copy is usable only as an explicit ``stale`` fallback; it is
        never reported as a fresh/verified update.
        """
        os.makedirs(cache_dir, exist_ok=True)
        path = os.path.join(cache_dir, "ofac_sdn.csv")
        meta_path = os.path.join(cache_dir, "ofac_sdn.json")
        manifest_path = os.path.join(cache_dir, "ofac_sdn.manifest.json")
        try:
            with self._lock(cache_dir, lock_timeout_s):
                cached = self._read(path, meta_path, manifest_path)
                # A damaged/missing manifest must not erase a still-valid
                # legacy pair.  It is a fallback candidate, never preferred
                # over a coherent generation.
                legacy_cached = cached or self._read(path, meta_path)
                now = time.time()
                if cached and now - cached["updated_at"] <= max_age_h * 3600:
                    self.sets["OFAC SDN"] = cached["addresses"]
                    self.source_status["ofac"] = {
                        **cached["metadata"],
                        "status": "verified",
                        "cache": "hit",
                    }
                    return True

                errors = []
                for url in OFAC_URLS:
                    response = http.get(url)
                    if not response.ok:
                        errors.append(
                            f"{url}: HTTP {response.status or 'unavailable'} {response.error}".strip()
                        )
                        continue
                    parsed = self._parse(response.body)
                    if parsed is None:
                        errors.append(
                            f"{url}: documento OFAC vuoto, malformato o senza indirizzi "
                            f"supportati ({self._diagnose(response.body)})"
                        )
                        continue
                    text, addresses, record_count = parsed
                    stored_body = text.encode("utf-8")
                    updated_at = now
                    metadata = {
                        "updated_at": updated_at,
                        "updated_at_utc": datetime.fromtimestamp(
                            updated_at, timezone.utc
                        ).isoformat(),
                        "source_url": url,
                        "sha256": hashlib.sha256(stored_body).hexdigest(),
                        "record_count": record_count,
                        "address_count": len(addresses),
                        "parser": "ofac-sdn-csv-v1",
                    }
                    generation = uuid.uuid4().hex
                    generation_path = os.path.join(
                        cache_dir, f"ofac_sdn.{generation}.csv"
                    )
                    generation_meta_path = os.path.join(
                        cache_dir, f"ofac_sdn.{generation}.json"
                    )
                    generation_manifest = {
                        "version": 1,
                        "generation": generation,
                        "csv": os.path.basename(generation_path),
                        "metadata": os.path.basename(generation_meta_path),
                        "sha256": metadata["sha256"],
                    }
                    # Publish the generation only after both payloads are durable;
                    # the manifest is the single reader-visible commit point.
                    try:
                        self._write(generation_path, stored_body)
                        self._write(
                            generation_meta_path,
                            json.dumps(metadata, indent=2).encode("utf-8"),
                        )
                        self._write(path, stored_body)
                        self._write(
                            meta_path, json.dumps(metadata, indent=2).encode("utf-8")
                        )
                        self._write(
                            manifest_path,
                            json.dumps(generation_manifest, indent=2).encode("utf-8"),
                        )
                    except OSError as exc:
                        errors.append(f"{url}: scrittura cache fallita: {exc}")
                        continue
                    self.sets["OFAC SDN"] = addresses
                    self.source_status["ofac"] = {
                        **metadata,
                        "status": "verified",
                        "cache": "updated",
                    }
                    return True

                if legacy_cached:
                    self.sets["OFAC SDN"] = legacy_cached["addresses"]
                    self.source_status["ofac"] = {
                        **legacy_cached["metadata"],
                        "status": "stale",
                        "cache": "fallback",
                        "errors": errors,
                    }
                    return True
                self.source_status["ofac"] = {
                    "status": "invalid" if os.path.exists(path) else "unavailable",
                    "cache": "unusable",
                    "errors": errors,
                }
                return False
        except TimeoutError as exc:
            self.source_status["ofac"] = {
                "status": "unavailable",
                "cache": "locked",
                "errors": [str(exc)],
            }
            return False

    @staticmethod
    @contextmanager
    def _lock(cache_dir: str, timeout_s: float):
        """Acquire an OS lock; kernel releases it automatically after a crash."""
        if timeout_s < 0:
            raise ValueError("lock_timeout_s deve essere non negativo")
        lock_path = os.path.join(cache_dir, "ofac_sdn.lock")
        handle = open(lock_path, "a+b")
        deadline = time.monotonic() + timeout_s
        try:
            while True:
                try:
                    if fcntl is not None:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    elif msvcrt is not None:  # pragma: no cover - Windows only
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    else:  # pragma: no cover - unsupported platform
                        raise OSError("locking interprocesso non supportato")
                    break
                except (BlockingIOError, OSError):
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"timeout lock OFAC dopo {timeout_s:.3f}s")
                    time.sleep(min(0.05, max(0.001, deadline - time.monotonic())))
            yield
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                elif msvcrt is not None:  # pragma: no cover - Windows only
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                handle.close()

    @staticmethod
    def _write(path: str, data: bytes) -> None:
        directory = os.path.dirname(path) or "."
        fd, temporary = tempfile.mkstemp(prefix=".ofac-", dir=directory)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    @staticmethod
    def _parse(body: bytes) -> tuple[str, set[str], int] | None:
        if not body or b"\x00" in body:
            return None
        # i file legacy OFAC terminano con un carattere di fine file (0x1A)
        text = body.decode("utf-8-sig", "replace").replace("\x1a", "")
        try:
            rows = list(csv.reader(text.splitlines()))
        except csv.Error:
            return None
        rows = [row for row in rows if row]
        if not rows:
            return None
        header = [cell.strip().lower() for cell in rows[0]]
        if "ent_num" in header and any(
            "sdn_name" == cell or "sdn name" == cell for cell in header
        ):
            data_rows = rows[1:]
        elif len(rows[0]) == _OFAC_SDN_COLUMNS and rows[0][0].strip().isdigit():
            # File ufficiale OFAC: nessuna riga di intestazione, 12 colonne
            # (ent_num, SDN_Name, SDN_Type, Program, Title, Call_Sign, Vess_type,
            # Tonnage, GRT, Vess_flag, Vess_owner, Remarks).
            data_rows = rows
            header = [""] * _OFAC_SDN_COLUMNS
        else:
            return None
        if any(len(row) != len(header) for row in data_rows):
            return None
        addresses: set[str] = set()
        pattern = re.compile(
            r"Digital Currency Address\s*-\s*([A-Z0-9]{2,15})\s+([A-Za-z0-9]{20,})",
            re.IGNORECASE,
        )
        for row in data_rows:
            for network, address in pattern.findall(" ".join(row)):
                if SanctionsCache._supported_address(network.upper(), address):
                    addresses.add(address.lower())
        records = sum(1 for row in data_rows if any(cell.strip() for cell in row))
        if records == 0 or not addresses:
            return None
        return text, addresses, records

    @staticmethod
    def _diagnose(body: bytes) -> str:
        """Motivo leggibile per cui un download OFAC non è stato accettato."""
        if not body:
            return "risposta vuota"
        head = body[:200].lstrip().lower()
        if head.startswith((b"<!doctype", b"<html")):
            return "ricevuta una pagina HTML invece del CSV (blocco/redirect del server)"
        text = body.decode("utf-8-sig", "replace").replace("\x1a", "")
        try:
            rows = [r for r in csv.reader(text.splitlines()) if r]
        except csv.Error as exc:
            return f"CSV non leggibile ({exc})"
        if not rows:
            return "nessuna riga leggibile"
        widths = {len(r) for r in rows}
        sample = ",".join(c[:15] for c in rows[0][:4])
        pattern = re.compile(r"Digital Currency Address", re.IGNORECASE)
        n_addr = sum(1 for r in rows if pattern.search(" ".join(r)))
        return (
            f"{len(rows)} righe, colonne per riga: {sorted(widths)[:6]}, "
            f"righe con 'Digital Currency Address': {n_addr}, prima riga: {sample!r}"
        )

    @staticmethod
    def _supported_address(network: str, address: str) -> bool:
        if network in {"ETH", "BSC", "ERC20", "BEP20", "EVM", "MATIC", "POLYGON"}:
            return bool(re.fullmatch(r"0x[0-9a-fA-F]{40}", address))
        if network in {"TRX", "TRON", "TRC20"}:
            return bool(re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", address))
        if network in {"BTC", "BITCOIN", "LTC", "DOGE", "SOL", "SOLANA"}:
            return len(address) >= 20 and bool(
                re.fullmatch(r"[A-Za-z0-9]{20,}", address)
            )
        return False

    @classmethod
    def _read(
        cls, path: str, meta_path: str, manifest_path: str | None = None
    ) -> dict[str, Any] | None:
        try:
            if manifest_path and os.path.exists(manifest_path):
                with open(manifest_path, encoding="utf-8") as handle:
                    manifest = json.load(handle)
                generation_path = os.path.join(os.path.dirname(path), manifest["csv"])
                generation_meta_path = os.path.join(
                    os.path.dirname(path), manifest["metadata"]
                )
                if (
                    os.path.basename(generation_path) != manifest["csv"]
                    or os.path.basename(generation_meta_path) != manifest["metadata"]
                ):
                    return None
                path, meta_path = generation_path, generation_meta_path
            with open(path, encoding="utf-8", errors="strict") as handle:
                raw = handle.read()
            parsed = cls._parse(raw.encode("utf-8"))
            if not parsed:
                return None
            _, addresses, record_count = parsed
            try:
                with open(meta_path, encoding="utf-8") as handle:
                    metadata = json.load(handle)
            except FileNotFoundError:
                # Cache created before T07: validate it, but retain its real
                # filesystem age and label its provenance as legacy.
                updated_at = os.path.getmtime(path)
                metadata = {
                    "updated_at": updated_at,
                    "updated_at_utc": datetime.fromtimestamp(
                        updated_at, timezone.utc
                    ).isoformat(),
                    "source_url": "legacy-cache",
                    "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                    "record_count": record_count,
                    "address_count": len(addresses),
                    "parser": "ofac-sdn-csv-v1",
                }
            updated_at = float(metadata["updated_at"])
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            if metadata.get("sha256") != digest:
                return None
            if (
                manifest_path
                and os.path.exists(manifest_path)
                and manifest.get("sha256") != digest
            ):
                return None
            if metadata.get("record_count") != record_count or metadata.get(
                "address_count"
            ) != len(addresses):
                return None
            return {
                "addresses": addresses,
                "updated_at": updated_at,
                "metadata": metadata,
            }
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            return None

    def load_file(self, path: str, name: str | None = None) -> None:
        with open(path, encoding="utf-8") as f:
            vals = {
                ln.strip().split()[0].lower()
                for ln in f
                if ln.strip() and not ln.startswith("#")
            }
        self.sets[name or os.path.basename(path)] = vals

    def match(self, addr: str) -> list[str]:
        a = addr.lower()
        return [n for n, s in self.sets.items() if a in s]

    # Backwards-compatible name used by the legacy extension and its tests.
    load_ofac = load


__all__ = ["OFAC_URL", "OFAC_URLS", "SanctionsCache"]
