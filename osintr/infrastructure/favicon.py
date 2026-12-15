"""Hash favicon in stile Shodan (MurmurHash3) per correlare domini gemelli.

Shodan identifica un sito anche dalla sua favicon: calcola
``mmh3.hash(base64(favicon))`` dove la codifica base64 e' quella
standard con a capo ogni 76 caratteri (come ``base64.encodebytes``).
Due domini con lo stesso ``favicon_hash`` usano la stessa favicon:
e' un indicatore di correlazione, NON una prova di stessa proprieta'
(hosting condiviso, CDN, template/framework predefiniti e favicon di
default producono lo stesso hash su siti diversi).

Implementazione in Python puro (solo libreria standard, nessuna
dipendenza da ``mmh3``): MurmurHash3 x86 a 32 bit, seed 0, con
restituzione con segno come ``mmh3.hash``. Verificata contro i
vettori noti di ``mmh3`` (vedere ``tests/test_favicon.py``):
``hash(b"") == 0``, ``hash(b"foo") == -156908512``.

Solo dati forniti dal chiamante: nessuna rete, nessun DNS.
"""

from __future__ import annotations

import base64
from typing import Any, Mapping

__all__ = [
    "correlate_favicon_hashes",
    "favicon_hash",
    "favicon_hash_base64",
    "murmurhash3_32",
]

_MASK32 = 0xFFFFFFFF


def _rotl32(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & _MASK32


def _fmix32(value: int) -> int:
    value ^= value >> 16
    value = (value * 0x85EBCA6B) & _MASK32
    value ^= value >> 13
    value = (value * 0xC2B2AE35) & _MASK32
    value ^= value >> 16
    return value


def murmurhash3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 a 32 bit (stesso risultato di ``mmh3.hash``).

    Restituisce un intero con segno a 32 bit. ``data`` deve essere
    bytes non vuoti; ``seed`` e' 0 come nel calcolo Shodan.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("i dati devono essere bytes non vuoti")
    data = bytes(data)
    if not data:
        raise ValueError("i dati non possono essere vuoti")
    seed &= _MASK32
    length = len(data)
    h1 = seed
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    # Corpo: blocchi da 4 byte, little-endian.
    nblocks = length // 4
    for block in range(nblocks):
        k1 = int.from_bytes(data[block * 4 : block * 4 + 4], "little")
        k1 = (k1 * c1) & _MASK32
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & _MASK32
        h1 ^= k1
        h1 = _rotl32(h1, 13)
        h1 = (h1 * 5 + 0xE6546B64) & _MASK32
    # Coda: 1-3 byte residui.
    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & _MASK32
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & _MASK32
        h1 ^= k1
    # Finalizzazione.
    h1 ^= length
    h1 = _fmix32(h1)
    # mmh3 restituisce un intero con segno.
    return h1 - 0x100000000 if h1 >= 0x80000000 else h1


def favicon_hash_base64(data: bytes) -> bytes:
    """Codifica base64 della favicon come la calcola Shodan.

    Base64 standard con a capo (``\\n``) ogni 76 caratteri e a capo
    finale: e' questo il testo su cui Shodan calcola l'hash, non i
    byte grezzi della favicon.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("la favicon non puo' essere vuota")
    return base64.encodebytes(bytes(data))


def favicon_hash(data: bytes) -> int:
    """Hash Shodan della favicon (``mmh3.hash(base64(favicon))``).

    Restituisce l'intero con segno usato da Shodan (ad esempio
    ricercabile come ``http.favicon.hash:<valore>``). Solleva
    ``ValueError`` con messaggio in italiano se la favicon e' vuota
    o non sono bytes: una favicon assente non ha hash, non vale 0.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError(
            "favicon assente o vuota: impossibile calcolare l'hash "
            "(il sito potrebbe non avere una favicon)"
        )
    return murmurhash3_32(favicon_hash_base64(data), seed=0)


def correlate_favicon_hashes(
    hashes: Mapping[str, Any],
) -> dict[str, Any]:
    """Raggruppa domini per ``favicon_hash`` condiviso.

    ``hashes`` mappa dominio -> hash (intero Shodan) o None per
    favicon assente. Restituisce i gruppi con almeno 2 domini e il
    conteggio degli assenti. Uno stesso hash e' un indicatore debole:
    va incrociato con altri segnali prima di parlare di domini
    collegati (vedere il modulo: favicon di default, CDN, template).
    """
    if not isinstance(hashes, Mapping) or not hashes:
        raise ValueError("serve una mappa non vuota dominio -> favicon_hash")
    groups: dict[int, list[str]] = {}
    missing: list[str] = []
    for domain, value in hashes.items():
        if value is None:
            missing.append(str(domain))
            continue
        try:
            key = int(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            raise ValueError(
                f"favicon_hash non valido per {domain!r}: atteso intero o None"
            ) from None
        groups.setdefault(key, []).append(str(domain))
    shared = {
        str(key): sorted(domains)
        for key, domains in sorted(groups.items())
        if len(domains) >= 2
    }
    return {
        "shared_groups": shared,
        "shared_group_count": len(shared),
        "domains_without_favicon": sorted(missing),
        "note": (
            "Stesso favicon_hash = stessa favicon: indicatore debole di "
            "correlazione (favicon di default, CDN e template comuni "
            "producono lo stesso hash). Non prova stessa proprieta'."
        ),
    }
