"""Offline diff of two persisted scans."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple, set)) else []


def diff_lists(old_list: Any, new_list: Any) -> dict[str, list[Any]]:
    """Return sorted additions/removals using the historical Italian keys."""

    old_set, new_set = set(_values(old_list)), set(_values(new_list))
    return {"aggiunti": sorted(new_set - old_set), "rimossi": sorted(old_set - new_set)}


def _section(data: Mapping[str, Any], *names: str) -> Mapping[str, Any]:
    for name in names:
        section = _mapping(data.get(name))
        if section:
            return section
    return {}


def _changed_list(changes: dict[str, Any], key: str, old: Any, new: Any) -> None:
    difference = diff_lists(old, new)
    if difference["aggiunti"] or difference["rimossi"]:
        changes[key] = difference


def compute_diff(
    old_data: Mapping[str, Any], new_data: Mapping[str, Any]
) -> dict[str, Any]:
    """Compare relevant evidence without rescanning or rendering."""

    diff: dict[str, Any] = {
        "old_scan_date": old_data.get("scanned_at"),
        "new_scan_date": new_data.get("scanned_at"),
        "changes": {},
    }
    changes = diff["changes"]
    old_hf = _section(old_data, "http_fingerprint", "web_fingerprint")
    new_hf = _section(new_data, "http_fingerprint", "web_fingerprint")
    _changed_list(
        changes,
        "email_nel_sito",
        old_hf.get("emails_found"),
        new_hf.get("emails_found"),
    )
    _changed_list(
        changes,
        "telefoni_nel_sito",
        old_hf.get("phones_found"),
        new_hf.get("phones_found"),
    )

    old_ip = _section(old_data, "ip_info").get("resolved_ip")
    new_ip = _section(new_data, "ip_info").get("resolved_ip")
    if old_ip != new_ip:
        changes["ip"] = {"prima": old_ip, "ora": new_ip}

    old_sub = _section(old_data, "subdomains").get("subdomains", [])
    new_sub = _section(new_data, "subdomains").get("subdomains", [])
    _changed_list(changes, "sottodomini", old_sub, new_sub)

    old_registered = _values(
        _section(old_data, "similar_domains").get("registered_found")
    )
    new_registered = _values(
        _section(new_data, "similar_domains").get("registered_found")
    )
    old_typos = [
        item.get("domain")
        for item in old_registered
        if isinstance(item, Mapping) and item.get("domain")
    ]
    new_typos = [
        item.get("domain")
        for item in new_registered
        if isinstance(item, Mapping) and item.get("domain")
    ]
    _changed_list(changes, "domini_typosquat_registrati", old_typos, new_typos)

    old_darkweb = _section(old_data, "darkweb").get("count", 0) or 0
    new_darkweb = _section(new_data, "darkweb").get("count", 0) or 0
    if old_darkweb != new_darkweb:
        changes["dark_web_riscontri"] = {"prima": old_darkweb, "ora": new_darkweb}

    old_ssl = _section(old_data, "ssl", "tls").get("issuer", {})
    new_ssl = _section(new_data, "ssl", "tls").get("issuer", {})
    if old_ssl != new_ssl and (old_ssl or new_ssl):
        changes["certificato_ssl_issuer"] = {"prima": old_ssl, "ora": new_ssl}

    old_tg = (
        _section(old_data, "telegram")
        .get("direct_handle_check", {})
        .get("members_hint")
    )
    new_tg = (
        _section(new_data, "telegram")
        .get("direct_handle_check", {})
        .get("members_hint")
    )
    if old_tg != new_tg and (old_tg or new_tg):
        changes["telegram_membri"] = {"prima": old_tg, "ora": new_tg}

    old_crypto = _section(old_hf, "crypto_addresses_found")
    new_crypto = _section(new_hf, "crypto_addresses_found")
    for chain in sorted(set(old_crypto) | set(new_crypto)):
        _changed_list(
            changes, f"wallet_{chain}", old_crypto.get(chain), new_crypto.get(chain)
        )
    return diff


@dataclass(frozen=True)
class DiffWorkflow:
    """Small use-case wrapper useful to CLI composition in T23."""

    def run(
        self, old_data: Mapping[str, Any], new_data: Mapping[str, Any]
    ) -> dict[str, Any]:
        return compute_diff(old_data, new_data)


__all__ = ["DiffWorkflow", "compute_diff", "diff_lists"]
