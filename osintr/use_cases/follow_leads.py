"""Resumable follow-leads workflow with injected scan and storage ports."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

from ..ports.persistence import CheckpointStore


REVERSE_IP_SIGNAL_THRESHOLD = 15
PUBLIC_EMAIL_PROVIDERS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "yahoo.it",
        "hotmail.com",
        "outlook.com",
        "live.com",
        "icloud.com",
        "me.com",
        "aol.com",
        "gmx.com",
        "protonmail.com",
        "proton.me",
        "yandex.com",
        "mail.com",
        "zoho.com",
        "hotmail.it",
        "libero.it",
        "virgilio.it",
        "tiscali.it",
        "alice.it",
        "bol.com.br",
        "uol.com.br",
        "terra.com.br",
        "ig.com.br",
    }
)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple, set)) else []


def identify_leads(
    data: Mapping[str, Any], target: str, target_type: str, max_leads: int = 3
) -> list[dict[str, str]]:
    """Identify domain leads using the historical category round-robin policy."""

    if target_type != "domain" or max_leads <= 0:
        return []
    categories: list[list[dict[str, str]]] = []

    similar = _mapping(data.get("similar_domains"))
    categories.append(
        [
            {
                "target": str(item.get("domain")),
                "type": "domain",
                "reason": f"variante typosquat di {target}, risulta registrata e attiva (IP {item.get('resolved_ip')})",
            }
            for item in _values(similar.get("registered_found"))
            if isinstance(item, Mapping) and item.get("domain")
        ]
    )

    emails: set[str] = set()
    for section_name in ("http_fingerprint", "additional_pages"):
        emails.update(
            str(item)
            for item in _values(_mapping(data.get(section_name)).get("emails_found"))
        )
    email_leads: list[dict[str, str]] = []
    seen_domains: set[str] = set()
    for email in emails:
        if "@" not in email:
            continue
        email_domain = email.split("@", 1)[1].lower()
        if (
            email_domain in PUBLIC_EMAIL_PROVIDERS
            or email_domain == target.lower()
            or email_domain in seen_domains
        ):
            continue
        seen_domains.add(email_domain)
        email_leads.append(
            {
                "target": email_domain,
                "type": "domain",
                "reason": f"dominio diverso trovato dentro un'email di contatto su {target} ({email})",
            }
        )
    categories.append(email_leads)

    social_leads: list[dict[str, str]] = []
    for platform, handles in _mapping(data.get("social_profiles_found")).items():
        values = _values(handles)
        if values:
            social_leads.append(
                {
                    "target": str(values[0]),
                    "type": "username",
                    "reason": f"handle {platform} ufficiale linkato da {target}",
                }
            )
    categories.append(social_leads)

    company_leads: list[dict[str, str]] = []
    discovered = _mapping(data.get("discovered_company_analysis"))
    for number in _mapping(discovered.get("cnpj")).keys():
        company_leads.append(
            {
                "target": str(number),
                "type": "cnpj",
                "reason": f"CNPJ trovato nella homepage di {target}",
            }
        )
    for number in _mapping(discovered.get("piva")).keys():
        company_leads.append(
            {
                "target": str(number),
                "type": "piva",
                "reason": f"Partita IVA trovata nella homepage di {target}",
            }
        )
    categories.append(company_leads)

    subdomains = _mapping(data.get("subdomains"))
    categories.append(
        [
            {
                "target": str(value),
                "type": "domain",
                "reason": f"sottodominio reale di {target} (trovato via crt.sh)",
            }
            for value in _values(subdomains.get("subdomains"))[:5]
            if str(value) not in {target, f"www.{target}"}
        ]
    )

    reverse_ip = _mapping(data.get("reverse_ip"))
    co_hosted = _values(reverse_ip.get("co_hosted_domains"))
    categories.append(
        [
            {
                "target": str(value),
                "type": "domain",
                "reason": f"condivide l'IP con {target} - solo {len(co_hosted)} domini totali su quell'IP, non hosting condiviso di massa",
            }
            for value in co_hosted
        ]
        if 0 < len(co_hosted) <= REVERSE_IP_SIGNAL_THRESHOLD
        else []
    )

    result: list[dict[str, str]] = []
    index = 0
    while len(result) < max_leads and any(categories):
        category = categories[index % len(categories)]
        if category:
            result.append(category.pop(0))
        index += 1
        if index > 1000:
            break
    return result


class ScanCallable(Protocol):
    def __call__(
        self, target: str, target_type: str, do_analyze: bool
    ) -> Mapping[str, Any]: ...


PersistCallable = Callable[[str, Mapping[str, Any]], Any]
LoadCallable = Callable[[str], Mapping[str, Any] | None]


@dataclass
class FollowLeadsWorkflow:
    """Follow leads while keeping all I/O at injected boundaries."""

    scanner: ScanCallable
    checkpoint_store: CheckpointStore | None = None
    persist_scan: PersistCallable | None = None
    load_scan: LoadCallable | None = None

    def investigate(
        self,
        target: str,
        target_type: str,
        max_depth: int,
        max_leads: int,
        do_analyze: bool,
        *,
        visited: set[str] | None = None,
        depth: int = 0,
        resume_cache: set[str] | None = None,
        checkpoint_root: str | None = None,
    ) -> dict[str, Any]:
        current_visited = visited if visited is not None else set()
        root = checkpoint_root or target
        node: dict[str, Any] = {"target": target, "type": target_type, "depth": depth}
        if target in current_visited:
            node["skipped"] = (
                "già scansionato in questo albero, evitato per non fare loop"
            )
            return node
        current_visited.add(target)

        data: Mapping[str, Any] | None = None
        from_cache = bool(resume_cache and target in resume_cache)
        if from_cache and self.load_scan is not None:
            data = self.load_scan(target)
        if data is None:
            from_cache = False
            data = self.scanner(target, target_type, do_analyze)
            if self.persist_scan is not None:
                persisted = self.persist_scan(target, data)
                if isinstance(persisted, Mapping):
                    for key in ("report_json", "report_txt"):
                        if key in persisted:
                            node[key] = persisted[key]
        node["summary"] = dict(data)
        node["from_cache"] = from_cache

        if self.checkpoint_store is not None:
            try:
                self.checkpoint_store.save(
                    root, current_visited, max_depth, max_leads, do_analyze
                )
            except (OSError, ValueError, TypeError) as exc:
                node["checkpoint_error"] = f"{type(exc).__name__}: {exc}"

        if depth < max_depth:
            leads = identify_leads(data, target, target_type, max_leads)
            if leads:
                node["children"] = []
                for lead in leads:
                    child = self.investigate(
                        lead["target"],
                        lead["type"],
                        max_depth,
                        max_leads,
                        do_analyze,
                        visited=current_visited,
                        depth=depth + 1,
                        resume_cache=resume_cache,
                        checkpoint_root=root,
                    )
                    child["lead_reason"] = lead["reason"]
                    node["children"].append(child)
        return node


def investigate_recursive(
    target: str,
    target_type: str,
    max_depth: int,
    max_leads: int,
    do_analyze: bool,
    *,
    scanner: ScanCallable,
    checkpoint_store: CheckpointStore | None = None,
    persist_scan: PersistCallable | None = None,
    load_scan: LoadCallable | None = None,
    visited: set[str] | None = None,
    depth: int = 0,
    resume_cache: set[str] | None = None,
    checkpoint_root: str | None = None,
) -> dict[str, Any]:
    """Functional entry point for a resumable follow-leads tree."""

    return FollowLeadsWorkflow(
        scanner=scanner,
        checkpoint_store=checkpoint_store,
        persist_scan=persist_scan,
        load_scan=load_scan,
    ).investigate(
        target,
        target_type,
        max_depth,
        max_leads,
        do_analyze,
        visited=visited,
        depth=depth,
        resume_cache=resume_cache,
        checkpoint_root=checkpoint_root,
    )


__all__ = ["FollowLeadsWorkflow", "identify_leads", "investigate_recursive"]
