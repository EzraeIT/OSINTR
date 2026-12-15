"""Analisi di contenuti social pubblici (brand e organizzazioni).

Limite: solo contenuti pubblici, brand e organizzazioni. Nessuna
profilazione di privati, nessuna aggregazione di account, contatti,
luoghi o abitudini di una persona.
"""

from .public import (
    BrandProfile,
    PublicPageSnapshot,
    PublicPost,
    SocialEvidence,
    analyze_public_content,
    analyze_public_organization,
    analyze_social_links,
    build_public_content_timeline,
    check_account_consistency,
    collect_social_evidence,
    compare_page_snapshots,
    detect_brand_impersonation,
    parse_social_metadata,
    scam_account_indicators,
)

__all__ = [
    "BrandProfile",
    "PublicPageSnapshot",
    "PublicPost",
    "SocialEvidence",
    "analyze_public_content",
    "analyze_public_organization",
    "analyze_social_links",
    "build_public_content_timeline",
    "check_account_consistency",
    "collect_social_evidence",
    "compare_page_snapshots",
    "detect_brand_impersonation",
    "parse_social_metadata",
    "scam_account_indicators",
]
