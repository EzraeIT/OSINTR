"""Validazione di identificatori (prevenzione frodi, analisi tecnica).

Questi moduli servono alla prevenzione delle frodi e all'analisi tecnica
di identificatori forniti dal chiamante: NON servono a identificare o
localizzare privati. La validazione è solo formale (formato e checksum).
"""

from .email import (
    DISPOSABLE_DOMAINS,
    SUSPICIOUS_TLDS,
    EmailRisk,
    analyze_email,
    email_risk_indicators,
    is_disposable_domain,
    load_disposable_domains,
    validate_email_format,
)
from .identifiers import (
    IBAN_COUNTRY_LENGTHS,
    IdentifierResult,
    format_iban,
    identify_hash_algorithm,
    is_valid_codice_fiscale,
    is_valid_iban,
    is_valid_partita_iva,
    is_valid_uuid,
    validate_codice_fiscale,
    validate_hash,
    validate_iban,
    validate_identifier,
    validate_partita_iva,
    validate_uuid,
)
from .phone import (
    COUNTRY_CODES,
    PhoneMetadata,
    PhoneNumber,
    analyze_number_type,
    carrier_metadata,
    lookup_carrier,
    normalize_e164,
    parse_phone_number,
    phone_metadata,
    validate_phone_format,
)

__all__ = [
    "COUNTRY_CODES",
    "DISPOSABLE_DOMAINS",
    "IBAN_COUNTRY_LENGTHS",
    "SUSPICIOUS_TLDS",
    "EmailRisk",
    "IdentifierResult",
    "PhoneMetadata",
    "PhoneNumber",
    "analyze_email",
    "analyze_number_type",
    "carrier_metadata",
    "email_risk_indicators",
    "format_iban",
    "identify_hash_algorithm",
    "is_disposable_domain",
    "is_valid_codice_fiscale",
    "is_valid_iban",
    "is_valid_partita_iva",
    "is_valid_uuid",
    "load_disposable_domains",
    "lookup_carrier",
    "normalize_e164",
    "parse_phone_number",
    "phone_metadata",
    "validate_codice_fiscale",
    "validate_email_format",
    "validate_hash",
    "validate_iban",
    "validate_identifier",
    "validate_partita_iva",
    "validate_phone_format",
    "validate_uuid",
]
