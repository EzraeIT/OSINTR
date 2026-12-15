"""Scanner tipizzati del runtime OSINTR."""

from .company import CompanyScanner, scan_cnpj, scan_piva
from .domain import DomainScanner, scan_domain
from .email import EmailScanner, scan_email
from .person import CompanyNameScanner, PersonScanner, scan_company_name, scan_person
from .phone import PhoneScanner, scan_phone
from .username import UsernameScanner, scan_username
from .wallet import WalletScanner, scan_wallet

__all__ = [
    "CompanyScanner",
    "scan_cnpj",
    "scan_piva",
    "DomainScanner",
    "scan_domain",
    "EmailScanner",
    "scan_email",
    "CompanyNameScanner",
    "PersonScanner",
    "scan_company_name",
    "scan_person",
    "PhoneScanner",
    "scan_phone",
    "UsernameScanner",
    "scan_username",
    "WalletScanner",
    "scan_wallet",
]
