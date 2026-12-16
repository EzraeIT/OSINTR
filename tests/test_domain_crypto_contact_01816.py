"""Regressioni v0.18.16: postura email, XRP/XLM, validazioni. Solo sintetici."""
import unittest

from osintr.analysis.addresses import classify_address, find_addresses
from osintr.analysis.content import extract_crypto_addresses, merge_site_findings
from osintr.domain.targets import classify_target
from osintr.scanners.email import scan_email
from osintr.scanners._common import ScannerServices
from osintr.domain.targets import Target, TargetType
from osintr.sources.blockchain import BlockchainSources
from osintr.sources.doh import resolve_doh
from osintr.sources.email_auth import email_auth_finding, email_auth_posture
from osintr.validation.email import validate_email_format

XRP = "raLnyR4PTuc5SgXGHqYA894a4eoKqoFwu"  # payload sintetico, checksum valido
XLM = "GAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPSABOV"
EVM_OK = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"  # vettore EIP-55


class FakeResponse:
    def __init__(self, status, payload):
        self.status = status
        self._payload = payload
    def json(self):
        return self._payload


class FakeHttp:
    def __init__(self, get=None, post=None):
        self._get, self._post = get, post
    def get(self, url, headers=None):
        return self._get(url)
    def post(self, url, body, headers=None):
        return self._post(url, body)


class CryptoTest(unittest.TestCase):
    def test_xrp_xlm_classify_and_target(self):
        self.assertEqual(classify_address(XRP), "xrp")
        self.assertEqual(classify_address(XLM), "xlm")
        self.assertEqual(classify_target(XRP), "wallet_blockchain")
        self.assertEqual(classify_target(XLM), "wallet_blockchain")
        self.assertEqual(classify_address(XRP[:-1] + "x"), "")
        self.assertEqual(classify_address(XLM[:-1] + "B"), "")

    def test_evm_checksum_and_length(self):
        self.assertEqual(classify_address(EVM_OK), "evm")
        self.assertEqual(classify_address(EVM_OK.replace("5aA", "5aa")), "")
        self.assertEqual(classify_target("0x" + "a" * 39), "unknown")

    def test_extract_all_families_checksum(self):
        found = extract_crypto_addresses(f"pay {XRP} or {XLM} bad {XRP[:-1]}x")
        self.assertEqual(found.get("xrp"), [XRP])
        self.assertEqual(found.get("xlm"), [XLM])
        merged = merge_site_findings(
            {"crypto_addresses_found": {"ethereum": ["0xabc"], "xrp": [XRP]}},
            {"crypto_found": {"evm": ["0xdef"]}},
        )
        self.assertEqual(merged["crypto"]["evm"], ["0xabc", "0xdef"])
        self.assertEqual(merged["crypto"]["xrp"], [XRP])

    def test_xrp_not_activated_and_account(self):
        http = FakeHttp(post=lambda url, body: FakeResponse(200, {"result": {"status": "error", "error": "actNotFound"}}))
        result = BlockchainSources(http).xrp_snapshot(XRP)
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["type"], "not-activated")
        calls = []
        def post(url, body):
            calls.append(body)
            if len(calls) == 1:
                return FakeResponse(200, {"result": {"status": "success", "ledger_index": 7,
                    "account_data": {"Balance": "2500000", "Sequence": 3, "OwnerCount": 1}}})
            return FakeResponse(200, {"result": {"lines": [{"currency": "USD", "balance": "4.5"}]}})
        result = BlockchainSources(FakeHttp(post=post)).xrp_snapshot(XRP)
        self.assertEqual(result.data["native"], 2.5)
        self.assertEqual(result.data["tokens"], {"USD": 4.5})

    def test_xlm_404_is_not_activated_not_error(self):
        http = FakeHttp(get=lambda url: FakeResponse(404, {"title": "Resource Missing"}))
        result = BlockchainSources(http).xlm_snapshot(XLM)
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["type"], "not-activated")
        http = FakeHttp(get=lambda url: FakeResponse(503, {}))
        self.assertEqual(BlockchainSources(http).xlm_snapshot(XLM).status.status, "error")


def resolver_factory(records, fail=()):
    def resolve(name, record_type, timeout):
        if (name, record_type) in fail:
            raise TimeoutError("sintetico")
        return records.get((name, record_type), [])
    return resolve


class EmailAuthTest(unittest.TestCase):
    def test_weak_posture_issues_and_finding(self):
        records = {
            ("sintetico.example", "MX"): ["10 mail.sintetico.example"],
            ("sintetico.example", "TXT"): ["v=spf1 +all"],
        }
        data = email_auth_posture("sintetico.example", resolver_factory(records))
        codes = {i["code"] for i in data["issues"]}
        self.assertIn("spf_permissive", codes)
        self.assertIn("dmarc_missing", codes)
        self.assertFalse(data["dkim"]["determinable"])
        finding = email_auth_finding(data)
        self.assertEqual(finding["code"], "EMAIL_AUTH_WEAK")

    def test_null_mx_no_missing_issues(self):
        records = {
            ("sintetico.example", "MX"): ["0 ."],
            ("_dmarc.sintetico.example", "TXT"): ["v=DMARC1; p=reject; sp=reject"],
            ("sintetico.example", "CAA"): ['0 issue "ca.example"'],
        }
        data = email_auth_posture("sintetico.example", resolver_factory(records))
        self.assertTrue(data["null_mx"])
        self.assertEqual([i for i in data["issues"] if i["severity"] == "low"], [])
        self.assertIsNone(email_auth_finding(data))

    def test_resolver_failure_is_coverage_not_absence(self):
        records = {("sintetico.example", "MX"): ["10 mail.sintetico.example"]}
        fail = {("_dmarc.sintetico.example", "TXT"), ("sintetico.example", "TXT")}
        data = email_auth_posture("sintetico.example", resolver_factory(records, fail))
        codes = {i["code"] for i in data["issues"]}
        self.assertNotIn("dmarc_missing", codes)
        self.assertNotIn("spf_missing", codes)
        self.assertTrue(data["coverage_errors"])

    def test_doh_txt_and_no_record(self):
        def get(url):
            if "_dmarc" in url:
                return FakeResponse(200, {"Status": 0, "Answer": [
                    {"name": "_dmarc.sintetico.example.", "type": 16,
                     "data": '"v=DMARC1; p=reject"'}]})
            return FakeResponse(200, {"Status": 0})
        http = FakeHttp(get=get)
        result = resolve_doh("_dmarc.sintetico.example", "TXT", http=http, provider="Google")
        self.assertEqual(result.addresses, ["v=DMARC1; p=reject"])
        result = resolve_doh("sintetico.example", "CAA", http=http, provider="Google")
        self.assertTrue(result.no_record)
        self.assertEqual(result.addresses, [])


class ValidationTest(unittest.TestCase):
    def test_email_format_strict_and_idna(self):
        for bad in ("a..b@example.it", ".a@example.it", "a@-example.it",
                    "a@example.123", "a@example-.it"):
            with self.assertRaises(ValueError):
                validate_email_format(bad)
        self.assertEqual(validate_email_format("a@münchen.example"),
                         "a@xn--mnchen-3ya.example")
        self.assertEqual(classify_target("a..b@example.it"), "unknown")

    def test_email_scanner_local_disposable(self):
        target = Target("utente@mailinator.com", "utente@mailinator.com", TargetType.EMAIL)
        result = scan_email(target, ScannerServices())
        self.assertTrue(result["email_local_analysis"]["is_disposable"])
        self.assertIn("EMAIL_DISPOSABLE", {f["code"] for f in result["findings"]})


if __name__ == "__main__":
    unittest.main()
