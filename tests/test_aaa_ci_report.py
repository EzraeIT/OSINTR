"""Riporta fallimenti CI nel riepilogo GitHub Actions."""
import os
import traceback
import unittest

_orig_fail = unittest.TextTestResult.addFailure
_orig_err = unittest.TextTestResult.addError


def _report(kind, test, err):
    print(f"::error::{kind} {test.id()} {err[1]}", flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        detail = "".join(traceback.format_exception(*err))[-3000:]
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"\n### {kind} {test.id()}\n\n```\n{detail}\n```\n")


def _fail(self, test, err):
    _report("FAIL", test, err)
    return _orig_fail(self, test, err)


def _error(self, test, err):
    _report("ERROR", test, err)
    return _orig_err(self, test, err)


unittest.TextTestResult.addFailure = _fail
unittest.TextTestResult.addError = _error


class CiReportTests(unittest.TestCase):
    def test_report_attivo(self):
        self.assertTrue(True)
