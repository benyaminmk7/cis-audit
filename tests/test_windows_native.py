import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import windows_native


class WindowsFindingTests(unittest.TestCase):
    def test_configured_pass_and_failure(self):
        rule = "rdp-no-saved-passwords"
        with patch.dict(sys.modules, {"winreg": SimpleNamespace(REG_DWORD=4)}):
            for value, status in ((1, "pass"), (0, "fail")):
                with patch("windows_native.read_setting", return_value=(value, 4)):
                    self.assertEqual(windows_native.finding(rule)["status"], status)

    def test_missing_unknown_and_wrong_type(self):
        rule = "rdp-no-saved-passwords"
        with patch.dict(sys.modules, {"winreg": SimpleNamespace(REG_DWORD=4)}):
            for result, status in ((None, "notchecked"), (("1", 1), "error")):
                with patch("windows_native.read_setting", return_value=result):
                    self.assertEqual(windows_native.finding(rule)["status"], status)
