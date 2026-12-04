import unittest
from unittest.mock import patch

import offline_audit


class OfflineAuditTests(unittest.TestCase):
    def test_missing_windows_features_are_unresolved(self):
        with patch("offline_audit.windows_native.audit", return_value={"findings": []}),                 patch("offline_audit.run_local", return_value='{"firewall-private":false,"system-encrypted":"Unknown"}'):
            results = {row["id"]: row["status"] for row in offline_audit.windows_checks()}
        self.assertEqual(results["firewall-private"], "fail")
        self.assertEqual(results["system-encrypted"], "notchecked")
        self.assertEqual(results["firewall-public"], "notchecked")

    def test_mac_local_statuses(self):
        answers = ("FileVault is On.", "System Integrity Protection status: disabled.",
                   None, "Firewall is enabled. (State = 1)")
        with patch("offline_audit.run_local", side_effect=answers):
            results = {row["id"]: row["status"] for row in offline_audit.mac_checks()}
        self.assertEqual(results, {"filevault": "pass", "sip": "fail",
                                  "gatekeeper": "notchecked", "app-firewall": "pass"})

    def test_other_system_is_explicitly_unsupported(self):
        with patch("offline_audit.platform.system", return_value="FreeBSD"):
            with self.assertRaisesRegex(ValueError, "FreeBSD"):
                offline_audit.audit()
