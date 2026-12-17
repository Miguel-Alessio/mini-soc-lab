import json
import tempfile
import unittest
from pathlib import Path

import helpers
import alert_summary
from helpers import ATTACKER, EngineHarness, nginx


class AlertSummaryTests(unittest.TestCase):
    def test_loads_engine_alerts_and_skips_malformed_lines(self):
        h = EngineHarness()
        self.addCleanup(h.close)
        h.feed(nginx(ATTACKER, "/?f=../../etc/passwd"))
        with h.alerts.open("a") as f:
            f.write("{broken json\n\n")
        with helpers.quiet():
            alerts = alert_summary.load(h.alerts)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"]["id"], "web_lfi")


if __name__ == "__main__":
    unittest.main()
