import unittest
from unittest import mock

from helpers import ATTACKER, GATEWAY, OTHER, Clock, EngineHarness, ssh_accept, ssh_fail


class SshBruteForceTests(unittest.TestCase):
    def setUp(self):
        self.h = EngineHarness()
        self.clock = Clock()
        patcher = mock.patch("soc_engine.time.time", self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.h.close)

    def test_three_failures_in_window_fire_bruteforce(self):
        self.h.feed(*[ssh_fail(ATTACKER) for _ in range(3)])
        alerts = self.h.read_alerts()
        self.assertEqual([a["rule"]["id"] for a in alerts], ["ssh_bruteforce"])
        self.assertEqual(alerts[0]["threat"]["technique"]["id"], "T1110.001")
        self.assertEqual(alerts[0]["action"], {"type": "block", "port": 22, "result": "dry_run"})

    def test_two_failures_do_not_fire(self):
        self.h.feed(ssh_fail(ATTACKER), ssh_fail(ATTACKER))
        self.assertEqual(self.h.rules(), [])

    def test_failures_spread_beyond_window_do_not_fire(self):
        self.h.feed(ssh_fail(ATTACKER), ssh_fail(ATTACKER))
        self.clock.advance(61)
        self.h.feed(ssh_fail(ATTACKER))
        self.assertEqual(self.h.rules(), [])

    def test_counters_are_per_ip(self):
        self.h.feed(ssh_fail(ATTACKER), ssh_fail(ATTACKER), ssh_fail(OTHER))
        self.assertEqual(self.h.rules(), [])

    def test_hyphenated_and_invalid_usernames_are_parsed(self):
        # regression: the first engine used \\w+ and missed users like "pi-vuln"
        self.h.feed(ssh_fail(ATTACKER, user="pi-vuln"), ssh_fail(ATTACKER, user="admin", invalid=True),
                    ssh_fail(ATTACKER, user="lab.user"))
        self.assertEqual(self.h.rules(), ["ssh_bruteforce"])

    def test_whitelisted_ip_never_alerts(self):
        self.h.feed(*[ssh_fail(GATEWAY) for _ in range(5)])
        self.assertEqual(self.h.rules(), [])


class SshCompromiseTests(unittest.TestCase):
    def setUp(self):
        self.h = EngineHarness()
        self.clock = Clock()
        patcher = mock.patch("soc_engine.time.time", self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.h.close)

    def test_low_and_slow_guessing_then_success_is_caught(self):
        # never 3 failures within 60 s, so no brute-force alert...
        self.h.feed(ssh_fail(ATTACKER), ssh_fail(ATTACKER))
        self.clock.advance(65)
        self.h.feed(ssh_fail(ATTACKER))
        self.assertEqual(self.h.rules(), [])
        # ...but the successful login after 3 failures is
        self.h.feed(ssh_accept(ATTACKER))
        alerts = self.h.read_alerts()
        self.assertEqual([a["rule"]["id"] for a in alerts], ["ssh_compromise"])
        self.assertEqual(alerts[0]["threat"]["technique"]["id"], "T1078.003")
        self.assertEqual(alerts[0]["rule"]["severity"], "critical")
        self.assertEqual(alerts[0]["details"]["prior_failures"], 3)

    def test_single_typo_then_success_is_not_an_incident(self):
        self.h.feed(ssh_fail(ATTACKER), ssh_accept(ATTACKER))
        self.assertEqual(self.h.rules(), [])

    def test_publickey_login_after_failures_is_not_flagged(self):
        self.h.feed(*[ssh_fail(OTHER) for _ in range(2)])
        self.clock.advance(70)
        self.h.feed(ssh_fail(OTHER), ssh_accept(OTHER, method="publickey"))
        self.assertEqual(self.h.rules(), [])

    def test_failures_older_than_lookback_are_forgotten(self):
        # the real-lab case: 12 minutes between the first guesses and the login
        self.h.feed(ssh_fail(ATTACKER), ssh_fail(ATTACKER))
        self.clock.advance(12 * 60)
        self.h.feed(ssh_fail(ATTACKER), ssh_accept(ATTACKER))
        self.assertEqual(self.h.rules(), [])

    def test_compromise_forces_block_even_if_already_blocked(self):
        self.h.feed(*[ssh_fail(ATTACKER) for _ in range(3)])   # brute force -> blocked (dry run)
        self.h.feed(ssh_accept(ATTACKER))                         # login got through anyway
        alerts = self.h.read_alerts()
        self.assertEqual([a["rule"]["id"] for a in alerts], ["ssh_bruteforce", "ssh_compromise"])
        self.assertEqual(alerts[1]["action"]["result"], "dry_run")   # not "skipped_already_blocked"


if __name__ == "__main__":
    unittest.main()
