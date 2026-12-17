import subprocess
import unittest
from unittest import mock

import soc_engine
from helpers import ATTACKER, VICTIM, EngineHarness, nginx, quiet


class ResponseSafetyTests(unittest.TestCase):
    def setUp(self):
        self.h = EngineHarness(dry_run=False)
        self.addCleanup(self.h.close)

    def block(self, ip, port=80, **kw):
        with quiet():
            return self.h.engine.block_ip(ip, port, **kw)

    def test_victim_and_loopback_are_never_blocked(self):
        with mock.patch("soc_engine.subprocess.run") as run:
            self.assertEqual(self.block(VICTIM), "skipped_protected")
            self.assertEqual(self.block("127.0.0.1"), "skipped_protected")
            run.assert_not_called()

    def test_invalid_ip_and_port_never_reach_a_command(self):
        with mock.patch("soc_engine.subprocess.run") as run:
            self.assertEqual(self.block("999.1.1.1"), "skipped_invalid_ip")
            self.assertEqual(self.block("1.2.3.4; rm -rf /"), "skipped_invalid_ip")
            self.assertEqual(self.block(ATTACKER, port=8080), "skipped_port_not_allowed")
            run.assert_not_called()

    def test_block_command_is_an_argument_list_inserted_at_top(self):
        ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with mock.patch("soc_engine.subprocess.run", return_value=ok) as run:
            self.assertEqual(self.block(ATTACKER, 22), "blocked")
        args, kwargs = run.call_args
        cmd = args[0]
        self.assertIsInstance(cmd, list)                        # no shell string
        self.assertNotIn("shell", kwargs)
        self.assertEqual(cmd[0], "ssh")
        self.assertIn(f"soc-user@{VICTIM}", cmd)
        remote = cmd[-1]
        self.assertIn(f"-s {ATTACKER} -p tcp --dport 22 -j DROP", remote)
        self.assertIn("iptables -C INPUT", remote)               # duplicate check first
        self.assertIn("iptables -I INPUT 1", remote)             # above ESTABLISHED rule

    def test_failed_ssh_is_reported_as_error(self):
        bad = subprocess.CompletedProcess(args=[], returncode=255, stdout="", stderr="unreachable")
        with mock.patch("soc_engine.subprocess.run", return_value=bad):
            self.assertEqual(self.block(ATTACKER), "error")

    def test_detect_only_mode_does_not_block(self):
        h = EngineHarness(response={"enabled": False, "dry_run": False})
        self.addCleanup(h.close)
        with mock.patch("soc_engine.subprocess.run") as run:
            h.feed(nginx(ATTACKER, "/?f=../../etc/passwd"))
            run.assert_not_called()
        self.assertEqual(h.read_alerts()[0]["action"]["result"], "detect_only")


class AlertFormatTests(unittest.TestCase):
    def test_alert_has_ecs_style_fields_and_raw_evidence(self):
        h = EngineHarness()
        self.addCleanup(h.close)
        line = nginx(ATTACKER, "/?f=../../etc/passwd")
        h.feed(line)
        a = h.read_alerts()[0]
        for key in ("@timestamp", "event", "rule", "threat", "source", "details", "action", "log"):
            self.assertIn(key, a)
        self.assertEqual(a["event"]["host"], "lab-vuln1")
        self.assertEqual(a["source"]["ip"], ATTACKER)
        self.assertEqual(a["log"]["original"], line.rstrip("\n"))

    def test_every_rule_has_attack_mapping(self):
        for rule_id, r in soc_engine.RULES.items():
            with self.subTest(rule=rule_id):
                self.assertRegex(r["technique"], r"^T\d{4}(\.\d{3})?$")
                self.assertRegex(r["tactic"], r"^TA\d{4}$")
                self.assertIn(r["severity"], {"low", "medium", "high", "critical"})


if __name__ == "__main__":
    unittest.main()
