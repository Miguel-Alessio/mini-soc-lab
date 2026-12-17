import unittest

import soc_engine
from helpers import ATTACKER, GATEWAY, EngineHarness, nginx


class WebDetectionTests(unittest.TestCase):
    def setUp(self):
        self.h = EngineHarness()
        self.addCleanup(self.h.close)

    def test_lfi_detected_and_mapped(self):
        self.h.feed(nginx(ATTACKER, "/?f=../../etc/passwd"))
        alerts = self.h.read_alerts()
        self.assertEqual([a["rule"]["id"] for a in alerts], ["web_lfi"])
        self.assertEqual(alerts[0]["threat"]["technique"]["id"], "T1190")
        self.assertEqual(alerts[0]["action"]["port"], 80)

    def test_url_encoded_sqli_detected(self):
        self.h.feed(nginx(ATTACKER, "/?id=1%27%20union%20select%201--"))
        self.assertEqual(self.h.rules(), ["web_sqli"])

    def test_classic_or_1_equals_1(self):
        self.h.feed(nginx(ATTACKER, "/?user=admin%27%20or%20%271%27=%271"))
        self.assertEqual(self.h.rules(), ["web_sqli"])

    def test_payload_in_user_agent_is_not_an_attack(self):
        self.h.feed(nginx(ATTACKER, "/", agent="union select ../../etc/passwd"))
        self.assertEqual(self.h.rules(), [])

    def test_benign_and_404_traffic_do_not_alert(self):
        self.h.feed(nginx(ATTACKER, "/"), nginx(ATTACKER, "/favicon.ico", 404, 153),
                    nginx(ATTACKER, "/docs/getting-started"))
        self.assertEqual(self.h.rules(), [])

    def test_double_dash_inside_a_word_is_not_sqli(self):
        self.h.feed(nginx(ATTACKER, "/blog/some--slug-here"))
        self.assertEqual(self.h.rules(), [])

    def test_whitelisted_source_is_ignored(self):
        self.h.feed(nginx(GATEWAY, "/?f=../../etc/passwd"))
        self.assertEqual(self.h.rules(), [])

    def test_second_attack_same_ip_skips_duplicate_block(self):
        self.h.feed(nginx(ATTACKER, "/?f=../../etc/passwd"), nginx(ATTACKER, "/?id=1;%20select%201"))
        results = [a["action"]["result"] for a in self.h.read_alerts()]
        self.assertEqual(results, ["dry_run", "skipped_already_blocked"])


class ResponseEvidenceTests(unittest.TestCase):
    """The engine judges whether a web attack got anything back, not the HTTP status alone."""

    def make(self, history):
        h = EngineHarness(log_lines=history)
        self.addCleanup(h.close)
        return h

    def evidence_for(self, h, line):
        h.feed(line)
        return h.read_alerts()[-1]["details"]

    def test_same_size_as_normal_page_means_payload_ignored(self):
        h = self.make([nginx(ATTACKER, "/")])
        d = self.evidence_for(h, nginx(ATTACKER, "/?f=../../etc/passwd", 200, 615))
        self.assertEqual(d["response_vs_normal"], "same_as_normal")
        self.assertEqual(d["normal_bytes_for_path"], 615)

    def test_different_size_is_suspicious(self):
        h = self.make([nginx(ATTACKER, "/index.php", 200, 1200)])
        d = self.evidence_for(h, nginx(ATTACKER, "/index.php?file=../../etc/passwd", 200, 2843))
        self.assertEqual(d["response_vs_normal"], "differs_from_normal")

    def test_error_status_means_rejected(self):
        h = self.make([])
        d = self.evidence_for(h, nginx(ATTACKER, "/?f=../../etc/shadow", 404, 153))
        self.assertEqual(d["response_vs_normal"], "error_status")

    def test_unknown_path_has_no_baseline(self):
        h = self.make([nginx(ATTACKER, "/")])
        d = self.evidence_for(h, nginx(ATTACKER, "/new.php?id=1%27%20union%20select%201--", 200, 900))
        self.assertEqual(d["response_vs_normal"], "no_baseline")

    def test_attacks_never_become_the_baseline(self):
        # otherwise an attacker could teach the engine what "normal" looks like
        h = self.make([nginx(ATTACKER, "/?f=../../etc/passwd", 200, 9999)])
        d = self.evidence_for(h, nginx(ATTACKER, "/?f=../../etc/passwd", 200, 9999))
        self.assertEqual(d["response_vs_normal"], "no_baseline")

    def test_live_benign_traffic_teaches_the_baseline(self):
        h = self.make([])
        h.feed(nginx(GATEWAY, "/"))   # whitelisted, still counts as normal traffic
        d = self.evidence_for(h, nginx(ATTACKER, "/?f=../../etc/passwd", 200, 615))
        self.assertEqual(d["response_vs_normal"], "same_as_normal")

    def test_small_size_jitter_still_counts_as_same(self):
        b = soc_engine.WebBaseline()
        b.observe("/", "200", 1000)
        self.assertEqual(b.assess("/?x=1", "200", 1010)["response_vs_normal"], "same_as_normal")


if __name__ == "__main__":
    unittest.main()
