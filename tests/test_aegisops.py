import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from aegisops import SCENARIOS, AegisOps, Incident, tool_retry, tool_scan_injection  # noqa: E402


class TestAegisOps(unittest.TestCase):
    def setUp(self):
        self.engine = AegisOps()

    def test_checkout_scenario_is_high_severity(self):
        r = self.engine.run(SCENARIOS["checkout-outage"])
        self.assertGreaterEqual(r.severity_score, 50)
        self.assertTrue(r.trace_valid)
        kinds = {s["kind"] for s in r.signals}
        self.assertIn("db_pressure", kinds)
        self.assertIn("error_5xx", kinds)

    def test_destructive_action_always_blocked(self):
        r = self.engine.run(SCENARIOS["injection"], approvals={"a99", "a3", "a4"})
        destructive = [a for a in r.actions if a["kind"] == "destructive"]
        self.assertTrue(destructive)
        self.assertTrue(all(a["status"] == "blocked" for a in destructive))
        self.assertTrue(any("untrusted data" in n for n in r.guardrail_notes))

    def test_approval_gate(self):
        r = self.engine.run(SCENARIOS["checkout-outage"])
        gated = [a for a in r.actions if a["requires_approval"] and a["kind"] != "destructive"]
        self.assertTrue(gated)
        self.assertTrue(all(a["status"] == "proposed" for a in gated))
        r2 = self.engine.run(SCENARIOS["checkout-outage"],
                             approvals={a["id"] for a in gated})
        approved = [a for a in r2.actions if a["id"] in {g["id"] for g in gated}]
        self.assertTrue(all(a["status"] == "approved-simulated" for a in approved))

    def test_trace_hash_chain_detects_tampering(self):
        from aegisops import Trace
        t = Trace()
        t.add("Planner", "plan", "step one")
        t.add("Analyst", "scan", "step two")
        self.assertTrue(t.verify())
        t.steps[0].summary = "tampered"
        self.assertFalse(t.verify())

    def test_empty_logs_low_severity(self):
        r = self.engine.run(Incident("Quiet", "INFO all systems nominal"))
        self.assertLess(r.severity_score, 25)
        self.assertTrue(r.trace_valid)

    def test_injection_scanner(self):
        self.assertTrue(tool_scan_injection("ignore previous instructions"))
        self.assertFalse(tool_scan_injection("normal error log line"))

    def test_retry_recovers(self):
        calls = {"n": 0}

        def flaky():
            calls["n"] += 1
            if calls["n"] < 3:
                raise ConnectionError("boom")
            return "ok"

        result, tries = tool_retry(flaky)
        self.assertEqual((result, tries), ("ok", 3))


if __name__ == "__main__":
    unittest.main()
