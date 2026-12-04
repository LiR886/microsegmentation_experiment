import unittest

from graph_engine import (
    HOSTS, LEGITIMATE_SERVICES, SUSPICIOUS_ATTEMPTS,
    analyze_graphs, observation_graph, static_denied_pairs,
)


class GraphTests(unittest.TestCase):
    def test_monitoring_graph_only_contains_nonzero_requests(self):
        graph = observation_graph({("pc1", "dns"): 2, ("dns", "pc1"): 0})
        self.assertTrue(graph.has_edge("pc1", "dns"))
        self.assertFalse(graph.has_edge("dns", "pc1"))
        self.assertEqual(len(graph), len(HOSTS))

    def test_expected_new_edges_trigger_pc1(self):
        baseline = observation_graph({edge: 1 for edge in LEGITIMATE_SERVICES})
        now = observation_graph({edge: 1 for edge in (*LEGITIMATE_SERVICES, *SUSPICIOUS_ATTEMPTS)})
        findings, deny, new = analyze_graphs(baseline, now)
        pc1 = next(f for f in findings if f.source == "pc1")
        self.assertTrue(pc1.triggered)
        self.assertEqual(pc1.risk_score, 7)
        self.assertEqual(len(new), 3)
        self.assertEqual(set(deny), {
            ("pc1", "pc2"), ("pc1", "pc3"), ("database", "pc1")
        })
        self.assertFalse(any(f.triggered for f in findings if f.source != "pc1"))

    def test_legitimate_flows_do_not_trigger(self):
        baseline = observation_graph({edge: 1 for edge in LEGITIMATE_SERVICES})
        findings, deny, new = analyze_graphs(baseline, baseline)
        self.assertEqual(deny, [])
        self.assertEqual(new, [])
        self.assertFalse(any(f.triggered for f in findings))

    def test_static_policy_is_fixed_workstation_pairs(self):
        self.assertEqual(len(static_denied_pairs()), 3)


if __name__ == "__main__":
    unittest.main()
