import unittest

from scenario_model import SCENARIOS, confusion_counts
from graph_engine import LEGITIMATE_SERVICES, analyze_graphs, observation_graph


class ScenarioTests(unittest.TestCase):
    def setUp(self):
        self.baseline = observation_graph({edge: 1 for edge in LEGITIMATE_SERVICES})

    def analyze(self, scenario):
        graph = observation_graph({edge: 1 for edge in scenario.probes})
        findings, deny, new = analyze_graphs(self.baseline, graph)
        return any(f.triggered for f in findings), deny, new

    def test_four_scenarios_and_two_scripted_positives(self):
        self.assertEqual(len(SCENARIOS), 4)
        self.assertEqual(sum(s.positive for s in SCENARIOS), 2)

    def test_normal_services_not_flagged(self):
        flagged, deny, new = self.analyze(SCENARIOS[0])
        self.assertFalse(flagged)
        self.assertEqual(deny, [])
        self.assertEqual(new, [])

    def test_benign_diagnostics_exposes_false_positive(self):
        flagged, deny, new = self.analyze(SCENARIOS[1])
        self.assertTrue(flagged)
        self.assertEqual(len(deny), 3)
        self.assertEqual(len(new), 3)

    def test_lateral_chain_has_real_graph_path_but_not_compromise(self):
        scenario = SCENARIOS[2]
        graph = observation_graph({e: 1 for e in scenario.probes})
        import networkx as nx
        self.assertTrue(nx.has_path(graph, "pc1", "database"))
        self.assertEqual(scenario.chain, (("pc1", "pc2"), ("pc2", "database")))
        flagged, deny, _ = self.analyze(scenario)
        self.assertFalse(flagged)  # v2.2 heuristic misses this sparser path
        self.assertEqual(deny, [])

    def test_critical_access_is_detected_in_scripted_sample(self):
        flagged, deny, _ = self.analyze(SCENARIOS[3])
        self.assertTrue(flagged)
        self.assertIn(("database", "pc1"), deny)

    def test_confusion_excludes_none_and_static(self):
        rows = [
            {"mode": "none", "scenario_positive": 1, "detected": ""},
            {"mode": "adaptive", "scenario_positive": 0, "detected": 0},
            {"mode": "adaptive", "scenario_positive": 0, "detected": 1},
            {"mode": "adaptive", "scenario_positive": 1, "detected": 1},
            {"mode": "adaptive", "scenario_positive": 1, "detected": 1},
        ]
        result = confusion_counts(rows)
        self.assertEqual((result["TP"], result["FP"], result["TN"], result["FN"]), (2,1,1,0))
        self.assertEqual(result["scenario_false_positive_rate_FPR"], .5)


if __name__ == "__main__":
    unittest.main()
