import unittest
from study_model import SCENARIOS, Rule, policy, path_count, evaluate


class StudyModelTests(unittest.TestCase):
    def test_all_modes_return_valid_rules(self):
        for case in SCENARIOS.values():
            for mode in ('none','static','heuristic','graph','context'):
                rules = policy(mode, case.train, case.known_allowlist)
                self.assertTrue(all(isinstance(r, Rule) for r in rules))

    def test_no_ground_truth_lookahead(self):
        case = SCENARIOS['unseen_route']
        first = policy('graph', case.train, case.known_allowlist)
        self.assertTrue(first)
        self.assertFalse(any(r.blocks(('h1','h4',445)) for r in first))
        self.assertFalse(any(r.blocks(('h4','h6',445)) for r in first))

    def test_baseline_all_paths_and_evaluation(self):
        case = SCENARIOS['parallel']
        before = {p.triple:'OPEN' for p in case.evaluate}
        self.assertEqual(path_count(case.evaluate, before), 2)
        none = evaluate(case,before,before)
        self.assertEqual(none['paths_before'],2)
        self.assertEqual(none['paths_after'],2)

    def test_context_can_avoid_authorized_bottleneck(self):
        case = SCENARIOS['shared_bottleneck']
        graph = policy('graph',case.train,case.known_allowlist)
        context = policy('context',case.train,case.known_allowlist)
        protected = ('h3','h6',5985)
        self.assertTrue(any(r.blocks(protected) for r in graph))
        self.assertFalse(any(r.blocks(protected) for r in context))
        before = {p.triple:'OPEN' for p in case.evaluate}
        for mode,rules in [('graph',graph),('context',context)]:
            after = {p.triple:('BLOCKED' if any(r.blocks(p.triple) for r in rules) else 'OPEN') for p in case.evaluate}
            results = evaluate(case,before,after)
            self.assertEqual(results['paths_after'],0,mode)
        self.assertGreater(len(context),len(graph))

    def test_static_covers_unseen_pair(self):
        case=SCENARIOS['unseen_route']
        static=policy('static',case.train,case.known_allowlist)
        self.assertTrue(any(r.blocks(('h1','h4',445)) for r in static))
        self.assertTrue(any(r.blocks(('h4','h6',445)) for r in static))

    def test_incomplete_list_is_not_silent(self):
        case=SCENARIOS['incomplete_allowlist']
        self.assertNotIn(('h3','h6',5985),case.known_allowlist)
        self.assertTrue(any(p.truth=='authorized' and p.triple==('h3','h6',5985) for p in case.evaluate))

    def test_empty_graph(self):
        self.assertEqual(policy('graph',[],frozenset()),[])
        self.assertEqual(policy('context',[],frozenset()),[])


if __name__=='__main__': unittest.main()
