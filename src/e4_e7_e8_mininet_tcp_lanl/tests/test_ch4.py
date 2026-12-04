import unittest
from ch4_graph import risky_paths, graph_metrics
from ch4_scenarios import SCENARIOS
from config import AUTHORIZED
from policy import select, metrics
from telemetry import Counts, key


class Chapter4Tests(unittest.TestCase):
    def check_scenario(self, name):
        flows=SCENARIOS[name]
        open_before={key(f.src,f.dst,f.port): True for f in flows}
        counts={k:Counts(1,1) for k in open_before}
        out={}
        for mode in ('none','static','heuristic','graph','context'):
            selected,_=select(mode,flows,counts)
            chosen={key(f.src,f.dst,f.port) for f in selected}
            after={k:(k not in chosen) for k in open_before}
            gm=graph_metrics(flows,open_before,after)
            scores=metrics(flows,after)
            self.assertGreater(gm['paths_before'],0)
            self.assertGreaterEqual(gm['paths_before'],gm['paths_after'])
            if mode=='none': self.assertEqual(gm['paths_before'],gm['paths_after'])
            if mode in ('graph','context'): self.assertEqual(gm['paths_after'],0)
            if mode=='context': self.assertEqual(scores['FP'],0)
            if mode=='heuristic': self.assertGreater(scores['FP'],0)
            if mode=='graph': self.assertGreater(scores['FP'],0)
            out[mode]=gm['paths_after']
        return out

    def test_scenarios(self):
        for name in SCENARIOS:
            with self.subTest(scenario=name): self.check_scenario(name)

    def test_static_fails_on_ssh_only(self):
        for name in ('ssh_chain','ssh_via_h5'):
            self.assertGreater(self.check_scenario(name)['static'],0)

    def test_parallel_remains_with_static(self):
        self.assertGreater(self.check_scenario('parallel_paths')['static'],0)

    def test_context_never_chooses_authorized_edge(self):
        for name,flows in SCENARIOS.items():
            counts={key(f.src,f.dst,f.port):Counts(1,1) for f in flows}
            chosen,_=select('context',flows,counts)
            self.assertFalse({(f.src,f.dst,f.port) for f in chosen} & AUTHORIZED, name)

if __name__=='__main__': unittest.main()
