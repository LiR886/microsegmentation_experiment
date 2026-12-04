import unittest
from collections import Counter
import pandas as pd
from research_experiment import (min_cut_rules, source_target_paths,choose_policy,blocked,evaluate)
class TestContainment(unittest.TestCase):
    def setUp(self):
        self.counts=Counter({('a','b'):3,('b','d'):1,('a','d'):1,('c','d'):2})
        self.base=Counter({('a','b'):100,('b','d'):100,('a','d'):1,('c','d'):1})
    def test_paths(self):
        n,paths=source_target_paths(self.counts,'a','d')
        self.assertEqual(n,2)
    def test_cut_graph(self):
        selected=min_cut_rules(self.counts,self.base,'a','d',False)
        self.assertEqual(len(selected),2)
        self.assertEqual(source_target_paths(set(self.counts)-selected,'a','d')[0],0)
    def test_cut_context(self):
        selected=min_cut_rules(self.counts,self.base,'a','d',True)
        self.assertEqual(source_target_paths(set(self.counts)-selected,'a','d')[0],0)
        self.assertIn(('a','d'),selected)
    def test_static(self):
        p=choose_policy('static',self.counts,self.base,'a','d')
        self.assertTrue(blocked(p,'a','b',445))
        self.assertFalse(blocked(p,'a','b',22))
    def test_heuristic(self):
        p=choose_policy('heuristic',self.counts,self.base,'a','d')
        self.assertTrue(blocked(p,'a','b',22))
        self.assertFalse(blocked(p,'c','b',22))
    def test_future_unknown_edge(self):
        train=Counter({('a','b'):1,('b','d'):1})
        p=choose_policy('graph',train,Counter(),'a','d')
        # Graph-only block does not block a new *unseen* pair a->d.
        future=pd.DataFrame([{'src':'a','dst':'d','port':22,'pair':('a','d'),'label':'BENIGN'}])
        r=evaluate(p,future,'a','d')
        self.assertEqual(r['paths_after'],1)
if __name__=='__main__':unittest.main()
