import gzip
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from lanl_pipeline import (read_redteam,read_flows,edge_counts,paths_to_targets,
    policy,is_blocked,evaluate,experiment,create_manifest)
from types import SimpleNamespace

class LANLStudyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.root=Path(self.tmp.name)
        self.flows=self.root/'flows.txt.gz';self.redteam=self.root/'redteam.txt.gz'
        # Fake fixture only; not claimed as original LANL data.
        flow_rows=[
            (80,'C1','C2','22'),(85,'C2','C6','445'),(90,'C3','C6','443'),
            (101,'C1','C2','22'),(110,'C2','C6','445'),
            (150,'C1','C2','22'),(152,'C2','C6','445'),(155,'C3','C6','443'),
            (180,'C1','C2','22'),(181,'C2','C6','445'),
        ]
        with gzip.open(self.flows,'wt') as f:
            for t,u,v,port in flow_rows:
                f.write(f'{t},0,{u},123,{v},{port},6,2,140\n')
        with gzip.open(self.redteam,'wt') as f:
            f.write('150,U1@DOM1,C1,C2\n180,U1@DOM1,C1,C6\n')
    def tearDown(self):self.tmp.cleanup()
    def test_parser(self):
        r=read_redteam(self.redteam)
        self.assertEqual(r[0],(150,'U1@DOM1','C1','C2'))
        x,_=read_flows(self.flows,0,180)
        self.assertEqual(len(x),8)
    def test_paths(self):
        self.assertEqual(paths_to_targets([(1,'C1','C2','22'),(2,'C2','C6','445')], 'C1',['C6'])[0],1)
    def test_policy_does_not_read_future(self):
        past=[(90,'C1','C2','22'),(95,'C2','C6','445')]
        p=policy('graph',past,past,'C1',['C6'])
        self.assertEqual(len(p['pairs']),1)
        evaluation=[(155,'C1','C2','22'),(155,'C2','C6','445')]
        m=evaluate(past if False else evaluation,p,'C1',['C6'],[],3)
        self.assertEqual(m['paths_before'],1)
        self.assertEqual(m['paths_after'],0)
        self.assertGreater(m['blocked_tcp_flows'],0)
    def test_static_and_heuristic(self):
        past=[]
        a=policy('static',past,past,'C1',['C6'])
        b=policy('heuristic',past,past,'C1',['C6'])
        self.assertTrue(is_blocked(a,'C3','C6','445'))
        self.assertFalse(is_blocked(a,'C3','C6','443'))
        self.assertTrue(is_blocked(b,'C1','C2','443'))
        self.assertFalse(is_blocked(b,'C3','C6','445'))
    def test_real_data_schema_pipeline_on_fixture(self):
        a=SimpleNamespace(redteam=self.redteam,flows=self.flows,lookback=2,
            hours=1,window=30,targets=1,max_rows=100,max_hops=3,output=self.root/'out')
        report,summary=experiment(a)
        self.assertEqual(report['anchor_redteam_event']['source'],'C1')
        self.assertEqual(len(summary),5)
        self.assertTrue((self.root/'out'/'windows.csv').exists())
        self.assertTrue((self.root/'out'/'metadata.json').exists())
    def test_manifest_mapping(self):
        rows=[(155,'C1','C2','22'),(156,'C2','C6','445')]
        out=self.root/'manifest.json'
        self.assertTrue(create_manifest(rows,{'pairs':{('C1','C2')}},'C1',['C6'],out))
        from lanl_mininet_replay import validate_manifest
        import json
        x=json.loads(out.read_text())
        self.assertEqual(len(validate_manifest(x)),2)
        self.assertTrue(x['edges'][0]['selected_for_drop'])

if __name__=='__main__':unittest.main()
