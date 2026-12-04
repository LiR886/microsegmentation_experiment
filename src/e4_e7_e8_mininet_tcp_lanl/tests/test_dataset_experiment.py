import csv
import tempfile
import unittest
from pathlib import Path
from dataset_experiment import (read_flows,read_allowlist,one_mode,
                                run_experiment, path_edges_and_count, choose_critical)


class DatasetTests(unittest.TestCase):
    def setUp(self):
        self.edges={('h1','h2',22),('h2','h3',445),('h3','h6',5985),('h4','h2',22),('h4','h5',8080)}
        self.auth={('h4','h2',22),('h4','h5',8080)}

    def test_paths_count(self):
        count,edges,trunc=path_edges_and_count(self.edges,'h6')
        self.assertEqual(count,3)
        self.assertFalse(trunc)
        self.assertIn(('h4','h2'),edges)

    def test_context_preserves_allowed(self):
        result=one_mode(self.edges,'h6',self.auth,'context',4,50000)
        self.assertEqual(result['paths_after'],0)
        self.assertEqual(result['authorized_blocked'],0)

    def test_graph_blocks_authorized(self):
        result=one_mode(self.edges,'h6',self.auth,'graph',4,50000)
        self.assertEqual(result['authorized_blocked'],1)

    def test_repeat_modes(self):
        res=run_experiment({e:1 for e in self.edges},'h6',self.auth,5,100,42,4,50000)
        self.assertEqual(len(res),25)
        self.assertEqual(len({r['mode'] for r in res}),5)

    def test_csv_and_allowlist(self):
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/'flows.csv'
            src.write_text('Source IP,Destination IP,Destination Port,Label\n1.2.3.4,2.2.2.2,22,BENIGN\n')
            res,meta=read_flows(src)
            self.assertEqual(res[('1.2.3.4','2.2.2.2',22)],1)
            allow=Path(d)/'a.csv'
            allow.write_text('src,dst,port\n1.2.3.4,2.2.2.2,22\n')
            self.assertIn(('1.2.3.4','2.2.2.2',22),read_allowlist(allow))

    def test_lanl_2017_format_headerless_bz2(self):
        import bz2
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'netflow_day-02.bz2'
            data=(
               '761,4434,Comp132598,Comp817788,6,Port12597,22,10,2,1000,200\n'
               '762,300,Comp817788,Comp333,6,Port499,445,5,5,500,500\n'
               '763,300,Comp777,Comp222,17,123,22,5,5,500,500\n'
               '764,300,Comp333,Comp4,6,Port333,Port444,5,5,500,500\n'
            )
            with bz2.open(path,'wt') as f: f.write(data)
            result,meta=read_flows(path,fmt='lanl2017')
            self.assertEqual(result[('Comp132598','Comp817788',22)],1)
            self.assertEqual(result[('Comp817788','Comp333',445)],1)
            self.assertEqual(meta['rows_skipped'],2)

    def test_srcdevice_named_csv(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'example.csv'
            p.write_text('Time,SrcDevice,DstDevice,DstPort\n1,Comp1,Comp2,22\n')
            x,_=read_flows(p)
            self.assertIn(('Comp1','Comp2',22),x)

    def test_lanl_format(self):
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/'flows.txt'
            src.write_text('1,9,C1,65000,C2,445,6,3,144\n2,2,C2,65001,C3,22,6,5,325\n')
            res,meta=read_flows(src,fmt='lanl')
            self.assertEqual(len(res),2)
            self.assertEqual(choose_critical(res),'C2')

if __name__=='__main__':unittest.main()
