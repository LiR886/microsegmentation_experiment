import unittest
from config import PROBES
from policy import select, metrics
from telemetry import Counts, key, monitor_rules, parse_counters

class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.observations = {key(f.src,f.dst,f.port):Counts(3, 3) for f in PROBES}

    def identifiers(self, chosen):
        return {key(f.src,f.dst,f.port) for f in chosen}

    def test_none(self):
        self.assertEqual([],select('none',PROBES,self.observations)[0])

    def test_static(self):
        selected,_=select('static',PROBES,self.observations)
        self.assertEqual({'h2|h3|445','h3|h6|5985'},self.identifiers(selected))

    def test_heuristic_includes_authorized_ssh(self):
        selected,_=select('heuristic',PROBES,self.observations)
        self.assertIn('h4|h2|22',self.identifiers(selected))

    def test_graph_paths(self):
        selected,evidence=select('graph',PROBES,self.observations)
        self.assertIn(['h1','h2','h3','h6'],evidence['risky_paths'])
        self.assertIn('h4|h2|22',self.identifiers(selected))

    def test_context_keeps_authorized_ssh(self):
        selected,evidence=select('context',PROBES,self.observations)
        self.assertEqual({'h1|h2|22','h2|h3|445','h3|h6|5985'},self.identifiers(selected))

    def test_empty_capture_blocks_nothing(self):
        empty={key(f.src,f.dst,f.port):Counts() for f in PROBES}
        self.assertEqual([],select('graph',PROBES,empty)[0])

    def test_metrics_ground_truth(self):
        states={key(f.src,f.dst,f.port):f.kind!='attack' for f in PROBES}
        self.assertEqual({'TP':3,'FP':0,'TN':4,'FN':0,'tpr':1,'fpr':0},
                         metrics(PROBES,states))

    def test_monitor_asymmetric(self):
        syn,ack=monitor_rules(PROBES[0],0)
        self.assertIn('nw_src=10.77.0.1',syn)
        self.assertIn('tp_dst=22',syn)
        self.assertIn('nw_src=10.77.0.2',ack)
        self.assertIn('tp_src=22',ack)
        self.assertIn('tcp_flags=+syn+ack',ack)

    def test_flow_parsing(self):
        rows=' cookie=0x63000000, duration=0.0s, table=0, n_packets=9, n_bytes=0, actions=NORMAL\n'
        self.assertEqual({0x63000000:9},parse_counters(rows))

if __name__=='__main__':
    unittest.main()
