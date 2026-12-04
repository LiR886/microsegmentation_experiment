import unittest
from priority_check import (ALLOW_PRIORITY, DROP_PRIORITY, HOSTS, evaluate,
                            parse_flows, ping_received, rules)

# Synthetic dump in ovs-ofctl format (test input, not a measurement).
DUMP = """OFPST_FLOW reply (OF1.3) (xid=0x2):
 cookie=0x0, duration=2.1s, table=0, n_packets=2, n_bytes=196, priority=500,ip,nw_src=10.0.0.11,nw_dst=10.0.0.53 actions=NORMAL
 cookie=0x0, duration=2.1s, table=0, n_packets=2, n_bytes=196, priority=500,ip,nw_src=10.0.0.53,nw_dst=10.0.0.11 actions=NORMAL
 cookie=0x0, duration=2.1s, table=0, n_packets=4, n_bytes=392, priority=300,ip,nw_src=10.0.0.11 actions=drop
 cookie=0x0, duration=2.1s, table=0, n_packets=0, n_bytes=0, priority=300,ip,nw_dst=10.0.0.11 actions=drop
 cookie=0x0, duration=2.2s, table=0, n_packets=0, n_bytes=0, priority=0 actions=NORMAL
"""


class PriorityTests(unittest.TestCase):
    def test_exception_has_higher_priority(self):
        self.assertGreater(ALLOW_PRIORITY, DROP_PRIORITY)
        allow = [r for r in rules() if r.endswith('NORMAL')]
        self.assertEqual(len(allow), 2)
        self.assertTrue(all(f'priority={ALLOW_PRIORITY}' in r for r in allow))

    def test_drop_covers_both_directions(self):
        drop = [r for r in rules() if r.endswith('drop')]
        self.assertIn(f"nw_src={HOSTS['pc1']}", drop[0])
        self.assertIn(f"nw_dst={HOSTS['pc1']}", drop[1])

    def test_parse_flows(self):
        flows = parse_flows(DUMP)
        self.assertEqual(len(flows), 5)
        self.assertEqual(flows[2]['match'], 'ip,nw_src=10.0.0.11')
        self.assertEqual(flows[2]['actions'], 'drop')

    def test_evaluate_consistent_counters(self):
        res = evaluate(parse_flows(DUMP), {'dns': 2, 'fileserver': 0}, 2, 4)
        self.assertTrue(res['exception_has_precedence'])
        self.assertEqual((res['drop_packets'], res['drop_bytes']), (4, 392))

    def test_evaluate_detects_failed_exception(self):
        res = evaluate(parse_flows(DUMP), {'dns': 0, 'fileserver': 0}, 2, 4)
        self.assertFalse(res['exception_has_precedence'])

    def test_ping_parser(self):
        self.assertEqual(ping_received('2 packets transmitted, 2 received, 0% packet loss'), 2)
        self.assertEqual(ping_received('4 packets transmitted, 0 received, 100% packet loss'), 0)


if __name__ == '__main__':
    unittest.main()
