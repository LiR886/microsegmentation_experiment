import unittest
from dataclasses import replace
from unittest import mock

import held_out_study as h
from ch4_scenarios import SCENARIOS
from config import MODES


def all_records():
    return [h.run_offline(h.combination(s, p), m)
            for s in SCENARIOS for p in h.PROFILES for m in MODES]


class HeldOutTests(unittest.TestCase):
    def test_design_size(self):
        self.assertEqual(len(all_records()), 125)

    def test_policy_ignores_labels(self):
        for s in SCENARIOS:
            for p in h.PROFILES:
                item = h.combination(s, p)
                flipped = [replace(f, kind='attack' if f.kind == 'benign' else 'benign')
                           for f in item['train']]
                for m in MODES:
                    a = h.select(m, item['train'], item['target'], item['allow'])[0]
                    b = h.select(m, flipped, item['target'], item['allow'])[0]
                    self.assertEqual(a, b, (s, p, m))

    def test_context_never_blocks_allowlisted(self):
        for r in all_records():
            if r['mode'] == 'context':
                item = h.combination(r['scenario'], r['profile'])
                rules = h.select('context', item['train'], item['target'], item['allow'])[0]
                self.assertFalse({v for k, v in rules} & item['allow'])

    def test_none_keeps_everything(self):
        for r in all_records():
            if r['mode'] == 'none':
                self.assertEqual(r['paths_before'], r['paths_after'])
                self.assertEqual(r['allowed_blocked'] + r['unallowed_blocked'], 0)

    def test_renaming_keeps_path_count(self):
        for s in SCENARIOS:
            flows = [h.triple(f) for f in SCENARIOS[s]]
            renamed, _ = h.rename(list(SCENARIOS[s]), set(), 'h3')
            self.assertEqual(len(h.risky_paths(flows, 'h6')),
                             len(h.risky_paths([h.triple(f) for f in renamed], 'h3')))

    def test_new_connections_only_in_changed_profiles(self):
        for r in all_records():
            if r['profile'] in ('stable', 'background_route'):
                self.assertEqual(r['new_connections'], 0)
            else:
                self.assertGreater(r['new_connections'], 0)

    def test_graph_rules_are_interval1_connections(self):
        for r in all_records():
            if r['mode'] in ('graph', 'context'):
                self.assertEqual(r['new_connections_blocked'], 0)

    def test_live_equals_offline_with_fake_switch(self):
        """Live path with replaced switch calls must give offline numbers."""
        installed = []
        fake_probe = lambda net, f: not any(h.matches(rule, h.triple(f)) for rule in installed)
        with mock.patch.object(h, 'probe', fake_probe), \
             mock.patch.object(h, 'install', installed.append), \
             mock.patch.object(h, 'drop_packets', lambda: (0, [])), \
             mock.patch('telemetry.reset_monitor', lambda flows: installed.clear()):
            for s in SCENARIOS:
                for p in h.PROFILES:
                    item = h.combination(s, p)
                    for m in MODES:
                        live = h.run_live(None, item, m)
                        off = h.run_offline(item, m)
                        for k in ('paths_after', 'allowed_blocked', 'unallowed_blocked',
                                  'rule_count'):
                            self.assertEqual(live[k], off[k], (s, p, m, k))


if __name__ == '__main__':
    unittest.main()
