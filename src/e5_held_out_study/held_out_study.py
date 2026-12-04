#!/usr/bin/env python3
"""Paired held-out study (E5): policy from interval 1, evaluation on interval 2.

RECONSTRUCTION. The original held_out_study.py used for the thesis series E5
was not preserved. This file was rewritten on 2026-12-04 from the method
description in the thesis (sections 2.2, 2.3, 2.7, 3.3 and appendix B) and
reuses the unchanged lab modules of ../e4_e7_e8_mininet_tcp_lanl
(config, ch4_scenarios, telemetry, lab_topo, probe.py).

Offline mode (default, no root): 5 scenarios x 5 traffic profiles x 5 modes =
125 measurements. Live mode (--confirm-isolated, sudo, isolated Ubuntu VM):
the same combinations are applied as real OVS DROP rules to TCP stubs and
checked with TCP probes.

Each mode builds its rules ONLY from interval-1 connections and the allowlist.
Flow.kind (allowed / not allowed) is used only to score interval 2.
"""
import argparse
import csv
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import sys
import time

import networkx as nx

ROOT = Path(__file__).resolve().parent
LAB = ROOT.parent / 'e4_e7_e8_mininet_tcp_lanl'
sys.path.insert(0, str(LAB))

from config import AUTHORIZED, DATA_IP, MODES, Flow  # noqa: E402
from ch4_scenarios import SCENARIOS  # noqa: E402

RISK_PORTS = {22, 445, 5985}
STATIC_PORTS = {445, 5985}
MIN_EDGES, MAX_EDGES = 2, 5
HOSTS = tuple(f'h{i}' for i in range(1, 7))

# Profiles are written for the canonical critical node h6. For targets h5 and
# h3 the hosts h6 and the target swap names (the lab names are neutral), so the
# algorithm is checked with a given target, not with the name 'h6'.
DIAGNOSTIC = Flow('h4', 'h3', 445, 'benign', 'authorized diagnostics from admin host')
ALTERNATE_PORT = 5985
UNSEEN = (Flow('h4', 'h5', 445, 'attack', 'new link, absent in interval 1'),
          Flow('h5', 'h6', 445, 'attack', 'new link, absent in interval 1'))
BACKGROUND = (Flow('h2', 'h4', 22, 'benign', 'backup copy, NOT in allowlist'),
              Flow('h4', 'h3', 445, 'benign', 'authorized diagnostics'))
PROFILES = {
    'stable': ('h6', 'same service connections in both intervals'),
    'new_diagnostics': ('h5', 'interval 2 adds allowed diagnostics on port 445'),
    'alternate_service': ('h6', 'interval 2 changes the port of the first risky link'),
    'unseen_route': ('h3', 'interval 2 adds two new port-445 links absent in interval 1'),
    'background_route': ('h5', 'both intervals have extra links; one allowed link '
                               'is missing from the allowlist'),
}


def triple(f):
    return (f.src, f.dst, f.port)


def rename(flows, allow, target):
    """Swap the names h6 <-> target in flows and allowlist."""
    swap = {'h6': target, target: 'h6'}
    n = lambda h: swap.get(h, h)
    return ([replace(f, src=n(f.src), dst=n(f.dst)) for f in flows],
            {(n(a), n(b), p) for a, b, p in allow})


def combination(scenario, profile):
    base = list(SCENARIOS[scenario])
    allow = set(AUTHORIZED)
    train, test = base, base
    if profile == 'new_diagnostics':
        test = base + [DIAGNOSTIC]
        allow.add(triple(DIAGNOSTIC))
    elif profile == 'alternate_service':
        first = next(i for i, f in enumerate(base) if f.port in RISK_PORTS)
        test = base[:first] + [replace(base[first], port=ALTERNATE_PORT)] + base[first+1:]
    elif profile == 'unseen_route':
        test = base + list(UNSEEN)
    elif profile == 'background_route':
        train = test = base + list(BACKGROUND)
        allow.add(triple(BACKGROUND[1]))
    elif profile != 'stable':
        raise ValueError(f'Unknown profile: {profile}')
    target = PROFILES[profile][0]
    train, _ = rename(train, set(), target)
    test, allow = rename(test, allow, target)
    for flows in (train, test):
        if len({triple(f) for f in flows}) != len(flows):
            raise RuntimeError(f'Duplicate connection in {scenario}/{profile}')
    return {'scenario': scenario, 'profile': profile, 'target': target,
            'train': train, 'test': test, 'allow': allow}


def risky_paths(triples, target):
    g = nx.DiGraph()
    g.add_nodes_from(HOSTS)
    g.add_edges_from((a, b) for a, b, p in triples if p in RISK_PORTS)
    return [path for src in HOSTS if src != target
            for path in nx.all_simple_paths(g, src, target, cutoff=MAX_EDGES)
            if len(path) - 1 >= MIN_EDGES]


def select(mode, train, target, allow):
    """Rules from interval 1 only: ('port', p) or ('exact', (src, dst, port))."""
    if mode == 'none':
        return [], []
    if mode == 'static':
        return [('port', p) for p in sorted(STATIC_PORTS)], []
    if mode == 'heuristic':
        return [('port', p) for p in sorted(RISK_PORTS)], []
    if mode not in ('graph', 'context'):
        raise ValueError(f'Unknown mode: {mode}')
    observed = [triple(f) for f in train]
    paths = risky_paths(observed, target)
    pairs = {(a, b) for path in paths for a, b in zip(path, path[1:])}
    chosen = [t for t in observed if t[2] in RISK_PORTS and (t[0], t[1]) in pairs]
    if mode == 'context':
        chosen = [t for t in chosen if t not in allow]
    return [('exact', t) for t in chosen], paths


def matches(rule, t):
    kind, value = rule
    return t[2] == value if kind == 'port' else t == value


def expected_open(rules, flows):
    return {triple(f): not any(matches(r, triple(f)) for r in rules) for f in flows}


def score(item, mode, rules, post, evidence):
    test, target = item['test'], item['target']
    train = {triple(f) for f in item['train']}
    before = risky_paths([triple(f) for f in test], target)
    after = risky_paths([t for t, ok in post.items() if ok], target)
    allowed = [f for f in test if f.kind == 'benign']
    other = [f for f in test if f.kind != 'benign']
    new = [f for f in test if triple(f) not in train]
    blocked = lambda fs: sum(1 for f in fs if not post[triple(f)])
    return {
        'scenario': item['scenario'], 'profile': item['profile'],
        'target': target, 'mode': mode,
        'paths_before': len(before), 'paths_after': len(after),
        'path_reduction_pct': round(100*(len(before)-len(after))/len(before), 3)
                              if before else None,
        'allowed_total': len(allowed), 'allowed_blocked': blocked(allowed),
        'allowed_preserved_pct': round(100*(len(allowed)-blocked(allowed))/len(allowed), 3)
                                 if allowed else None,
        'unallowed_total': len(other), 'unallowed_blocked': blocked(other),
        'new_connections': len(new), 'new_connections_blocked': blocked(new),
        'rule_count': len(rules),
        'rules': [f'{k}:{v}' if k == 'port' else f'exact:{v[0]}>{v[1]}:{v[2]}'
                  for k, v in rules],
        'paths_pre': before, 'paths_post': after, 'policy_paths_interval1': evidence,
    }


def run_offline(item, mode):
    rules, evidence = select(mode, item['train'], item['target'], item['allow'])
    result = score(item, mode, rules, expected_open(rules, item['test']), evidence)
    result.update(execution='offline', drop_packets=None, policy_ms=None)
    return result


# ---------------------------------------------------------------- live mode

def probe(net, flow):
    out = net.get(flow.src).cmd(
        f'python3 {LAB / "probe.py"} {DATA_IP[flow.dst]} {flow.port} --timeout 0.65')
    response = out.strip().splitlines()[-1] if out.strip() else ''
    if response not in ('OPEN', 'BLOCKED'):
        raise RuntimeError(f'Bad probe result for {flow}: {out!r}')
    return response == 'OPEN'


def install(rule):
    from telemetry import BLOCK_PRIORITY, ofctl
    kind, value = rule
    if kind == 'port':
        ofctl('add-flow', 's1', f'priority={BLOCK_PRIORITY},tcp,tp_dst={value},actions=drop')
    else:
        a, b, p = value
        ofctl('add-flow', 's1', f'priority={BLOCK_PRIORITY},tcp,nw_src={DATA_IP[a]},'
              f'nw_dst={DATA_IP[b]},tp_dst={p},actions=drop')


def drop_packets():
    from telemetry import ofctl
    lines = [l for l in ofctl('dump-flows', 's1').splitlines() if 'actions=drop' in l]
    total = sum(int(l.split('n_packets=')[1].split(',')[0]) for l in lines if 'n_packets=' in l)
    return total, [l.strip() for l in lines]


def run_live(net, item, mode):
    from telemetry import reset_monitor
    test = item['test']
    reset_monitor(test)
    pre = {triple(f): probe(net, f) for f in test}
    closed = [t for t, ok in pre.items() if not ok]
    if closed:
        raise RuntimeError(f'Pre-policy TCP failed for {item["scenario"]}/{item["profile"]}: {closed}')
    rules, evidence = select(mode, item['train'], item['target'], item['allow'])
    t0 = time.monotonic()
    for rule in rules:
        install(rule)
    policy_ms = round((time.monotonic() - t0)*1000, 3)
    post = {triple(f): probe(net, f) for f in test}
    if post != expected_open(rules, test):
        raise RuntimeError(f'Dataplane differs from rules in {item["scenario"]}/'
                           f'{item["profile"]}/{mode}')
    packets, lines = drop_packets()
    result = score(item, mode, rules, post, evidence)
    result.update(execution='live', drop_packets=packets, policy_ms=policy_ms,
                  ovs_drop_rules=lines)
    return result


# ------------------------------------------------------------------ output

SUMMARY_FIELDS = ('scenario', 'profile', 'target', 'mode', 'paths_before', 'paths_after',
                  'path_reduction_pct', 'allowed_total', 'allowed_blocked',
                  'allowed_preserved_pct', 'unallowed_total', 'unallowed_blocked',
                  'new_connections', 'new_connections_blocked', 'rule_count',
                  'execution', 'drop_packets', 'policy_ms')


def pairs(records, other):
    """Context versus another mode on each combination (dP, dL as in the thesis)."""
    by = {(r['scenario'], r['profile'], r['mode']): r for r in records}
    rows = []
    for (s, p, m), r in sorted(by.items()):
        if m != 'context' or (s, p, other) not in by:
            continue
        o = by[(s, p, other)]
        dp = r['paths_after'] - o['paths_after']
        dl = r['allowed_blocked'] - o['allowed_blocked']
        verdict = ('win' if dp < 0 else 'tie' if dp == 0 else 'loss') if dl == 0 else \
                  'fewer_allowed_lost' if dl < 0 else 'more_allowed_lost'
        rows.append({'scenario': s, 'profile': p, 'versus': other,
                     'delta_paths': dp, 'delta_allowed_blocked': dl, 'verdict': verdict})
    return rows


def totals(records):
    out = []
    for mode in MODES:
        group = [r for r in records if r['mode'] == mode]
        out.append({'mode': mode, 'combinations': len(group),
                    **{k: sum(r[k] for r in group) for k in
                       ('paths_before', 'paths_after', 'allowed_total', 'allowed_blocked',
                        'unallowed_total', 'unallowed_blocked', 'new_connections',
                        'new_connections_blocked', 'rule_count')}})
    return out


def write_csv(path, rows):
    with path.open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def write_output(records, path, args, execution):
    path.mkdir(parents=True, exist_ok=True)
    order = {s: i for i, s in enumerate(SCENARIOS)}
    porder = {p: i for i, p in enumerate(PROFILES)}
    morder = {m: i for i, m in enumerate(MODES)}
    ordered = sorted(records, key=lambda r: (order[r['scenario']], porder[r['profile']],
                                             morder[r['mode']]))
    with (path/'summary.csv').open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=SUMMARY_FIELDS)
        w.writeheader()
        for r in ordered:
            w.writerow({k: r.get(k) for k in SUMMARY_FIELDS})
    write_csv(path/'totals.csv', totals(records))
    write_csv(path/'pairs.csv', pairs(records, 'static') + pairs(records, 'graph'))
    (path/'study.json').write_text(json.dumps({
        'generated_utc': datetime.now(timezone.utc).isoformat(),
        'execution': execution, 'seed': args.seed, 'measurements': len(records),
        'reconstruction': 'held_out_study.py rewritten 2026-12-04 from the thesis '
                          'description; the original E5 script was not preserved',
        'definitions': {
            'protocol': 'rules are built from interval 1 and the allowlist; paths and '
                        'losses are counted on interval 2',
            'path': f'directed simple path to the target over ports {sorted(RISK_PORTS)}, '
                    f'{MIN_EDGES}..{MAX_EDGES} edges, starting at any host',
            'static': 'port rules 445 and 5985 for all hosts',
            'heuristic': 'port rules 22, 445 and 5985 for all hosts',
            'graph': 'exact rules for every risky interval-1 connection on a path pair',
            'context': 'graph rules minus allowlisted connections',
            'labels': 'Flow.kind is used only to score interval 2, never by select()',
            'target_renaming': 'for targets h5 and h3 the names h6 and target are swapped',
        },
        'profiles': {p: {'target': t, 'change': d} for p, (t, d) in PROFILES.items()},
        'run_order': [f'{r["scenario"]}/{r["profile"]}/{r["mode"]}' for r in records],
        'records': ordered,
    }, indent=2, ensure_ascii=False))


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--offline', action='store_true', help='structural evaluation, no Mininet')
    p.add_argument('--confirm-isolated', action='store_true',
                   help='live run in an isolated VM (sudo, Mininet, OVS)')
    p.add_argument('--scenario', choices=['all', *SCENARIOS], default='all')
    p.add_argument('--seed', type=int, default=20261108)
    p.add_argument('--output', type=Path, default=None)
    a = p.parse_args()
    if a.offline == a.confirm_isolated:
        p.error('choose exactly one of --offline or --confirm-isolated')
    rng = random.Random(a.seed)
    scenarios = list(SCENARIOS) if a.scenario == 'all' else [a.scenario]
    combos = [(s, pr) for s in scenarios for pr in PROFILES]
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    execution = 'offline' if a.offline else 'live'
    output = a.output or ROOT/'results'/f'{stamp}_held_out_{execution}'
    records = []
    net = services = None
    if not a.offline:
        if os.geteuid() != 0:
            p.error('sudo required for Mininet and OVS')
        from lab_topo import start
        net, services = start()
    try:
        for s, pr in rng.sample(combos, len(combos)):
            item = combination(s, pr)
            for mode in rng.sample(list(MODES), len(MODES)):
                r = run_offline(item, mode) if a.offline else run_live(net, item, mode)
                records.append(r)
                print(f'{s:15} {pr:18} {item["target"]} {mode:10} paths '
                      f'{r["paths_before"]} -> {r["paths_after"]}  allowed blocked '
                      f'{r["allowed_blocked"]}/{r["allowed_total"]}  rules {r["rule_count"]}',
                      flush=True)
        write_output(records, output, a, execution)
        print()
        for t in totals(records):
            print(f'{t["mode"]:10} paths {t["paths_before"]} -> {t["paths_after"]}  '
                  f'allowed blocked {t["allowed_blocked"]}/{t["allowed_total"]}  '
                  f'rules {t["rule_count"]}')
        print('\nRESULT:', output)
    finally:
        if net is not None:
            from lab_topo import stop
            stop(net, services)


if __name__ == '__main__':
    main()
