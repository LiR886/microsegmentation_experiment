#!/usr/bin/env python3
"""Chapter 4: comparative *real Mininet TCP+OVS* runs on 5 logical graphs.

Run exclusively in the isolated Ubuntu VM, NOT alongside interactive.py.
Each mode begins with a cleared s1 flow table. No actual ransomware executes.
"""
import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
from statistics import mean, stdev
import time

from config import DATA_IP, MODES
from ch4_scenarios import SCENARIOS
from ch4_graph import graph_metrics
from lab_topo import start, stop
from policy import select, metrics
from telemetry import reset_monitor, read_counts, install_block, key, ofctl

ROOT = Path(__file__).resolve().parent
SUMMARY_FIELDS = ('scenario', 'repeat', 'mode', 'paths_before', 'paths_after',
                  'paths_removed', 'path_reduction_pct', 'TP', 'FP', 'TN', 'FN',
                  'tpr', 'fpr', 'legitimate_preservation_pct', 'blocked_rule_count',
                  'policy_ms')


def probe(net, flow):
    out = net.get(flow.src).cmd(
        f'python3 {ROOT / "probe.py"} {DATA_IP[flow.dst]} {flow.port} --timeout 0.65')
    response = out.strip().splitlines()[-1] if out.strip() else ''
    if response not in ('OPEN', 'BLOCKED', 'UNEXPECTED'):
        raise RuntimeError(f'Bad probe result for {flow}: {out!r}')
    if response == 'UNEXPECTED':
        raise RuntimeError(f'TCP marker invalid for {flow}: {out!r}')
    return response == 'OPEN'


def run_one(net, scenario, flows, mode, repeat):
    reset_monitor(flows)
    pre = {key(f.src, f.dst, f.port): probe(net, f) for f in flows}
    bad = [k for k, opened in pre.items() if not opened]
    if bad:
        raise RuntimeError(f'Pre-policy baseline TCP FAILED for {scenario}/{mode}: {bad}')
    telemetry = read_counts(flows)
    no_syn = [key(f.src, f.dst, f.port) for f in flows
              if telemetry[key(f.src, f.dst, f.port)].syn == 0]
    if no_syn:
        raise RuntimeError('Monitoring failed to observe SYN on: ' + ', '.join(no_syn))
    selected, evidence = select(mode, flows, telemetry)
    t0 = time.monotonic()
    for f in selected:
        install_block(f)
    policy_ms = round((time.monotonic() - t0)*1000, 3)
    post = {key(f.src, f.dst, f.port): probe(net, f) for f in flows}
    count = metrics(flows, post)
    paths = graph_metrics(flows, pre, post)
    blocked = [key(f.src, f.dst, f.port) for f in selected]
    expected_blocked = set(blocked)
    observed_blocked = {k for k, opened in post.items() if not opened}
    if expected_blocked != observed_blocked:
        raise RuntimeError(f'Unexpected dataplane outcome: rules={expected_blocked} '
                           f'observed={observed_blocked}')
    dump = ofctl('dump-flows', 's1')
    return {
        'scenario': scenario, 'repeat': repeat, 'mode': mode,
        **{k: v for k, v in paths.items() if not k.startswith('paths_pre') and
           not k.startswith('paths_post')},
        'TP': count['TP'], 'FP': count['FP'], 'TN': count['TN'], 'FN': count['FN'],
        'tpr': count['tpr'], 'fpr': count['fpr'],
        'legitimate_preservation_pct': round(100*count['TN']/(count['TN']+count['FP']), 3)
                                          if count['TN']+count['FP'] else None,
        'blocked_rule_count': len(blocked), 'policy_ms': policy_ms,
        'blocked_rules': blocked,
        'paths_pre': paths['paths_pre'], 'paths_post': paths['paths_post'],
        'path_evidence': evidence,
        'observed_syn': {k: vars(v) for k, v in telemetry.items()},
        'flow_results': [{
            'source': f.src, 'destination': f.dst, 'port': f.port,
            'ground_truth': f.kind, 'description': f.note,
            'pre_tcp_open': pre[key(f.src,f.dst,f.port)],
            'post_tcp_open': post[key(f.src,f.dst,f.port)],
        } for f in flows],
        'ovs_drop_rules': [line.strip() for line in dump.splitlines()
                           if 'actions=drop' in line],
    }


def summarize(records):
    from collections import defaultdict
    groups = defaultdict(list)
    for r in records:
        groups[(r['scenario'], r['mode'])].append(r)
        groups[('ALL_SCENARIOS', r['mode'])].append(r)
    output=[]
    for (scenario,mode), group in sorted(groups.items()):
        item={'scenario': scenario, 'mode': mode, 'n': len(group)}
        for metric in ('paths_before','paths_after','paths_removed','path_reduction_pct',
                       'tpr','fpr','legitimate_preservation_pct', 'blocked_rule_count', 'policy_ms'):
            values=[float(r[metric]) for r in group if r[metric] is not None]
            item[f'{metric}_mean'] = round(mean(values), 4) if values else ''
            item[f'{metric}_sd'] = round(stdev(values), 4) if len(values)>1 else ''
        output.append(item)
    return output


def write_output(records, path):
    path.mkdir(parents=True, exist_ok=True)
    (path/'runs.json').write_text(json.dumps(records, indent=2, ensure_ascii=False))
    with (path/'summary.csv').open('w', newline='') as f:
        writer=csv.DictWriter(f, fieldnames=SUMMARY_FIELDS)
        writer.writeheader()
        for r in records:
            writer.writerow({k:r.get(k) for k in SUMMARY_FIELDS})
    stats=summarize(records)
    with (path/'aggregate.csv').open('w', newline='') as f:
        writer=csv.DictWriter(f, fieldnames=list(stats[0]))
        writer.writeheader(); writer.writerows(stats)
    (path/'experiment_metadata.json').write_text(json.dumps({
        'generated_utc':datetime.now(timezone.utc).isoformat(),
        'number_runs':len(records),
        'definitions':{
            'path':'Direct simple path in observed TCP open-connection graph, only ports '
                   '22/445/5985, ending at h6, at least 2 edges; count starts at any vertex.',
            'path_count':'No benign 8080 TCP edges included in path_count.',
            'time':'policy_ms is only rule installation time, not detection latency.',
            'labels':'Attack/benign labels are synthetic and used only to evaluate post-state.',
            'environment':'Actual results require Ubuntu VM with Mininet and Open vSwitch.',
        }, 'scenarios':list(SCENARIOS)}, indent=2))
    return stats


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repeats', type=int, default=5)
    p.add_argument('--scenario', choices=['all', *SCENARIOS], default='all')
    p.add_argument('--mode', choices=['all', *MODES], default='all')
    p.add_argument('--seed', type=int, default=20261102)
    p.add_argument('--confirm-isolated', action='store_true', required=True)
    a=p.parse_args()
    if os.geteuid()!=0: p.error('sudo required for Mininet and OVS')
    if not 1<=a.repeats<=10: p.error('--repeats must be from 1 to 10')
    rng=random.Random(a.seed)
    scenarios=list(SCENARIOS) if a.scenario=='all' else [a.scenario]
    modes=list(MODES) if a.mode=='all' else [a.mode]
    net,services=start()
    records=[]
    output=ROOT/'results'/f'{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}_chapter4'
    try:
        for repeat in range(1,a.repeats+1):
            for scenario in rng.sample(scenarios,len(scenarios)):
                flows=SCENARIOS[scenario]
                for mode in rng.sample(modes,len(modes)):
                    result=run_one(net,scenario,flows,mode,repeat)
                    records.append(result)
                    print(f'{repeat}/{a.repeats} {scenario:16} {mode:10} '
                          f'paths {result["paths_before"]} -> {result["paths_after"]} '
                          f'FP={result["FP"]} rules={result["blocked_rule_count"]}',flush=True)
        write_output(records,output)
        print('\nRESULT:',output)
    finally:
        stop(net,services)

if __name__=='__main__': main()
