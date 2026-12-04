#!/usr/bin/env python3
"""Five-policy paired study using actual Mininet TCP probes and OVS DROP counters.

All hosts/services are synthetic Mininet namespaces on one isolated VM.
Training edges are the pre-alert observations provided by the lab scenario.
The only 'alert' is the known source h1 (not an IDS/detection measurement).
"""
import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import re
import statistics
import sys
import time

from config import DATA_IP, MODES
from study_model import SCENARIOS, evaluate, policy
from telemetry import ofctl

BASE = Path(__file__).resolve().parent
PROBE_SCRIPT = BASE / 'probe.py'


def clear_policy():
    # ONLY data bridge s1; management bridge sm/Caldera beacons not modified.
    ofctl('del-flows', 's1')
    ofctl('add-flow', 's1', 'priority=0,actions=NORMAL')


def install_rule(rule, number):
    if rule.kind not in ('port', 'source_port', 'triple'):
        raise ValueError(rule.kind)
    fragments = [f'cookie=0x{(0xa0000000+number):x}', 'priority=2000', 'tcp']
    if rule.src:
        fragments.append('nw_src=' + DATA_IP[rule.src])
    if rule.dst:
        fragments.append('nw_dst=' + DATA_IP[rule.dst])
    fragments.extend((f'tp_dst={rule.port}', 'actions=drop'))
    ofctl('add-flow', 's1', ','.join(fragments))


def packet_drop_stats(rule_count):
    dump = ofctl('dump-flows', 's1')
    numbers = {}
    for line in dump.splitlines():
        match = re.search(r'\bcookie=0x([0-9a-f]+)', line)
        count = re.search(r'\bn_packets=(\d+)', line)
        bcount = re.search(r'\bn_bytes=(\d+)', line)
        if not (match and count and bcount):
            continue
        cookie = int(match.group(1), 16)
        if 0xa0000000 <= cookie < 0xa0000000 + rule_count:
            numbers[cookie] = (int(count.group(1)),int(bcount.group(1)))
    if len(numbers) != rule_count:
        raise RuntimeError(f'OVS missing installed DROP flows: {len(numbers)}/{rule_count}')
    return sum(p for p, b in numbers.values()), sum(b for p, b in numbers.values()), dump


def tcp_probe(net, probe):
    host = net.get(probe.src)
    ip = DATA_IP[probe.dst]
    output = host.cmd(f'python3 {PROBE_SCRIPT} {ip} {probe.port} --timeout 0.65')
    lines = [s.strip() for s in output.splitlines() if s.strip()]
    result = lines[-1] if lines else 'NO_OUTPUT'
    if result not in ('OPEN', 'BLOCKED'):
        raise RuntimeError(f'TCP probe {probe.triple}: {output!r}')
    return result


def run_one(net, case, mode, repeat):
    # Crucial: do not carry DROP rules across methods/repetitions.
    clear_policy()
    pre = {p.triple:tcp_probe(net, p) for p in case.evaluate}
    for p in case.evaluate:
        if pre[p.triple] != 'OPEN':
            raise RuntimeError(f'Baseline is not OPEN for {case.name}, {p.triple}; abort')

    rules = policy(mode, case.train, case.known_allowlist)
    t = time.perf_counter_ns()
    for i,r in enumerate(rules):
        install_rule(r, i)
    policy_ms = (time.perf_counter_ns()-t)/1e6
    # Confirm installed rules exist, including zero-counter rules.
    packet_drop_stats(len(rules))
    post = {p.triple:tcp_probe(net, p) for p in case.evaluate}
    drop_packets,drop_bytes,dump = packet_drop_stats(len(rules))
    result = evaluate(case, pre, post)
    probes = [{
        'src':p.src, 'dst':p.dst, 'port':p.port,
        'synthetic_ground_truth':p.truth,
        'training_observed':p.triple in case.train,
        'known_authorized_at_policy_time':p.triple in case.known_allowlist,
        'before':pre[p.triple], 'after':post[p.triple],
        'note':p.note
    } for p in case.evaluate]
    return {
        'case':case.name, 'mode':mode, 'repeat':repeat,
        'metrics':result, 'policy_ms':round(policy_ms,3),
        'drop_packets':drop_packets, 'drop_bytes':drop_bytes,
        'rules':[r.as_dict() for r in rules], 'rule_count':len(rules),
        'probes':probes, 'ovs_dump':dump,
    }


def save(runs, destination, metadata):
    destination.mkdir(parents=True, exist_ok=True)
    (destination/'metadata.json').write_text(json.dumps(metadata,indent=2,ensure_ascii=False)+'\n')
    (destination/'runs.json').write_text(json.dumps(runs,indent=2,ensure_ascii=False)+'\n')
    fields=['case','mode','repeat','paths_before','paths_after','path_reduction_pct',
            'authorized_total','authorized_blocked','unapproved_total','unapproved_blocked',
            'rule_count','policy_ms','drop_packets','drop_bytes']
    rows=[]
    for r in runs:
        rows.append({**{'case':r['case'],'mode':r['mode'],'repeat':r['repeat']},
                     **r['metrics'], 'rule_count':r['rule_count'],
                     'policy_ms':r['policy_ms'], 'drop_packets':r['drop_packets'],
                     'drop_bytes':r['drop_bytes']})
    with (destination/'trials.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore')
        writer.writeheader(); writer.writerows(rows)
    with (destination/'probes.csv').open('w',newline='') as f:
        flds=['case','mode','repeat','src','dst','port','synthetic_ground_truth',
              'training_observed','known_authorized_at_policy_time','before','after']
        writer=csv.DictWriter(f,fieldnames=flds,extrasaction='ignore')
        writer.writeheader()
        for r in runs:
            for p in r['probes']:
                writer.writerow({'case':r['case'],'mode':r['mode'],'repeat':r['repeat'], **p})
    summary=[]
    for case in sorted({r['case'] for r in runs}):
        for mode in MODES:
            items=[r for r in runs if r['case']==case and r['mode']==mode]
            if not items: continue
            row={'case':case,'mode':mode,'runs':len(items)}
            for k in ['paths_before','paths_after','authorized_blocked','unapproved_blocked']:
                row[k+'_mean']=round(statistics.mean(r['metrics'][k] for r in items),3)
            for k in ['rule_count','policy_ms','drop_packets']:
                row[k+'_mean']=round(statistics.mean(r[k] for r in items),3)
            row['policy_ms_min']=round(min(r['policy_ms'] for r in items),3)
            row['policy_ms_max']=round(max(r['policy_ms'] for r in items),3)
            summary.append(row)
    with (destination/'summary.csv').open('w',newline='') as f:
        flds=['case','mode','runs','paths_before_mean','paths_after_mean',
              'authorized_blocked_mean','unapproved_blocked_mean',
              'rule_count_mean','policy_ms_mean','policy_ms_min','policy_ms_max',
              'drop_packets_mean']
        writer=csv.DictWriter(f,fieldnames=flds)
        writer.writeheader(); writer.writerows(summary)
    with (destination/'ovs_last_policy.txt').open('w') as f:
        if runs: f.write(runs[-1]['ovs_dump'])
    print(f'Files written to {destination}',flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--confirm-isolated',action='store_true',help='confirm Mininet has no physical uplink')
    p.add_argument('--repeats',type=int,default=1,help='technical repeats per case and mode (1..10)')
    p.add_argument('--scenario',choices=['all',*SCENARIOS],default='all')
    p.add_argument('--mode',choices=['all',*MODES],default='all')
    p.add_argument('--seed',type=int,default=20261108)
    p.add_argument('--output',default='',help='output directory; default results/final_<UTC>')
    p.add_argument('--dry-run',action='store_true',help='print policies, without Mininet/OVS')
    args=p.parse_args()
    if not 1 <= args.repeats <= 10:
        p.error('--repeats must be between 1 and 10')
    cases = list(SCENARIOS.values()) if args.scenario=='all' else [SCENARIOS[args.scenario]]
    modes = list(MODES) if args.mode=='all' else [args.mode]
    if args.dry_run:
        for case in cases:
            print(f'[{case.name}] {case.note}')
            for mode in modes:
                print(' ',mode, '->', [r.as_dict() for r in policy(mode,case.train,case.known_allowlist)])
        return
    if os.geteuid()!=0 or not args.confirm_isolated:
        p.error('requires sudo and --confirm-isolated')
    # Load Mininet only for a live run so tests/dry-run need only networkx.
    from lab_topo import start, stop
    when=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    destination=(Path(args.output).expanduser().resolve() if args.output else BASE/'results'/('final_'+when))
    if destination.exists() and any(destination.iterdir()):
        p.error('output directory is non-empty; use a new directory')
    metadata={
        'generated_utc':datetime.now(timezone.utc).isoformat(),
        'type':'controlled six-host Mininet/OVS TCP synthetic stub study',
        'is_real_ransomware':False,'is_caldera_operation':False,
        'is_lanl_packet_replay':False,
        'oracle_alerted_source':'h1','critical_target':'h6',
        'cutoff_hops':4,
        'training': 'explicit scenario historical edges; no future evaluation access',
        'context': 'explicit synthetic known allowlist (may intentionally be incomplete)',
        'labels': 'authorized/unapproved assigned independently for evaluation, not real incident labels',
        'methods': {
            'none':'permit all observed probe triples',
            'static':'block every TCP 445 and 5985 destination regardless of pair',
            'heuristic':'block alerted h1 source on TCP 22/445/5985',
            'graph':'minimum unweighted directed host-pair cut in training risky-service graph',
            'context':'weighted directed host-pair cut, penalty 1000 on declared authorized pairs',
        },
        'scenarios':[c.name for c in cases], 'modes':modes, 'repeats':args.repeats,
        'seed':args.seed,
        'measurement':'TCP OPEN/BLOCKED and switch DROP counters; policy_ms is rule install-call duration, NOT alert-to-enforcement',
        'limitations':['All traces, permissions, and services are synthetic, not real lateral movement',
                       'No real SSH, SMB, WinRM protocol emulation',
                       'Repeated runs on one VM are not independent network environments',
                       'Short static aggregate paths are not ordered attack trajectories',
                       'Five synthetic scenarios are not representative prevalence estimates']
    }
    net,processes=start()
    runs=[]
    try:
        for rep in range(1,args.repeats+1):
            for case in cases:
                order=modes[:]
                random.Random(args.seed+rep+sum(ord(c) for c in case.name)).shuffle(order)
                for mode in order:
                    result=run_one(net,case,mode,rep)
                    runs.append(result)
                    m=result['metrics']
                    print(f'{case.name:21} {mode:10} rep={rep} '
                          f'paths={m["paths_before"]}->{m["paths_after"]} '
                          f'authorized_blocked={m["authorized_blocked"]} '
                          f'rules={result["rule_count"]} '
                          f'drop_packets={result["drop_packets"]}',flush=True)
    finally:
        # Preserve partial evidence if interrupted; do NOT claim complete study.
        metadata['completed_trials']=len(runs)
        metadata['expected_trials']=len(cases)*len(modes)*args.repeats
        metadata['complete']=len(runs)==metadata['expected_trials']
        save(runs,destination,metadata)
        try: clear_policy()
        finally: stop(net,processes)
    if not metadata['complete']:
        raise RuntimeError('partial experiment; inspect metadata.json')
    print('RESULT:',destination,flush=True)


if __name__=='__main__':
    main()
