#!/usr/bin/env python3
"""Repeatable real-TCP, real-OVS policy comparison on one Ubuntu VM."""
import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time

from config import DATA_IP, MGMT_GATEWAY, MODES, PROBES
from telemetry import reset_monitor, read_counts, install_block, key, delta, ofctl
from policy import select, metrics
from lab_topo import start, stop

ROOT = Path(__file__).resolve().parent


def probe(net, f):
    h = net.get(f.src)
    # Controlled, fixed topology; no external IP/DNS targets.
    out = h.cmd('python3', str(ROOT / 'probe.py'), DATA_IP[f.dst], str(f.port))
    # Mininet Node.cmd accepts args but some versions concatenate without spaces;
    # fallback is not used, avoiding confusion with shell return codes.
    return out.strip().splitlines()[-1] == 'OPEN' if out.strip() else False


def run_mode(net, mode, repeat=1):
    reset_monitor(PROBES)
    time.sleep(.1)
    pre = {key(f.src, f.dst, f.port): probe(net, f) for f in PROBES}
    counts = read_counts(PROBES)
    selected, evidence = select(mode, PROBES, counts)
    t_policy = time.monotonic()
    for f in selected:
        install_block(f)
    policy_ms = (time.monotonic()-t_policy)*1000
    snapshot_before = read_counts(PROBES)
    post = {key(f.src, f.dst, f.port): probe(net, f) for f in PROBES}
    snapshot_after = read_counts(PROBES)
    # Packet counter verification is independent from probe classification.
    stats = metrics(PROBES, post)
    rows = []
    for f in PROBES:
        k = key(f.src, f.dst, f.port)
        d = delta(snapshot_before, snapshot_after, k)
        rows.append(dict(mode=mode, repeat=repeat, source=f.src, destination=f.dst,
                         destination_port=f.port, ground_truth=f.kind,
                         initial_tcp_open=pre[k], post_tcp_open=post[k],
                         pre_syn=counts[k].syn, pre_synack=counts[k].synack,
                         post_syn_delta=d.syn, post_synack_delta=d.synack,
                         policy_blocked=k in {key(x.src, x.dst, x.port) for x in selected},
                         description=f.note))
    return {'mode': mode, 'repeat': repeat, 'policy_ms': round(policy_ms, 3),
            'blocked_rules': [key(f.src, f.dst, f.port) for f in selected],
            'metrics': stats, 'path_evidence': evidence, 'flows': rows}


def write_results(records, folder):
    folder.mkdir(parents=True, exist_ok=True)
    with (folder/'runs.json').open('w') as out:
        json.dump(records, out, indent=2)
    with (folder/'flows.csv').open('w', newline='') as out:
        allrows = [flow for run in records for flow in run['flows']]
        writer = csv.DictWriter(out, fieldnames=allrows[0].keys())
        writer.writeheader(); writer.writerows(allrows)
    with (folder/'summary.csv').open('w', newline='') as out:
        fieldnames = ['mode','repeat','TP','FP','TN','FN','tpr','fpr','policy_ms',
                      'blocked_rules']
        writer = csv.DictWriter(out, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow({'mode':r['mode'],'repeat':r['repeat'],
                             **r['metrics'],'policy_ms':r['policy_ms'],
                             'blocked_rules':';'.join(r['blocked_rules'])})
    (folder/'ovs_s1_final.txt').write_text(ofctl('dump-flows','s1'))
    (folder/'README.txt').write_text(
        'Ground truth is a hand-labelled lab scenario, not a real-world detection dataset.\n'
        'OPEN indicates a TCP connection to a stub, not SSH/SMB/WinRM protocol success.\n'
        'Pre counters describe observed SYN and SYN-ACK; post counters can be zero\n'
        'because priority drop rules supersede the monitor rules.\n')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--mode', choices=[*MODES,'all'], default='all')
    p.add_argument('--repeats', type=int, default=1)
    p.add_argument('--confirm-isolated', action='store_true', required=True)
    args = p.parse_args()
    if os.geteuid() != 0:
        p.error('Run with sudo')
    if not 1 <= args.repeats <= 30:
        p.error('repeats must be 1..30')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    output = ROOT/'results'/f'{stamp}_mininet'
    net, services = start()
    try:
        modes = MODES if args.mode == 'all' else (args.mode,)
        records=[]
        print('Isolated data 10.77.0.0/24; management 172.31.250.0/24.')
        print('Caldera management endpoint from Mininet:', MGMT_GATEWAY + ':8888')
        for n in range(1, args.repeats+1):
            for mode in modes:
                result = run_mode(net, mode, n)
                records.append(result)
                print(f"{mode:10} TP={result['metrics']['TP']} FP={result['metrics']['FP']} "
                      f"TN={result['metrics']['TN']} FN={result['metrics']['FN']} "
                      f"blocked={len(result['blocked_rules'])}",flush=True)
        write_results(records, output)
        print('RESULTS:',output)
    finally:
        stop(net, services)

if __name__=='__main__':
    main()
