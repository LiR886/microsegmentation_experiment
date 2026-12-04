#!/usr/bin/env python3
"""Operator-controlled *actual Caldera ability traffic* verification.

Must run in a second SSH session while interactive.py is running on the SAME
isolated Mininet/OVS VM. Never starts or modifies a Caldera Operation itself.
A real Caldera operation must be independently run in its UI and its report
archived; the counters alone cannot identify which program generated packets.
"""
import argparse
from datetime import datetime,timezone
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from config import DATA_IP, MODES
from telemetry import reset_monitor, read_counts, ofctl, key
from study_model import policy
from final_study import clear_policy, install_rule, packet_drop_stats

CALDERA_EDGES = [
    ('h1','h2',22),
    ('h2','h3',445),
    ('h3','h6',5985),
    ('h4','h2',22), # independent authorized control
]
KNOWN_ALLOWLIST = frozenset({('h4','h2',22)})

@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    port: int

EDGES=[Edge(*t) for t in CALDERA_EDGES]


def isolate_check():
    bridges = subprocess.run(['ovs-vsctl','list-br'],capture_output=True,text=True,check=True).stdout.splitlines()
    if 's1' not in bridges or 'sm' not in bridges:
        raise RuntimeError('s1 and sm must exist: first run sudo python3 interactive.py in SSH A')
    ports=subprocess.run(['ovs-vsctl','list-ports','s1'],capture_output=True,text=True,check=True).stdout.splitlines()
    extras=[p for p in ports if not re.fullmatch(r's1-eth[1-6]',p)]
    if extras:
        raise RuntimeError(f'Unexpected data bridge ports: {extras}; refusing to modify s1')


def now():
    return datetime.now(timezone.utc).isoformat()


def dump_observations():
    observed=read_counts(EDGES)
    return {k:{'syn':v.syn,'synack':v.synack} for k,v in observed.items()}


def save(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
    print('Saved:',path,flush=True)


def capture(args):
    reset_monitor(EDGES)
    print('OBSERVATION READY on s1 (OpenFlow SYN counters).',flush=True)
    print('Run matching lab T1046 abilities through Caldera UI, by h1/h2/h3/h4 groups.')
    print('They MUST send h1->h2:22, h2->h3:445, h3->h6:5985, h4->h2:22.')
    print('When the Caldera Operations finish, press Enter HERE.',flush=True)
    input()
    raw=dump_observations()
    triples=[list(t) for t in CALDERA_EDGES if raw[key(*t)]['syn']>0]
    result={
        'timestamp_utc':now(), 'type':'actual OVS observed SYN during operator-run Caldera window',
        'operator_asserted_caldera_run':False, # needs external Caldera operation export
        'caldera_operation_export_attached':False,
        'observed_training_edges':triples,
        'monitor_counters':raw,
        'authorized_training_exception':[list(x) for x in sorted(KNOWN_ALLOWLIST)],
        'training_not_labeled_as_true_attack':True,
        'note':'SYN counters alone do not authenticate Caldera origin. Save Caldera Operation report and compare timestamps.'
    }
    save(Path(args.output).expanduser().resolve(),result)
    if not triples:
        print('WARNING: no observed SYN. Caldera agents/operation/ports may be incorrect.')
    else:
        print('Observed edges:',triples,flush=True)


def validate(args):
    training_path=Path(args.training).expanduser().resolve()
    training=json.loads(training_path.read_text())
    if training.get('type')!='actual OVS observed SYN during operator-run Caldera window':
        raise RuntimeError('Training file not created by caldera_live.py capture')
    triples=[tuple(x) for x in training.get('observed_training_edges',[])]
    if not triples:
        raise RuntimeError('No observed training edges; rerun Caldera capture first')
    modes=list(MODES) if args.mode=='all' else [args.mode]
    output=Path(args.output).expanduser().resolve()
    if output.exists():
        raise RuntimeError('Output path exists, use another filename')
    results=[]
    try:
        for mode in modes:
            reset_monitor(EDGES)
            rules=policy(mode,triples,KNOWN_ALLOWLIST)
            for i,r in enumerate(rules):
                install_rule(r,i)
            packet_drop_stats(len(rules))
            print('\n'+'='*62)
            print('MODE:',mode,'RULES:',[r.as_dict() for r in rules],flush=True)
            print('NOW rerun the SAME four Caldera lab abilities against the SAME four agent groups.')
            print('Wait for each Caldera Operation to finish, then press Enter here.',flush=True)
            input()
            counters=dump_observations()
            packets,bytes_,raw_rules=packet_drop_stats(len(rules))
            observed=sum(x['syn'] for x in counters.values())
            verified=(observed + packets) > 0
            record={
                'timestamp_utc':now(),'mode':mode,
                'training_observed_edges':[list(x) for x in triples],
                'rules':[r.as_dict() for r in rules],
                'caldera_operation_export_attached':False,
                'observed_s1_syn_monitor_packets':observed,
                'ovs_drop_packets':packets,'ovs_drop_bytes':bytes_,
                'live_network_activity_observed':verified,
                'monitor_counters':counters,
                'ovs_rule_dump':raw_rules,
                'limitations':[
                    'Caldera UI operation reports are not automatically fetched/verified',
                    'OVS SYN/drop counters identify matching packets, not command provenance',
                    'This does not emulate successful SSH/SMB/WinRM or lateral movement',
                    'Counters from DROP rules and monitor counters cannot simply be added for flow counts',
                    'Manual operations have operator timing and workload variance'
                ],
            }
            results.append(record)
            save(output,{'timestamp_utc':now(),'phase':'evaluation','results':results,
                'fully_executed':len(results)==len(modes)})
            print('Observed monitor SYN:',observed,'OVS DROP packets:',packets)
            if not verified:
                print('WARNING: no matching traffic detected; DO NOT claim validation for this mode.')
    finally:
        # Preserve current written evidence; remove only our s1 policy rules.
        clear_policy()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='phase',required=True)
    cap=sub.add_parser('capture',help='record Caldera pre-alert observations')
    cap.add_argument('--output',required=True)
    ev=sub.add_parser('evaluate',help='apply five policies to repeated Caldera operations')
    ev.add_argument('--training',required=True)
    ev.add_argument('--output',required=True)
    ev.add_argument('--mode',choices=['all',*MODES],default='all')
    for sp in (cap,ev):
        sp.add_argument('--confirm-isolated',action='store_true')
    args=p.parse_args()
    if os.geteuid()!=0 or not args.confirm_isolated:
        p.error('use sudo and --confirm-isolated')
    isolate_check()
    if args.phase=='capture': capture(args)
    else: validate(args)

if __name__=='__main__':main()
