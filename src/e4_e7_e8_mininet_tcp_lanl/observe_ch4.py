#!/usr/bin/env python3
"""Record traffic invoked from Caldera agents, and OVS's actual DROP counters.

This observer does NOT launch the Caldera operation or claim a Caldera link ran.
Export the Caldera operation report separately for independent evidence.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import time

from ch4_graph import risky_paths
from config import PROBES, DATA_IP
from policy import select
from telemetry import reset_monitor, read_counts, install_block, key, ofctl


def drop_counters(flows):
    dump=ofctl('dump-flows','s1')
    results={key(f.src,f.dst,f.port): {'packets':0,'bytes':0,'installed':False}
             for f in flows}
    for line in dump.splitlines():
        if not ('actions=drop' in line and 'priority=2000' in line):
            continue
        for f in flows:
            if (f'nw_src={DATA_IP[f.src]}' in line
                and f'nw_dst={DATA_IP[f.dst]}' in line
                and re.search(r'\btp_dst='+str(f.port)+r'(?:\D|$)',line)):
                p=re.search(r'\bn_packets=(\d+)',line)
                b=re.search(r'\bn_bytes=(\d+)',line)
                if p and b:
                    results[key(f.src,f.dst,f.port)]={'packets':int(p.group(1)),
                                                      'bytes':int(b.group(1)),
                                                      'installed':True}
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode', choices=['static','heuristic','graph','context'], default='context')
    p.add_argument('--observe-seconds', type=int, default=240)
    p.add_argument('--post-seconds', type=int, default=240)
    p.add_argument('--caldera-operation-note', default='',
                   help='Free-text or ID only; report export must independently confirm')
    p.add_argument('--confirm-isolated', action='store_true', required=True)
    a=p.parse_args()
    if os.geteuid()!=0: p.error('Run with sudo')
    if not (1<=a.observe_seconds<=900 and 1<=a.post_seconds<=900):
        p.error('Windows must be 1..900 seconds')
    br=subprocess.run(['ovs-vsctl','list-br'],capture_output=True,text=True,check=True)
    if 's1' not in br.stdout.splitlines():
        p.error('s1 missing. Keep interactive.py running in another terminal')
    reset_monitor(PROBES)
    print(f'PRE: {a.observe_seconds} s. Start the 3 designated Caldera T1046 '
          'operations (h1/h2/h3) and optional h4 benign control NOW.',flush=True)
    time.sleep(a.observe_seconds)
    pre=read_counts(PROBES)
    observed={key(f.src,f.dst,f.port):pre[key(f.src,f.dst,f.port)].syn>0 for f in PROBES}
    chosen,evidence=select(a.mode,PROBES,pre)
    if not chosen:
        raise RuntimeError('NO BLOCK RULES: verify Caldera jobs actually sent TCP traffic '
                           'within PRE capture; no success evidence was produced')
    for f in chosen: install_block(f)
    initial_drop=drop_counters(chosen)
    after_policy=dict(observed)
    for f in chosen: after_policy[key(f.src,f.dst,f.port)]=False
    before_paths=risky_paths(PROBES,observed)
    expected_after=risky_paths(PROBES,after_policy)
    print(f'POST: {a.post_seconds} s. Repeat SAME Caldera T1046 operations on '
          'the same agent groups now.',flush=True)
    time.sleep(a.post_seconds)
    post=read_counts(PROBES)
    final_drop=drop_counters(chosen)
    diff={k:{'packets':final_drop[k]['packets']-initial_drop[k]['packets'],
             'bytes':final_drop[k]['bytes']-initial_drop[k]['bytes']}
          for k in final_drop}
    result={
        'timestamp_utc':datetime.now(timezone.utc).isoformat(),
        'mode':a.mode,
        'operator_caldera_note_unverified':a.caldera_operation_note,
        'pre_syn_counters':{k:vars(v) for k,v in pre.items()},
        'post_syn_counters':{k:vars(v) for k,v in post.items()},
        'selected_block_rules':[key(f.src,f.dst,f.port) for f in chosen],
        'risky_paths_before':before_paths,
        'risky_paths_after_policy_predicted':expected_after,
        'ovs_drop_packets_after_start_of_post_window':diff,
        'all_selected_rules_saw_post_drop':all(v['packets']>0 for v in diff.values()),
        'path_evidence':evidence,
        'limitations':[
          'Policy path reduction is computed from selected rules, not from Caldera execution logs.',
          'OVS drops prove packets reached data-plane rules, not that an agent was responsible.',
          'Export and correlate Caldera Operations report and timestamps separately.',
          'T1046 service discovery is not successful SSH/SMB/WinRM lateral movement.',
          'Post SYN monitor counters do not measure blocked packets; use OVS drop counters.'
        ]
    }
    folder=Path(__file__).resolve().parent/'results';folder.mkdir(exist_ok=True)
    dest=folder/('chapter4_caldera_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'.json')
    dest.write_text(json.dumps(result,indent=2))
    print('RESULT:',dest)
    for k,v in diff.items(): print('OVS DROP',k,v['packets'],'packets',flush=True)
    print('Remember: Caldera operation report (JSON) is separate evidence.',flush=True)

if __name__=='__main__': main()
