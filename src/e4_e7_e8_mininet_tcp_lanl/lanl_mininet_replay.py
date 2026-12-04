#!/usr/bin/env python3
"""Validate a LANL-derived pair policy in the *isolated* six-host Mininet OVS.

IMPORTANT: this is a lab reconstruction of anonymous host-pair connectivities,
NOT packet replay of LANL traffic. Real LANL ports are metadata only. The lab
uses safe TCP stubs, and OVS DROP counters prove enforcement on synthetic probes.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
from datetime import datetime,timezone
from dataclasses import dataclass

from config import DATA_IP, Flow
from lab_topo import start,stop
from telemetry import reset_monitor, install_block, ofctl

ROOT=Path(__file__).resolve().parent


def validate_manifest(obj):
    edges=obj['edges']
    if not edges or len(edges)>5:raise ValueError('A valid replay requires 1-5 TCP edges')
    seen=set()
    for e in edges:
        u,v,p=e['src'],e['dst'],int(e['lab_port'])
        if u not in DATA_IP or v not in DATA_IP or u==v:raise ValueError('Invalid lab host')
        if p not in {22,445,5985,8080}:raise ValueError('Invalid lab test TCP port')
        if (u,v,p) in seen:raise ValueError('Repeated test flow')
        seen.add((u,v,p))
    return edges


def tcp_probe(net,e):
    cmd=f'python3 {ROOT / "probe.py"} {DATA_IP[e["dst"]]} {e["lab_port"]} --timeout 0.65'
    response=net.get(e['src']).cmd(cmd).strip().splitlines()[-1]
    if response not in ('OPEN','BLOCKED'):
        raise RuntimeError(f'Unexpected TCP probe response: {response}')
    return response


def extract_drop_counters(s):
    import re
    rows=[]
    for line in s.splitlines():
        if 'actions=drop' in line:
            n=re.search(r'n_packets=(\d+)',line)
            rows.append(dict(packets=int(n.group(1)) if n else None,raw=line.strip()))
    return rows


def run(manifest,output):
    data=json.loads(Path(manifest).read_text(encoding='utf8'))
    edges=validate_manifest(data)
    net,services=start()
    results=[]
    try:
        flows=[Flow(e['src'],e['dst'],int(e['lab_port']),'unlabeled','LANL-derived lab TCP replay') for e in edges]
        reset_monitor(flows)
        baseline=[tcp_probe(net,e) for e in edges]
        if any(v!='OPEN' for v in baseline):
            raise RuntimeError(f'Baseline failed, no policy installed: {baseline}')
        for e,f in zip(edges,flows):
            if e['selected_for_drop']:install_block(f)
        after=[tcp_probe(net,e) for e in edges]
        for e,pre,post in zip(edges,baseline,after):
            expected='BLOCKED' if e['selected_for_drop'] else 'OPEN'
            if post!=expected:raise RuntimeError(f'OVS policy verification failed for {e}: got {post}, expected {expected}')
            results.append(dict(lanl_original=[e['lanl_src'],e['lanl_dst'],e['lanl_dst_port']],
                lab_pair=[e['src'],e['dst'],e['lab_port']],policy_drop=bool(e['selected_for_drop']),
                before=pre,after=post))
        drop_lines=extract_drop_counters(ofctl('dump-flows','s1'))
        report={'generated':datetime.now(timezone.utc).isoformat(),
                'description':'Live Mininet/OVS enforcement of a LANL-derived policy on synthetic TCP stubs',
                'not_true_lanl_packet_replay':True,
                'original_host_mapping':data['original_to_lab'],
                'evaluated_pairs':results,'drop_flow_counters':drop_lines,
                'confirmed_drop_packets':sum(int(x['packets'] or 0) for x in drop_lines)}
        Path(output).parent.mkdir(parents=True,exist_ok=True)
        Path(output).write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf8')
        print('REAL OVS RESULT:',output)
        for x in results:print('  ',x['lab_pair'],x['before'],'->',x['after'])
        print('DROP packets:',report['confirmed_drop_packets'])
        return report
    finally:
        stop(net,services)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',type=Path,required=True)
    p.add_argument('--output',type=Path,default=Path('results_lanl/ovs_replay.json'))
    p.add_argument('--confirm-isolated',action='store_true',required=True)
    a=p.parse_args()
    if os.geteuid()!=0:p.error('Run with sudo on your isolated Ubuntu Server VM')
    run(a.manifest,a.output)

if __name__=='__main__':main()
