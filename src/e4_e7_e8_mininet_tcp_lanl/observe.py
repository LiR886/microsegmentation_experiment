#!/usr/bin/env python3
"""Observe independent Caldera traffic, then apply one lab OpenFlow policy."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from config import PROBES, MODES
from telemetry import reset_monitor, read_counts, install_block, key, ofctl
from policy import select


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--mode',choices=MODES,default='context')
    p.add_argument('--observe-seconds',type=int,default=45)
    p.add_argument('--post-seconds',type=int,default=30)
    p.add_argument('--confirm-isolated',action='store_true',required=True)
    a=p.parse_args()
    if os.geteuid() != 0:
        p.error('Run with sudo')
    if not 1 <= a.observe_seconds <= 600 or not 1 <= a.post_seconds <= 600:
        p.error('capture windows must be 1..600 seconds')
    if 's1' not in __import__('subprocess').run(['ovs-vsctl','list-br'],
                       capture_output=True,text=True,check=True).stdout.splitlines():
        p.error('Data bridge s1 does not exist: keep interactive.py running')
    reset_monitor(PROBES)
    print(f'OBSERVING for {a.observe_seconds}s; launch SAFE lab Caldera ability now.',flush=True)
    time.sleep(a.observe_seconds)
    before=read_counts(PROBES)
    chosen,evidence=select(a.mode,PROBES,before)
    for f in chosen:
        install_block(f)
    print(f'Installed {len(chosen)} priority-drop rules. Repeat same Caldera operation now.',flush=True)
    time.sleep(a.post_seconds)
    after=read_counts(PROBES)
    result={'timestamp':datetime.now(timezone.utc).isoformat(),'mode':a.mode,
            'pre':{k:vars(v) for k,v in before.items()},
            'post':{k:vars(v) for k,v in after.items()},
            'blocked_rules':[key(f.src,f.dst,f.port) for f in chosen],
            'path_evidence':evidence,
            'caveat':'Post monitor counters undercount blocked flows because drop has higher priority.'}
    folder=Path(__file__).resolve().parent/'results'
    folder.mkdir(exist_ok=True)
    filename=folder/('caldera_live_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'.json')
    filename.write_text(json.dumps(result,indent=2))
    print('RESULT:',filename)
    print('To verify drop counters: sudo ovs-ofctl -O OpenFlow13 dump-flows s1',flush=True)

if __name__=='__main__':
    main()
