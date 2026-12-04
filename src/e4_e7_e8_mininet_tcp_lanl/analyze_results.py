#!/usr/bin/env python3
"""Descriptive summaries across repetitions; no inferential claims."""
import argparse
import csv
from collections import defaultdict
from pathlib import Path
from statistics import mean, stdev
import json


def summary(rows):
    grouped=defaultdict(list)
    for row in rows:
        grouped[row['mode']].append(row)
    result={}
    for mode, recs in grouped.items():
        data={}
        for key in ('TP','FP','TN','FN','tpr','fpr','policy_ms'):
            vals=[float(r[key]) for r in recs if r.get(key) not in ('',None)]
            data[key]={'mean':mean(vals),'stdev':stdev(vals) if len(vals)>1 else None,
                       'n':len(vals)} if vals else None
        result[mode]=data
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('summary_csv',type=Path)
    a=p.parse_args()
    with a.summary_csv.open(newline='') as f:
        rows=list(csv.DictReader(f))
    out=summary(rows)
    dest=a.summary_csv.parent/'aggregate.json'
    dest.write_text(json.dumps(out,indent=2))
    for mode,d in out.items():
        print(mode, 'N=',d['TP']['n'], 'mean TP=',round(d['TP']['mean'],3),
              'mean FPR=',round(d['fpr']['mean'],3))
    print('Saved:',dest)
