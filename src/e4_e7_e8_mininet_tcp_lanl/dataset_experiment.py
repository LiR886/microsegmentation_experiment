#!/usr/bin/env python3
"""Offline, counterfactual graph-policy evaluation on existing CSV/GZ flow data.

No attack code, no OVS manipulation, no assumption that an observed flow is an attack.
Repeated runs resample observed directed flow *edges*, NOT independent data captures.
"""
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone
import gzip
import itertools
import bz2
import json
from pathlib import Path
import random
from statistics import mean, stdev
import sys

import networkx as nx

RISK_PORTS = {22, 445, 5985}
STATIC_PORTS = {445, 5985}
MODES = ('none','static','heuristic','graph','context')
ALIASES = {
    'src': ('src','source','sourceip','srcip','sourceaddress','idorig_h','srcaddr','srcdevice'),
    'dst': ('dst','destination','destinationip','dstip','destinationaddress','idresp_h','dstaddr','dstdevice'),
    'port': ('port','dstport','destinationport','idresp_p','destinationserviceport'),
}


def norm(x):
    return ''.join(c.lower() for c in x if c.isalnum() or c == '_').replace('_','')


def csv_open(path):
    name = str(path).lower()
    if name.endswith('.gz'):
        return gzip.open(path,'rt',encoding='utf-8-sig',errors='replace',newline='')
    if name.endswith('.bz2'):
        return bz2.open(path,'rt',encoding='utf-8-sig',errors='replace',newline='')
    return open(path,'r',encoding='utf-8-sig',errors='replace',newline='')


def header_columns(header):
    mapped = {}
    fields = {norm(h): i for i,h in enumerate(header)}
    for role, choices in ALIASES.items():
        idx = next((fields[norm(s)] for s in choices if norm(s) in fields), None)
        if idx is None:
            raise ValueError(f'Missing {role} column. Found: {header}. Use CSV with src,dst,port.')
        mapped[role] = idx
    return mapped


def read_flows(path, fmt='auto', limit=200000):
    """Return weighted distinct (src,dst,dstport) edges; no inferred labels."""
    counts=Counter()
    processed=skipped=0
    with csv_open(path) as f:
        reader=csv.reader(f)
        first=next(reader,None)
        if first is None:
            raise ValueError('Empty dataset')
        if fmt == 'lanl':
            # LANL 2015 flows.txt.gz:
            # time,duration,source computer,source port,destination computer,dest port,protocol,packets,bytes
            def unpack(row):
                if len(row)<7 or row[6].strip() not in ('6','tcp','TCP'):
                    return None
                return row[2].strip(), row[4].strip(), row[5].strip()
            all_rows=itertools.chain([first],reader)  # headerless; stream compressed
        elif fmt == 'lanl2017':
            # LANL Unified Host and Network 2017 netflow_day-XX.bz2:
            # Time,Duration,SrcDevice,DstDevice,Protocol,SrcPort,DstPort,...
            # Official samples are headerless; permit an optional header.
            def unpack(row):
                if len(row)<7 or row[4].strip() not in ('6','tcp','TCP'):
                    return None
                return row[2].strip(),row[3].strip(),row[6].strip()
            all_rows=itertools.chain([first],reader)
        else:
            if fmt not in ('auto','csv'):
                raise ValueError('format must be auto, csv, lanl or lanl2017')
            columns=header_columns(first)
            def unpack(row):
                if len(row)<=max(columns.values()): return None
                return (row[columns['src']].strip(),
                        row[columns['dst']].strip(),
                        row[columns['port']].strip())
            all_rows=reader
        for row in all_rows:
            if processed >= limit: break
            processed+=1
            parsed=unpack(row)
            if not parsed:
                skipped+=1;continue
            src,dst,port_raw=parsed
            if not src or not dst or src==dst or src=='?' or dst=='?':
                skipped+=1;continue
            try:
                port=int(float(port_raw))
            except (ValueError,TypeError):
                skipped+=1;continue
            if not 1<=port<=65535:
                skipped+=1;continue
            counts[(src,dst,port)]+=1
    return counts,{'rows_processed':processed,'rows_skipped':skipped,
                   'unique_flows':len(counts), 'dataset_header_labels_used':False}


def read_allowlist(path):
    if not path:return set()
    with csv_open(path) as f:
        reader=csv.DictReader(f)
        if reader.fieldnames is None:
            raise ValueError('Allowlist CSV missing header: src,dst,port')
        columns=header_columns(reader.fieldnames)
        out=set()
        for row in reader:
            cells=[row[h] or '' for h in reader.fieldnames]
            try:
                out.add((cells[columns['src']].strip(),cells[columns['dst']].strip(),
                         int(cells[columns['port']].strip())))
            except (ValueError,IndexError,AttributeError):
                raise ValueError(f'Invalid allowlist entry: {row}')
        return out


def choose_critical(flow_counts):
    incoming=Counter()
    for (src,dst,port),weight in flow_counts.items():
        if port in RISK_PORTS:
            incoming[dst]+=weight
    if not incoming:
        raise ValueError('No observations on risk ports 22,445,5985; '
                         'cannot build the specified risky-service graph.')
    return sorted(incoming, key=lambda v:(-incoming[v],v))[0]


def select_subgraph(all_counts, critical, max_nodes):
    """Focus on predecessors of critical; all other nodes omitted and reported."""
    risk=nx.DiGraph()
    for (a,b,p),n in all_counts.items():
        if p in RISK_PORTS:
            risk.add_edge(a,b,weight=risk.get_edge_data(a,b,{}).get('weight',0)+n)
    if critical not in risk:
        raise ValueError(f'Critical node {critical!r} not present on risky-service graph')
    distances=nx.single_source_shortest_path_length(risk.reverse(copy=False),critical,cutoff=4)
    if not any(distance>=2 for distance in distances.values()):
        print('WARNING: no 2-hop predecessors found for chosen critical node; '
              'path_before may be 0. Try --critical another known host.',file=sys.stderr)
    # Descending distance includes source nodes, but reserve intermediates by first
    # choosing direct predecessors then deeper nodes until the node budget is full.
    chosen={critical}
    for distance in range(1,5):
        nodes=[v for v,d in distances.items() if d==distance]
        nodes.sort(key=lambda v:(-risk.in_degree(v,weight='weight'),v))
        for node in nodes:
            if len(chosen)>=max_nodes:break
            chosen.add(node)
    filtered={edge:count for edge,count in all_counts.items()
              if edge[0] in chosen and edge[1] in chosen}
    return filtered, len(chosen), len(distances)


def path_edges_and_count(flows, critical, cutoff=4, max_paths=50000):
    """Directed simple paths length 2..cutoff; stop at cap and mark truncation."""
    g=nx.DiGraph()
    g.add_nodes_from((a for a,b,p in flows))
    g.add_nodes_from((b for a,b,p in flows))
    g.add_edges_from((a,b) for a,b,p in flows if p in RISK_PORTS)
    edge_in_paths=set()
    count=0
    truncated=False
    if critical not in g:
        return count,edge_in_paths,truncated
    for source in sorted(g.nodes):
        if source == critical:continue
        for path in nx.all_simple_paths(g,source,critical,cutoff=cutoff):
            if len(path)<3:continue
            count+=1
            edge_in_paths.update(zip(path,path[1:]))
            if count>=max_paths:
                truncated=True
                return count,edge_in_paths,truncated
    return count,edge_in_paths,truncated


def one_mode(flows,critical,authorized,mode,cutoff,max_paths):
    before, path_edges, trunc_before=path_edges_and_count(flows,critical,cutoff,max_paths)
    if mode=='none':blocked=set()
    elif mode=='static': blocked={e for e in flows if e[2] in STATIC_PORTS}
    elif mode=='heuristic':blocked={e for e in flows if e[2] in RISK_PORTS}
    elif mode in ('graph','context'):
        blocked={e for e in flows if e[2] in RISK_PORTS and e[:2] in path_edges}
        if mode=='context':blocked-=authorized
    else:raise ValueError(mode)
    after,_,trunc_after=path_edges_and_count(set(flows)-blocked,critical,cutoff,max_paths)
    auth_observed=set(flows)&authorized
    auth_preserved=len(auth_observed-blocked)
    reliable=not (trunc_before or trunc_after)
    return {
        'mode':mode,'paths_before':before,'paths_after':after,
        'paths_removed':before-after if reliable else None,
        'path_reduction_pct':round(100*(before-after)/before,3) if reliable and before else None,
        'blocked_flow_count':len(blocked),
        'authorized_observed':len(auth_observed),
        'authorized_blocked':len(auth_observed&blocked),
        'authorized_preservation_pct':round(100*auth_preserved/len(auth_observed),3)
                                       if auth_observed else None,
        'truncated_paths':bool(trunc_before or trunc_after),
    }


def run_experiment(all_counts,critical,authorized,repeats,keep_pct,seed,cutoff,max_paths):
    edges=sorted(all_counts)
    rows=[]
    for rep in range(1,repeats+1):
        rng=random.Random(seed+rep)
        sampled={e for e in edges if rng.random()<keep_pct/100}
        if not sampled:
            sampled={edges[rep%len(edges)]}
        for mode in MODES:
            row=one_mode(sampled,critical,authorized,mode,cutoff,max_paths)
            row.update({'repeat':rep,'critical':critical,'sampled_edge_count':len(sampled),
                        'sampled_risk_edge_count':sum(e[2] in RISK_PORTS for e in sampled)})
            rows.append(row)
    return rows


def write_results(rows,output,meta):
    output.mkdir(parents=True,exist_ok=True)
    keys=list(rows[0])
    with (output/'dataset_runs.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=keys);w.writeheader();w.writerows(rows)
    groups=defaultdict(list)
    for r in rows:groups[r['mode']].append(r)
    metrics=('paths_before','paths_after','path_reduction_pct',
             'blocked_flow_count','authorized_blocked','authorized_preservation_pct')
    aggs=[]
    for mode,records in sorted(groups.items()):
        d={'mode':mode,'n':len(records),'truncated_runs':sum(r['truncated_paths'] for r in records)}
        for m in metrics:
            vals=[r[m] for r in records if r[m] is not None and not r['truncated_paths']]
            d[m+'_mean']=round(mean(vals),3) if vals else ''
            d[m+'_sd']=round(stdev(vals),3) if len(vals)>1 else ''
        aggs.append(d)
    with (output/'dataset_aggregate.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(aggs[0]));w.writeheader();w.writerows(aggs)
    (output/'dataset_metadata.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',required=True,type=Path,help='CSV, CSV.GZ, LANL 2015 flows.txt.gz or LANL 2017 netflow_day-XX.bz2')
    p.add_argument('--format',choices=('auto','csv','lanl','lanl2017'),default='auto')
    p.add_argument('--critical',default=None,help='Existing host identifier in dataset, not h6 unless present')
    p.add_argument('--allowlist',type=Path,default=None,help='Optional CSV with src,dst,port approved independently')
    p.add_argument('--max-rows',type=int,default=200000)
    p.add_argument('--max-nodes',type=int,default=300)
    p.add_argument('--repeats',type=int,default=5)
    p.add_argument('--keep-pct',type=float,default=90.0,
                   help='Percent of distinct observed edges kept per random subsample')
    p.add_argument('--seed',type=int,default=20261103)
    p.add_argument('--max-depth',type=int,default=4)
    p.add_argument('--max-paths',type=int,default=50000)
    p.add_argument('--output',type=Path,default=None)
    a=p.parse_args(argv)
    if not a.input.is_file():p.error(f'Input dataset missing: {a.input}')
    if a.allowlist and not a.allowlist.is_file():p.error(f'Allowlist missing: {a.allowlist}')
    if a.max_nodes<6 or a.max_rows<1 or a.repeats not in range(1,11):
        p.error('Need max-nodes>=6, max-rows>=1, repeats 1..10')
    if not 0<a.keep_pct<=100 or not 2<=a.max_depth<=6 or a.max_paths<100:
        p.error('Need keep-pct in (0,100], max-depth 2..6, max-paths>=100')
    observed,read_info=read_flows(a.input,a.format,a.max_rows)
    if not observed:p.error('Dataset yielded no valid TCP/port observations')
    critical=a.critical or choose_critical(observed)
    chosen,num_nodes,nearby=select_subgraph(observed,critical,a.max_nodes)
    if not chosen:p.error('Subgraph has no edges; choose another --critical')
    approved=read_allowlist(a.allowlist)
    rows=run_experiment(chosen,critical,approved,a.repeats,a.keep_pct,a.seed,a.max_depth,a.max_paths)
    output=a.output or (Path(__file__).parent/'results'/('dataset_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')))
    meta={
      'created_at_utc':datetime.now(timezone.utc).isoformat(),
      'input_file':str(a.input.resolve()),'source_format':a.format,
      'input_parse':read_info,'selected_critical':critical,
      'nodes_in_selected_subgraph':num_nodes,'nodes_within_4_hops':nearby,
      'edge_count_selected':len(chosen), 'repeats':a.repeats,
      'keep_pct':a.keep_pct,'seed':a.seed,'max_depth':a.max_depth,
      'max_paths':a.max_paths,'explicit_authorized_edges_in_subgraph':len(approved&set(chosen)),
      'caveats':[
        'Offline policy simulation, NOT Mininet/OVS execution and NOT active attack detection.',
        'Observed connections are NOT proof of ransomware lateral movement.',
        'Node criticality is supplied by researcher or automatically selected by inbound flow frequency.',
        'Without an external allowlist, authorized-preservation and false-positive metrics are undefined.',
        'Repetitions are randomized edge subsamples of the SAME captured data, not independent data collections.',
        'Chosen subgraph contains predecessors within 4 hops and is not an unbiased entire network.',
        'Paths only use TCP destination ports 22,445,5985. Other ports and anonymized LANL ports are excluded.',
        'CIC-IDS2017 Flow Label column is ignored; this is policy-reachability analysis, not detection accuracy.',
        'LANL 2017 protocol=6 is filtered; CIC CSV protocol column is not filtered in this prototype.',
        'If paths_truncated=true, path-reduction metrics are not valid; increase max-paths or decrease max-nodes.'
      ]}
    write_results(rows,output,meta)
    print('INPUT:',a.input,'observations:',read_info['rows_processed'],
          'edges:',len(chosen),'critical:',critical)
    print('RESULTS:',output)
    for m in MODES:
        vals=[r for r in rows if r['mode']==m]
        pairs=[f"{r['paths_before']}->{r['paths_after']}" + ('*' if r['truncated_paths'] else '') for r in vals]
        print(f'{m:10s}', ', '.join(pairs))
    if any(r['truncated_paths'] for r in rows):
        print('WARNING: some path counts reached --max-paths; see dataset_metadata.json',file=sys.stderr)
    if not approved:
        print('NOTE: no independent --allowlist supplied; authorized-preservation is undefined.',file=sys.stderr)

if __name__=='__main__':main()
