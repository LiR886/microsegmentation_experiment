#!/usr/bin/env python3
"""LANL 2015: offline causal temporal counterfactual network microsegmentation.

Only uses past netflows for policy; redteam used for alert and delayed event audits.
Redteam events are AUTHENTICATION incidents, not packet flow labels. No proof
of blocking auth events or attack prevention is claimed from this offline study.
"""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict, deque
import csv
import gzip
import json
from pathlib import Path
from statistics import mean
import networkx as nx

MODES = ('none', 'static', 'heuristic', 'graph', 'context')
STATIC_PORTS = {'22', '445', '3389', '5985'}


def stream_file(path):
    path = Path(path)
    op = gzip.open if path.suffix == '.gz' else open
    with op(path, 'rt', encoding='utf8', errors='replace', newline='') as f:
        yield from csv.reader(f)


def read_redteam(path):
    result = []
    for row in stream_file(path):
        if len(row) != 4:
            raise ValueError(f'Malformed redteam row: {row}')
        t, user, src, dst = (x.strip() for x in row)
        result.append((int(t), user, src, dst))
    if not result:
        raise ValueError('Empty LANL redteam file')
    return sorted(result)


def read_flows(path, lo, hi, max_rows=2000000):
    """Bound memory: only a declared finite time range; fail if over budget.
    LANL 2015 flow records have nine columns and no header.
    """
    result=[]
    invalid=0
    for row in stream_file(path):
        if len(row) != 9:
            invalid+=1
            continue
        try: t=int(row[0])
        except ValueError:
            invalid+=1
            continue
        if t < lo: continue
        if t >= hi: break  # LANL is timestamp-ordered; stop after study horizon.
        duration, src, sport, dst, dport, protocol, packets, byts = row[1:]
        if src == '?' or dst == '?' or src == dst or not src.startswith('C') or not dst.startswith('C'):
            continue
        if protocol != '6': continue  # TCP only
        result.append((t,src,dst,dport))
        if len(result)>max_rows:
            raise RuntimeError(f'Memory guard: more than {max_rows:,} TCP records in study window. Reduce --hours or increase --max-rows.')
    return result,invalid


def edge_counts(rows):
    return Counter((src,dst) for _,src,dst,_ in rows)


def graph_from_counts(counts, prior=None, context=False):
    g=nx.DiGraph()
    prior = prior or Counter()
    for (u,v), n in counts.items():
        # Earlier observed traffic is a *proxy* for disruption cost, not approved traffic.
        capacity=1.0 + (min(prior[(u,v)],1000)*0.2 if context else 0.0)
        g.add_edge(u,v, capacity=capacity, count=n)
    return g


def choose_critical(prealert_rows, source, n=3):
    indeg=Counter()
    for _,u,v,_ in prealert_rows:
        if v != source: indeg[v]+=1
    if not indeg: raise ValueError('No pre-alert flows to select critical targets')
    g=nx.DiGraph()
    g.add_edges_from((u,v) for _,u,v,_ in prealert_rows)
    if source in g:
        reachable=set(nx.single_source_shortest_path_length(g,source,cutoff=3)) - {source}
        candidates=[v for v,_ in indeg.most_common() if v in reachable]
        if candidates:return candidates[:n]
    # No historical path from alerted source: pick general high-in-degree targets
    # and report this fallback; do not imply those targets are real crown jewels.
    return [v for v,_ in indeg.most_common(n)]


def graph_cut(train, historical, source, targets, context=False):
    """Cut only on observed pair graph learned from the preceding time window."""
    g=graph_from_counts(edge_counts(train), edge_counts(historical), context)
    if source not in g:return set()
    sink='__CRITICAL_SINK__'
    g.add_node(sink)
    for c in targets:
        if c in g and c!=source:
            g.add_edge(c,sink,capacity=1e12)
    if not nx.has_path(g,source,sink):return set()
    _, (left,right)=nx.minimum_cut(g,source,sink,capacity='capacity')
    return {(u,v) for u in left for v in right if u!=sink and v!=sink and g.has_edge(u,v)}


def policy(mode, train, prealert, source, targets):
    if mode in ('graph','context'):
        return {'pairs':graph_cut(train,prealert,source,targets,context=(mode=='context')),
                'ports':set(),'source':None}
    if mode=='heuristic':
        return {'pairs':set(),'ports':None,'source':source}  # isolate all egress from alerted source
    if mode=='static':
        return {'pairs':set(),'ports':STATIC_PORTS,'source':None}
    return {'pairs':set(),'ports':set(),'source':None}


def is_blocked(p,src,dst,port):
    if (src,dst) in p['pairs']:return True
    if p['source']==src:return True
    return p['ports'] is not None and port in p['ports']


def paths_to_targets(rows,source,targets,cutoff=3,cap=10000):
    """Count simple directed paths of length <=cutoff, bounded for safety.
    A 'path' is consecutive observed *connections*, not routed packet forwarding.
    """
    g=nx.DiGraph()
    g.add_edges_from((u,v) for _,u,v,_ in rows)
    if source not in g:return 0,False,[]
    total=0; sample=[]
    for target in targets:
        if target==source or target not in g:continue
        for path in nx.all_simple_paths(g,source,target,cutoff=cutoff):
            total+=1
            if len(sample)<10: sample.append(path)
            if total>=cap:return total,True,sample
    return total,False,sample


def evaluate(rows, p, source, targets, redteam_future, cutoff):
    remain=[r for r in rows if not is_blocked(p,r[1],r[2],r[3])]
    before,capped_before,pre_paths=paths_to_targets(rows,source,targets,cutoff)
    after,capped_after,post_paths=paths_to_targets(remain,source,targets,cutoff)
    if after>before:raise RuntimeError('Paths increased unexpectedly')
    blocked_rows=len(rows)-len(remain)
    # Redteam logs are auth events: pair-level rule coverage is only a proxy.
    # Port-only policy cannot be evaluated on authentication events without port mapping.
    paired_covered=sum((u,v) in p['pairs'] or p['source']==u for _,_,u,v in redteam_future)
    return dict(paths_before=before,paths_after=after,
                paths_capped=bool(capped_before or capped_after),
                path_reduction_pct=round(100*(before-after)/before,2) if before and not (capped_before or capped_after) else None,
                evaluated_tcp_flows=len(rows),blocked_tcp_flows=blocked_rows,
                collateral_unlabeled_flow_pct=round(100*blocked_rows/len(rows),2) if rows else None,
                known_redteam_auth_events=len(redteam_future),
                redteam_exact_pair_rules=paired_covered,
                paths_pre_sample=pre_paths,paths_post_sample=post_paths)


def create_manifest(rows,pol,source,targets,output):
    """Real observed *host sequence* -> six-host simulated TCP service replay.
    Crucially original LANL ports are preserved as metadata, test_port is synthetic.
    """
    count, capped, samples=paths_to_targets(rows,source,targets,cutoff=4)
    if not samples:return False
    selected=None
    for path in samples:
        if len(path)<=6 and any((a,b) in pol['pairs'] for a,b in zip(path,path[1:])):
            selected=path;break
    if selected is None:
        selected=next((x for x in samples if len(x)<=6),None)
    if selected is None:return False
    if len(selected)==2: names=['h1','h6']
    else: names=['h1']+[f'h{i}' for i in range(2,len(selected))]+['h6']
    mapping=dict(zip(selected,names)); edges=[]
    # one LANL flow tuple per original pair (earliest within evaluation)
    first={}
    for t,u,v,p in rows:
        if (u,v) not in first:first[(u,v)]=(t,p)
    test_ports=[22,445,5985,8080]
    for i,(u,v) in enumerate(zip(selected,selected[1:])):
        timestamp,origport=first[(u,v)]
        edges.append(dict(src=mapping[u],dst=mapping[v],lab_port=test_ports[i%4],
                          lanl_src=u,lanl_dst=v,lanl_dst_port=origport,
                          observed_time=timestamp,
                          selected_for_drop=(u,v) in pol['pairs']))
    obj={'description':'Observed LANL host-pair path reenacted with synthetic TCP test services, NOT actual LANL traffic',
         'source_dataset':'LANL 2015 flows.txt.gz','path_count_in_window':count,
         'original_to_lab':mapping,'edges':edges,'policy_origin':'Earlier training window, not future evaluation'}
    output.write_text(json.dumps(obj,indent=2,ensure_ascii=False),encoding='utf8')
    return True


def experiment(args):
    events=read_redteam(args.redteam)
    first=events[0];alert=first[0]; source=first[2]
    lo=alert-args.lookback*60;hi=alert+args.hours*3600
    flows,invalid=read_flows(args.flows,lo,hi,args.max_rows)
    baseline=[r for r in flows if r[0]<alert]
    critical=choose_critical(baseline,source,args.targets)
    out=Path(args.output);out.mkdir(parents=True,exist_ok=True)
    records=[]; policies=[];manifest_created=False
    end=hi
    for k,start in enumerate(range(alert,end,args.window*60),1):
        stop=min(start+args.window*60,end)
        train=[r for r in flows if start-args.lookback*60<=r[0]<start]
        test=[r for r in flows if start<=r[0]<stop]
        red_future=[e for e in events if start<=e[0]<stop and e[0]>alert]  # first known event is the trigger, NOT a prevented event
        for mode in MODES:
            p=policy(mode,train,baseline,source,critical)
            m=evaluate(test,p,source,critical,red_future,args.max_hops)
            rows=dict(window=k,start=start,end=stop,mode=mode,
                      prior_tcp_flows=len(train),policy_rules=(1 if mode=='heuristic' else len(p['ports']) if mode=='static' else len(p['pairs'])),
                      pair_rules=';'.join(f'{u}->{v}' for u,v in sorted(p['pairs'])),
                      **{x:v for x,v in m.items() if not x.endswith('_sample')})
            records.append(rows)
            policies.append(dict(window=k,mode=mode,pairs=sorted([list(e) for e in p['pairs']]),
                                 paths_pre_sample=m['paths_pre_sample'],paths_post_sample=m['paths_post_sample']))
            if (mode=='graph' and not manifest_created and m['paths_before']>0 and p['pairs']):
                manifest_created=create_manifest(test,p,source,critical,out/'mininet_replay_manifest.json')
        print(f'Window {k}: {len(test):,} TCP flows, {len(red_future)} labeled redteam auth events',flush=True)
    with (out/'windows.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(records[0]));writer.writeheader();writer.writerows(records)
    (out/'policies.json').write_text(json.dumps(policies,indent=2),encoding='utf8')
    report={'dataset':'LANL Comprehensive Multi-Source Cyber-Security Events (2015)',
            'method':'time-sequential retrospective policy replay; no online prevention measured',
            'anchor_redteam_event':dict(time=alert,user=first[1],source=source,destination=first[3]),
            'critical_targets_prealert_by_incoming_flow_count':critical,
            'time_range':[lo,hi],'tcp_flows_scanned_in_range':len(flows),
            'invalid_records_seen':invalid,'redteam_events_in_eval_range':sum(alert<e[0]<hi for e in events),
            'windows':len(records)//len(MODES),
            'replay_manifest_created':manifest_created,
            'limitations':['Ground truth labels refer to authentication events, not all netflows.',
              'Ground truth is used to choose alert time and alerted source; this is a post-alert containment study, not detection.',
              'The initial known redteam event is the alert and is excluded from future-event evaluation.',
              'Critical targets are a pre-alert centrality proxy, not confirmed business-critical servers.',
              'Only observed TCP flow edges are analyzed. LANL flow collection is incomplete for full network reachability.',
              'Control-flow paths do not prove host compromise or lateral movement.',
              'Flow blocking is counterfactual until OVS lab replay is executed.',
              'Known port values may be anonymized; static port ACL coverage is dataset-dependent.',
              'Window path counts are capped at 10000 if graph is too dense.']}
    (out/'metadata.json').write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf8')
    summaries=[]
    for mode in MODES:
        sub=[r for r in records if r['mode']==mode]
        pre=sum(r['paths_before'] for r in sub);post=sum(r['paths_after'] for r in sub)
        n=sum(r['evaluated_tcp_flows'] for r in sub);blocked=sum(r['blocked_tcp_flows'] for r in sub)
        censored=sum(r['paths_capped'] for r in sub)
        summaries.append(dict(mode=mode,windows=len(sub),total_paths_before=pre,total_paths_after=post,
            path_reduction_pct=round(100*(pre-post)/pre,2) if pre and censored==0 else None,
            path_windows_censored=censored,blocked_tcp_flows=blocked,total_tcp_flows=n,
            blocked_flow_pct=round(100*blocked/n,2) if n else None,
            redteam_auth_events_in_windows=sum(r['known_redteam_auth_events'] for r in sub),
            events_with_exact_pair_rule=sum(r['redteam_exact_pair_rules'] for r in sub)))
    with (out/'summary.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(summaries[0]));writer.writeheader();writer.writerows(summaries)
    print('\nREPORT:',out/'summary.csv')
    print('Critical candidates (chosen using prealert only):',critical)
    print('Replay manifest:',out/'mininet_replay_manifest.json' if manifest_created else 'not produced: no qualifying observed path overlapping graph rules')
    return report,summaries


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--flows',required=True,type=Path,help='LANL flows.txt.gz (1.1GB)')
    p.add_argument('--redteam',required=True,type=Path,help='LANL redteam.txt.gz or .txt')
    p.add_argument('--output',type=Path,default=Path('results_lanl'))
    p.add_argument('--lookback',type=int,default=60,help='Minutes before each policy decision')
    p.add_argument('--window',type=int,default=30,help='Evaluation window in minutes')
    p.add_argument('--hours',type=int,default=6,help='Hours after first known redteam alert')
    p.add_argument('--targets',type=int,default=3,help='Pre-alert selected critical nodes')
    p.add_argument('--max-rows',type=int,default=1500000)
    p.add_argument('--max-hops',type=int,default=3)
    args=p.parse_args()
    if args.lookback<1 or args.window<1 or args.hours<1 or args.targets<1: p.error('Positive parameters required')
    experiment(args)

if __name__=='__main__':main()
