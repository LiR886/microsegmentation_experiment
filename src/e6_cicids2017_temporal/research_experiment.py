#!/usr/bin/env python3
"""Offline temporal counterfactual containment of a *known* compromised host.

Dataset: CIC-IDS2017 GeneratedLabelledFlows/Thursday...Infilteration CSV.
No attack classification, no actual enforcement, no lateral-movement ground truth.
A host-to-host directed path means consecutive observed service connections,
not that a packet can be routed across the hosts or that compromise happened.
"""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import timedelta
import hashlib, json
from pathlib import Path
import ipaddress
import statistics
import pandas as pd
import networkx as nx

SOURCE = '192.168.10.8'
PRIMARY = '192.168.10.50'
SUBNET = ipaddress.ip_network('192.168.10.0/24')
# Ports selected a priori as potential remote-access / lateral-movement services.
RISK_PORTS = frozenset({21,22,135,139,445,3389,5985})
# Fixed generic ACL baseline; independent of this day's labels.
STATIC_PORTS = frozenset({445,3389,5985})
MODES = ('none', 'static', 'heuristic', 'graph', 'context', 'graph_oracle', 'context_oracle')


def read_dataset(path):
    path=Path(path)
    fields={' Source IP',' Destination IP',' Destination Port',' Protocol',' Timestamp',' Label'}
    df=pd.read_csv(path, usecols=lambda c:c in fields, low_memory=False)
    df.columns=df.columns.str.strip()
    required={'Source IP','Destination IP','Destination Port','Protocol','Timestamp','Label'}
    assert set(df.columns)==required, f'Wrong columns {set(df.columns)}'
    # Original field is missing AM/PM; its 02:19 time corresponds to 14:19 in dataset description.
    df['time']=pd.to_datetime(df['Timestamp'],format='%d/%m/%Y %H:%M',errors='coerce')
    if df.time.isna().any():
        raise ValueError('Some timestamps do not match DD/MM/YYYY h:mm format')
    return df


def is_internal(x):
    try:
        ip=ipaddress.ip_address(x)
        return ip in SUBNET and ip != SUBNET.network_address and ip != SUBNET.broadcast_address
    except ValueError: return False


def prepare(df):
    if not df.Label.ne('BENIGN').any():
        raise ValueError('No infiltration label; trigger time cannot be established')
    alert=df.loc[df.Label.ne('BENIGN'),'time'].min()
    original_rows=len(df)
    # Private/internal service traffic; evaluate only TCP and the declared risk-port set.
    s=df[(df.Protocol.eq(6))&(df['Destination Port'].isin(RISK_PORTS))].copy()
    s=s[s['Source IP'].map(is_internal) & s['Destination IP'].map(is_internal)]
    s=s[s['Source IP'].ne(s['Destination IP'])]
    s.rename(columns={'Source IP':'src','Destination IP':'dst','Destination Port':'port','Label':'label'},inplace=True)
    s=s[['src','dst','port','time','label']]
    s['pair']=list(zip(s.src,s.dst))
    return s,alert,original_rows


def pair_counts(d):
    return Counter(d['pair'])


def make_graph(counts, weighted=False, historical=None, strength=1):
    g=nx.DiGraph()
    historical=historical or Counter()
    for (u,v),count in sorted(counts.items()):
        # For a context-aware min-cut, prefer cutting edges with less *previously
        # observed pre-alert benign traffic*; pre-alert label is only a proxy for
        # business authorization, and no attack labels after alert are used.
        capacity=1.0 if not weighted else 1.0 + strength * historical.get((u,v),0)
        g.add_edge(u,v,capacity=capacity,observed=int(count))
    return g


def source_target_paths(pairs, source, target, cutoff=4):
    g=make_graph(Counter({edge:1 for edge in pairs}))
    if source not in g or target not in g or not nx.has_path(g,source,target):
        return 0,[]
    paths=list(nx.all_simple_paths(g,source,target,cutoff=cutoff))
    return len(paths),paths


def min_cut_rules(training_counts,baseline_counts,source,target,context=False):
    g=make_graph(training_counts,weighted=context,historical=baseline_counts,strength=1)
    if source not in g or target not in g or not nx.has_path(g,source,target):
        return set()
    _,(left,right)=nx.minimum_cut(g,source,target,capacity='capacity')
    return {(a,b) for a in left for b in right if g.has_edge(a,b)}


def choose_policy(mode,training_counts,baseline_counts,source,target):
    if mode=='none':return {'mode':mode,'pairs':set(),'ports':set(),'source':None}
    if mode=='static':return {'mode':mode,'pairs':set(),'ports':set(STATIC_PORTS),'source':None}
    if mode=='heuristic':
        return {'mode':mode,'pairs':set(),'ports':set(RISK_PORTS),'source':source}
    if mode in ('graph','graph_oracle'):
        pairs=min_cut_rules(training_counts,baseline_counts,source,target,context=False)
        return {'mode':mode,'pairs':pairs,'ports':set(),'source':None}
    if mode in ('context','context_oracle'):
        pairs=min_cut_rules(training_counts,baseline_counts,source,target,context=True)
        return {'mode':mode,'pairs':pairs,'ports':set(),'source':None}
    raise ValueError(mode)


def blocked(policy,src,dst,port):
    if (src,dst) in policy['pairs']:return True
    if port in policy['ports'] and (policy['source'] is None or src==policy['source']):return True
    return False


def evaluate(policy,eval_df,source,target,cutoff=4,baseline_triplets=None):
    prior_pairs=set(eval_df['pair'])
    pre, _=source_target_paths(prior_pairs,source,target,cutoff)
    if eval_df.empty:
        return {'paths_before':pre,'paths_after':0,'path_reduction_pct':None,'reachable_before':False,'reachable_after':False,'flows':0,'benign_labeled_flows':0,'benign_labeled_blocked':0,'benign_labeled_blocked_pct':None,'blocked_records':0,'other_host_flows':0,'other_host_blocked':0,'historical_service_flows':0,'historical_service_blocked':0}
    mask=pd.Series([blocked(policy,a,b,int(p)) for a,b,p in zip(eval_df.src,eval_df.dst,eval_df.port)],index=eval_df.index)
    remain_pairs=set(eval_df.loc[~mask,'pair'])
    post,_=source_target_paths(remain_pairs,source,target,cutoff)
    ben=eval_df.label.eq('BENIGN')
    nben=int(ben.sum()); lost=int((ben&mask).sum())
    other=ben & eval_df.src.ne(source)
    baseline_triplets=baseline_triplets or set()
    old_services=pd.Series([tuple(x) in baseline_triplets for x in zip(eval_df.src,eval_df.dst,eval_df.port)],index=eval_df.index) & ben
    return {
      'paths_before':int(pre),'paths_after':int(post),
      'path_reduction_pct':round(100*(pre-post)/pre,2) if pre else None,
      'reachable_before':bool(pre),'reachable_after':bool(post),
      'flows':int(len(eval_df)),
      'benign_labeled_flows':nben,'benign_labeled_blocked':lost,
      'benign_labeled_blocked_pct':round(100*lost/nben,2) if nben else None,
      'blocked_records':int(mask.sum()),
      'other_host_flows':int(other.sum()),'other_host_blocked':int((other&mask).sum()),
      'historical_service_flows':int(old_services.sum()),
      'historical_service_blocked':int((old_services&mask).sum()),
    }


def run_windows(service,alert,source=SOURCE,target=PRIMARY,window=15,cutoff=4):
    # Split pre-alert data from post-alert; never train a policy on its evaluation window.
    baseline=service[service.time < alert]
    # Benign *prior* traffic can be an imperfect surrogate for authorization.
    base_counts=pair_counts(baseline[baseline.label.eq('BENIGN')])
    baseline_triplets=set(zip(baseline.src,baseline.dst,baseline.port))
    end=service.time.max()
    rows=[]; selected={}
    n=int((end-alert).total_seconds()//(window*60))
    for step in range(n):
        lo=alert+pd.Timedelta(minutes=window*step)
        hi=lo+pd.Timedelta(minutes=window)
        prevlo=lo-pd.Timedelta(minutes=window)
        prev=service[(service.time >= prevlo)&(service.time <lo)]
        test=service[(service.time >= lo)&(service.time <hi)]
        counts_prev=pair_counts(prev)
        counts_eval=pair_counts(test)
        for mode in MODES:
            # Oracle intentionally peeks at evaluation window; label as non-deployable upper bound.
            training_counts=counts_eval if mode.endswith('_oracle') else counts_prev
            policy=choose_policy(mode,training_counts,base_counts,source,target)
            metrics=evaluate(policy,test,source,target,cutoff,baseline_triplets)
            policy_rules=len(policy['pairs']) if policy['pairs'] else len(policy['ports'])
            row={'window_minutes':window,'window_index':step+1,'window_start_csv':lo.strftime('%H:%M'),
                 'window_end_csv':hi.strftime('%H:%M'),'mode':mode,
                 'training_edges':len(training_counts),'observed_edges':len(counts_eval),
                 'policy_rules':policy_rules,'rule_pairs':';'.join(sorted(f'{a}->{b}' for a,b in policy['pairs'])),
                 **metrics}
            rows.append(row)
            selected[(window,step,mode)]=policy
    return pd.DataFrame(rows),selected


def summarize(result):
    out=[]
    for mode,x in result.groupby('mode',sort=False):
        before=int(x.paths_before.sum());after=int(x.paths_after.sum());
        b=int(x.benign_labeled_flows.sum()); lost=int(x.benign_labeled_blocked.sum());
        other_n=int(x.other_host_flows.sum());other_lost=int(x.other_host_blocked.sum());
        old_n=int(x.historical_service_flows.sum());old_lost=int(x.historical_service_blocked.sum());
        out.append({'mode':mode,'windows':len(x),'paths_before_total':before,'paths_after_total':after,
                    'path_reduction_pct':round(100*(before-after)/before,2) if before else None,
                    'windows_with_exposure':int(x.reachable_before.sum()),
                    'windows_exposure_eliminated':int((x.reachable_before & ~x.reachable_after).sum()),
                    'avg_policy_rules':round(x.policy_rules.mean(),2),
                    'benign_labeled_total':b,'benign_labeled_blocked':lost,
                    'benign_labeled_blocked_pct':round(100*lost/b,2) if b else None,
                    'other_host_blocked_pct':round(100*other_lost/other_n,2) if other_n else None,
                    'other_host_blocked':other_lost,
                    'historical_service_blocked_pct':round(100*old_lost/old_n,2) if old_n else None,
                    'historical_service_blocked':old_lost})
    return pd.DataFrame(out)


def save_plots(results,out):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    for period in sorted(results.window_minutes.unique()):
        if period!=15:continue
        data=results[results.window_minutes.eq(period)]
        piv=data.pivot(index='window_index',columns='mode',values='paths_after')
        fig,ax=plt.subplots(figsize=(10,5))
        for c in ('none','static','heuristic','graph','context'):
            ax.plot(piv.index,piv[c],marker='o',label=c)
        ax.set(title='Prospective replay: remaining opportunity paths to the web server',xlabel='15-minute window after alert',ylabel='Directed paths (up to 4 edges)')
        ax.legend();fig.tight_layout();fig.savefig(out/'paths_by_window.png',dpi=170);plt.close(fig)
        agg=summarize(data)
        sub=agg[agg['mode'].isin(('none','static','heuristic','graph','context'))]
        fig,ax=plt.subplots(figsize=(8,5))
        for _,row in sub.iterrows():
            ax.scatter(row['benign_labeled_blocked_pct'],row['path_reduction_pct'],s=80)
            ax.annotate(row['mode'],(row['benign_labeled_blocked_pct'],row['path_reduction_pct']),xytext=(5,5),textcoords='offset points')
        ax.set(xlabel='BENIGN-labelled internal risk-service flow records blocked (%)',
               ylabel='Opportunity-path reduction (%)',title='Containment / operational-disruption trade-off')
        ax.grid(alpha=.2)
        fig.tight_layout();fig.savefig(out/'tradeoff.png',dpi=170);plt.close(fig)
        fig,ax=plt.subplots(figsize=(8,5))
        for _,row in sub.iterrows():
            ax.scatter(row['other_host_blocked_pct'],row['path_reduction_pct'],s=80)
            ax.annotate(row['mode'],(row['other_host_blocked_pct'],row['path_reduction_pct']),xytext=(5,5),textcoords='offset points')
        ax.set(xlabel='Traffic blocked from hosts other than alerted source (%)',
               ylabel='Opportunity-path reduction (%)',
               title='Graph-based policies: protection of other hosts')
        ax.grid(alpha=.2)
        fig.tight_layout();fig.savefig(out/'other_host_tradeoff.png',dpi=170);plt.close(fig)


def write_report(raw, results, service, alert, output, primary):
    lines=[]
    a=service[service.time < alert]
    b=service[service.time >= alert]
    base=summarize(results[results.window_minutes.eq(15)])
    lines.append('# CIC-IDS2017: часова графова мікросегментація після сигналу про компрометацію')
    lines.append('')
    lines.append('**Дизайн:** ретроспективна контрфактична симуляція політик для заздалегідь відомого підозрілого вузла; не IDS і не реальне блокування OVS.')
    lines.append(f'**Відомий підозрілий вузол:** `{SOURCE}`; **цільовий сервер:** `{primary}`; **перша мітка Infiltration у CSV:** `{alert:%H:%M}` (у розкладі авторів це 14:19).')
    lines.append(f'**Повний CSV:** {len(raw):,} потоків; **Infiltration:** {int(raw.Label.ne("BENIGN").sum())} потоків.')
    lines.append(f'**TCP-потоки у внутрішній мережі на обраних портах:** {len(service):,}; до сигналу: {len(a):,}; після сигналу: {len(b):,}.')
    lines.append('')
    lines.append('## Порівняння режимів: 15-хвилинні часові вікна (політика зі **попереднього** вікна)')
    lines.append('')
    lines.append('| Режим | Шляхи до | Шляхи після | Усунено шляхів, % | Всі BENIGN заблоковано, % | Інші хости: заблоковано, % | Історичні сервіси: заблоковано, % | Середнє правил |')
    lines.append('|---|---:|---:|---:|---:|---:|---:|---:|')
    for _,r in base.iterrows():
        fmt=lambda v:'—' if pd.isna(v) else str(v)
        lines.append(f"| {r['mode']} | {r['paths_before_total']} | {r['paths_after_total']} | {fmt(r['path_reduction_pct'])} | {fmt(r['benign_labeled_blocked_pct'])} | {fmt(r['other_host_blocked_pct'])} | {fmt(r['historical_service_blocked_pct'])} | {r['avg_policy_rules']} |")
    lines.append('')
    lines.append('**Інші хости** — потоки, джерелом яких НЕ є позначений підозрілий вузол. **Історичні сервіси** — комбінації (джерело, призначення, порт), уже спостережені до першої позначки атаки. Обидва показники залишаються лише proxy-метриками, а не ground truth про бізнес-доступ.')
    lines.append('')
    lines.append('**Тлумачення:** це кількість часових *екземплярів* маршрутів від підозрілого вузла до сервера, а не число незалежних атак. `graph_oracle/context_oracle` підглядають у поточне вікно й НЕ відображають реальну онлайн-ефективність.')
    lines.append('')
    lines.append('## Обмеження')
    lines.append('')
    lines.append('1. Цей CSV містить мітки Infiltration для зовнішніх з’єднань, але не містить підтверджених міток конкретних внутрішніх кроків lateral movement; не можна оцінити їх TP/FP/FN.')
    lines.append('2. BENIGN-мітки на внутрішніх потоках не є еталонним списком дозволених бізнес-з’єднань; показник їхнього блокування — лише наближена ціна впливу на трафік.')
    lines.append('3. Шлях у графі є послідовністю спостережуваних з’єднань, а не реальним маршрутом пакетів та не доводить компрометації проміжних вузлів.')
    lines.append('4. Min-cut виконує логічне видалення ребер у графі, а не надсилає OpenFlow-правила; це окрема від лабораторного Mininet перевірка.')
    lines.append('5. Часові вікна одного датасету корельовані. Різні ширини вікна — перевірка чутливості, не незалежні експерименти.')
    lines.append('6. Час у CSV записаний без AM/PM. `02:19` у файлі відповідає 14:19 в офіційному описі датасету.')
    lines.append('')
    lines.append('**Джерело:** https://www.unb.ca/cic/datasets/ids-2017.html (Sharafaldin et al., 2018).')
    (output/'REPORT_UA.md').write_text('\n'.join(lines)+'\n',encoding='utf8')


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--input',type=Path,required=True)
    p.add_argument('--output',type=Path,default=Path('results_cicids_temporal'))
    p.add_argument('--source',default=SOURCE)
    p.add_argument('--target',default=PRIMARY)
    p.add_argument('--window-minutes',type=int,nargs='+',default=[10,15,20,30])
    p.add_argument('--max-hops',type=int,default=4)
    args=p.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    df=read_dataset(args.input)
    service,alert,orig=prepare(df)
    if args.source==args.target:raise ValueError('source and target must differ')
    rec=[]
    for width in args.window_minutes:
        rows,_=run_windows(service,alert,args.source,args.target,window=width,cutoff=args.max_hops)
        if rows.empty:continue
        rec.append(rows)
    if not rec: raise ValueError('No complete windows after alert')
    results=pd.concat(rec,ignore_index=True)
    results.to_csv(args.output/'temporal_windows.csv',index=False)
    summaries=pd.concat([summarize(s).assign(window_minutes=w) for w,s in results.groupby('window_minutes')],ignore_index=True)
    summaries.to_csv(args.output/'mode_summary.csv',index=False)
    # Complete census of observed input for integrity, not a random sample.
    meta={'dataset_path_name':args.input.name,'sha256':hashlib.file_digest(open(args.input,'rb'),'sha256').hexdigest(),
      'records':orig,'class_counts':df.Label.value_counts().to_dict(),
      'first_label_time_as_stored':str(alert),'last_time_as_stored':str(df.time.max()),
      'source':args.source,'target':args.target,'risk_ports':sorted(RISK_PORTS),
      'static_block_ports':sorted(STATIC_PORTS),'local_subnet':str(SUBNET),
      'tcp_internal_risk_service_rows':len(service),
      'pre_alert_risk_rows':int((service.time<alert).sum()),
      'post_alert_risk_rows':int((service.time>=alert).sum()),
      'dataset_only_counterfactual':True, 'policy_uses_later_attack_labels':False,
      'windows':sorted(results.window_minutes.unique().tolist()),
      'interpretation':'host-to-host graph path is potential sequential access, not proof of real compromise'}
    (args.output/'methodology.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf8')
    save_plots(results,args.output)
    write_report(df,results,service,alert,args.output,args.target)
    print('OUTPUT',args.output)
    print(summaries[summaries.window_minutes.eq(15)].to_string(index=False))

if __name__=='__main__':main()
