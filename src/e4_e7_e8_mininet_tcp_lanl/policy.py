"""Distinct reference policies. No decisions access artificial attack labels."""
import networkx as nx
from config import AUTHORIZED, CRITICAL
from telemetry import key

RISK_PORTS = {22, 445, 5985}


def active_edges(flows, counts):
    return [f for f in flows if counts.get(key(f.src, f.dst, f.port))
            and counts[key(f.src, f.dst, f.port)].syn > 0]


def select(mode, flows, counts):
    observed = active_edges(flows, counts)
    if mode == 'none':
        return [], {'risky_paths': []}
    if mode == 'static':
        return [f for f in observed if f.port in {445, 5985}], {'risky_paths': []}
    if mode == 'heuristic':
        return [f for f in observed if f.port in RISK_PORTS], {'risky_paths': []}
    if mode not in {'graph', 'context'}:
        raise ValueError(f'Unknown mode: {mode}')
    # A path consisting of multiple risky-service observations ending at
    # the designated critical node. Correlation is not proof of compromise.
    risky = [f for f in observed if f.port in RISK_PORTS]
    g = nx.DiGraph()
    g.add_nodes_from([f'h{i}' for i in range(1, 7)])
    g.add_edges_from((f.src, f.dst) for f in risky)
    paths = []
    for src in g.nodes:
        if src == CRITICAL:
            continue
        for path in nx.all_simple_paths(g, src, CRITICAL, cutoff=5):
            if len(path) >= 3:
                paths.append(path)
    in_paths = {(a, b) for path in paths for a, b in zip(path, path[1:])}
    chosen = [f for f in risky if (f.src, f.dst) in in_paths]
    if mode == 'context':
        chosen = [f for f in chosen if (f.src, f.dst, f.port) not in AUTHORIZED]
    return chosen, {'risky_paths': paths, 'graph_edges': list(g.edges())}


def metrics(flows, results):
    tp = fp = tn = fn = 0
    for f in flows:
        blocked = not results[key(f.src, f.dst, f.port)]
        if f.kind == 'attack':
            tp += int(blocked)
            fn += int(not blocked)
        else:
            fp += int(blocked)
            tn += int(not blocked)
    return {'TP': tp, 'FP': fp, 'TN': tn, 'FN': fn,
            'tpr': tp/(tp+fn) if tp+fn else None,
            'fpr': fp/(fp+tn) if fp+tn else None}
