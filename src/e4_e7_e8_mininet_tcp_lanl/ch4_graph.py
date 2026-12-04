"""Measured risky-service reachability (same rule as policy.select).

Count all directed simple paths terminating at h6, with >= 2 graph edges.
The paths are *opportunity paths*, not evidence of actual compromise.
"""
import networkx as nx
from config import CRITICAL
from policy import RISK_PORTS
from telemetry import key


def risky_paths(flows, open_status):
    g = nx.DiGraph()
    g.add_nodes_from(f'h{i}' for i in range(1, 7))
    g.add_edges_from((f.src, f.dst) for f in flows
                     if f.port in RISK_PORTS and open_status.get(key(f.src, f.dst, f.port), False))
    paths = []
    for src in sorted(g.nodes):
        if src == CRITICAL:
            continue
        paths.extend(path for path in nx.all_simple_paths(g, src, CRITICAL, cutoff=5)
                     if len(path) >= 3)
    return paths


def graph_metrics(flows, pre_status, post_status):
    before, after = risky_paths(flows, pre_status), risky_paths(flows, post_status)
    if len(after) > len(before):
        raise RuntimeError('Post graph has MORE risky paths than pre graph; invalid run')
    return {
        'paths_before': len(before), 'paths_after': len(after),
        'paths_removed': len(before) - len(after),
        'path_reduction_pct': round(100 * (len(before) - len(after))/len(before), 3)
                              if before else None,
        'paths_pre': before, 'paths_post': after,
    }
