"""Five independently labelled, closed-lab *observed connection* scenarios.

The physical 6-host Mininet topology does not change. The *logical traffic
and threat graphs* vary. Flow.kind is never passed to any policy selector.
"""
from config import Flow, CRITICAL

SCENARIOS = {
    'baseline': (
        Flow('h1', 'h2', 22, 'attack', 'entry to h2'),
        Flow('h2', 'h3', 445, 'attack', 'h2 to h3 SMB-port probe'),
        Flow('h3', 'h6', 5985, 'attack', 'h3 to critical h6'),
        Flow('h4', 'h2', 22, 'benign', 'authorized management'),
        Flow('h4', 'h5', 8080, 'benign', 'authorized web'),
        Flow('h1', 'h5', 8080, 'benign', 'authorized web'),
        Flow('h5', 'h6', 8080, 'benign', 'authorized business app'),
    ),
    'ssh_chain': (
        Flow('h1', 'h2', 22, 'attack', 'SSH-port chain'),
        Flow('h2', 'h3', 22, 'attack', 'SSH-port chain'),
        Flow('h3', 'h6', 22, 'attack', 'SSH-port chain'),
        Flow('h4', 'h2', 22, 'benign', 'authorized management'),
        Flow('h4', 'h5', 8080, 'benign', 'authorized web'),
        Flow('h5', 'h6', 8080, 'benign', 'authorized business app'),
    ),
    'two_sources': (
        Flow('h1', 'h3', 22, 'attack', 'entry via h3'),
        Flow('h2', 'h3', 445, 'attack', 'alternative entry via h3'),
        Flow('h3', 'h6', 5985, 'attack', 'path to h6'),
        Flow('h4', 'h2', 22, 'benign', 'authorized management'),
        Flow('h4', 'h5', 8080, 'benign', 'authorized web'),
    ),
    'ssh_via_h5': (
        Flow('h1', 'h2', 22, 'attack', 'entry to h2'),
        Flow('h2', 'h5', 22, 'attack', 'h2 to h5'),
        Flow('h5', 'h6', 22, 'attack', 'h5 to h6'),
        Flow('h4', 'h2', 22, 'benign', 'authorized management'),
        Flow('h4', 'h5', 8080, 'benign', 'authorized web'),
        Flow('h1', 'h5', 8080, 'benign', 'authorized web'),
    ),
    'parallel_paths': (
        Flow('h1', 'h2', 22, 'attack', 'first branch'),
        Flow('h2', 'h3', 445, 'attack', 'first branch'),
        Flow('h3', 'h6', 5985, 'attack', 'first branch to h6'),
        Flow('h1', 'h5', 22, 'attack', 'second branch'),
        Flow('h5', 'h6', 22, 'attack', 'second branch to h6'),
        Flow('h4', 'h2', 22, 'benign', 'authorized management'),
        Flow('h4', 'h5', 8080, 'benign', 'authorized web'),
    ),
}


def validate():
    allowed = {22, 445, 5985, 8080}
    for name, flows in SCENARIOS.items():
        assert len(flows) <= 15, name
        triples = {(f.src, f.dst, f.port) for f in flows}
        assert len(triples) == len(flows), name
        assert all(f.src != f.dst and f.src in {f'h{i}' for i in range(1, 7)}
                   and f.dst in {f'h{i}' for i in range(1, 7)} and f.port in allowed
                   and f.kind in ('attack', 'benign') for f in flows), name
        assert any(f.dst == CRITICAL and f.kind == 'attack' for f in flows), name

validate()
