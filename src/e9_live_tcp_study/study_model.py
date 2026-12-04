"""Pure, tested study model. Does NOT import Mininet or mutate the OS.

ATTACK/authorized labels are evaluation-only ground truth for synthetic TCP
probes. Graph decisions use training observations and optionally a declared
allowlist; they NEVER use ground-truth labels.
"""
from dataclasses import dataclass
from typing import Tuple
import networkx as nx
from config import (ALERTED_SOURCE, CRITICAL, MODES, RISK_PORTS,
                    STATIC_BLOCK_PORTS)

Triple = Tuple[str, str, int]


@dataclass(frozen=True)
class Probe:
    src: str
    dst: str
    port: int
    truth: str  # 'authorized' or 'unapproved'; never used to build policy
    note: str = ''

    @property
    def triple(self) -> Triple:
        return (self.src, self.dst, self.port)


@dataclass(frozen=True)
class Scenario:
    name: str
    train: Tuple[Triple, ...]
    evaluate: Tuple[Probe, ...]
    known_allowlist: frozenset  # training-time information, may be incomplete
    note: str


def scenario(name, train, eval_authorized, known_allowlist, extra=(), note=''):
    """Independent scenario inputs: evaluation labels vs policy-known allowlist.

    They are supplied separately; no code derives policy input from labels.
    """
    evaluations = []
    for item in list(train) + list(extra):
        if item not in {p.triple for p in evaluations}:
            evaluations.append(Probe(*item, 'authorized' if item in eval_authorized else 'unapproved'))
    # Add a service-only authorized control that should never need risk blocking.
    if ('h5', 'h6', 8080) not in {p.triple for p in evaluations}:
        evaluations.append(Probe('h5', 'h6', 8080, 'authorized', 'critical web service'))
    return Scenario(name, tuple(train), tuple(evaluations),
                    frozenset(known_allowlist), note)


SCENARIOS = {
    'chain': scenario(
        'chain',
        [('h1','h2',22),('h2','h3',445),('h3','h6',5985),('h4','h2',22),('h4','h5',8080)],
        {('h4','h2',22),('h4','h5',8080),('h5','h6',8080)},
        {('h4','h2',22),('h4','h5',8080),('h5','h6',8080)},
        note='Observed three-step path; separate authorized administrative control.'),
    'parallel': scenario(
        'parallel',
        [('h1','h2',22),('h2','h6',445),('h1','h3',5985),('h3','h6',22),
         ('h4','h2',445),('h4','h5',8080)],
        {('h4','h2',445),('h4','h5',8080),('h5','h6',8080)},
        {('h4','h2',445),('h4','h5',8080),('h5','h6',8080)},
        note='Two alternative observed paths to h6.'),
    'unseen_route': scenario(
        'unseen_route',
        [('h1','h2',22),('h2','h6',5985),('h4','h6',8080)],
        {('h4','h6',8080),('h5','h6',8080)},
        {('h4','h6',8080),('h5','h6',8080)},
        extra=[('h1','h4',445),('h4','h6',445)],
        note='Unobserved h1->h4->h6 via TCP445 appears only in evaluation.'),
    'shared_bottleneck': scenario(
        'shared_bottleneck',
        [('h1','h2',22),('h2','h3',445),('h1','h4',445),('h4','h3',445),
         ('h3','h6',5985),('h5','h6',8080)],
        {('h3','h6',5985),('h5','h6',8080)},
        {('h3','h6',5985),('h5','h6',8080)},
        note='Unweighted minimum cut can remove authorized shared bottleneck; '
             'context assigns that pair high cost.'),
    'incomplete_allowlist': scenario(
        'incomplete_allowlist',
        [('h1','h2',22),('h2','h3',445),('h3','h6',5985),('h4','h2',445),
         ('h4','h3',5985),('h5','h6',8080)],
        {('h3','h6',5985),('h4','h2',445),('h4','h3',5985),('h5','h6',8080)},
        {('h4','h2',445),('h4','h3',5985),('h5','h6',8080)},
        note='One authorized dependency intentionally missing from context.'),
}


@dataclass(frozen=True)
class Rule:
    kind: str  # 'port', 'source_port' or 'triple'
    port: int
    src: str = ''
    dst: str = ''

    def blocks(self, triple: Triple) -> bool:
        a,b,p = triple
        return p == self.port and (not self.src or self.src == a) and (not self.dst or self.dst == b)

    def as_dict(self):
        return {'kind': self.kind, 'src': self.src, 'dst': self.dst, 'port': self.port}


def _min_cut_pairs(train, known_allowlist, weighted):
    """Cut observed *host pairs*, then emit only their observed risky triples.

    High cost protects a declared authorized pair when another cut is available.
    The high cost is soft: if there is no alternative, the algorithm MAY cut an
    authorized pair; this is explicitly evaluated and reported.
    """
    risky = sorted({t for t in train if t[2] in RISK_PORTS})
    pair_to_triples = {}
    for a,b,p in risky:
        pair_to_triples.setdefault((a,b), set()).add((a,b,p))
    graph = nx.DiGraph()
    graph.add_nodes_from([f'h{i}' for i in range(1,7)])
    for pair, triples in pair_to_triples.items():
        is_known = any(t in known_allowlist for t in triples)
        graph.add_edge(*pair, capacity=1000 if weighted and is_known else 1)
    if not nx.has_path(graph, ALERTED_SOURCE, CRITICAL):
        return []
    _, (reachable, nonreachable) = nx.minimum_cut(
        graph, ALERTED_SOURCE, CRITICAL, capacity='capacity')
    cut_pairs = sorted((a,b) for a,b in graph.edges() if a in reachable and b in nonreachable)
    return sorted(t for pair in cut_pairs for t in pair_to_triples[pair])


def policy(mode, train, known_allowlist=frozenset()):
    """Return policy determined from ONLY training observations and allowlist."""
    if mode not in MODES:
        raise ValueError(f'unknown mode {mode}')
    if mode == 'none':
        return []
    if mode == 'static':
        return [Rule('port', p) for p in sorted(STATIC_BLOCK_PORTS)]
    if mode == 'heuristic':
        return [Rule('source_port', p, ALERTED_SOURCE) for p in sorted(RISK_PORTS)]
    triples = _min_cut_pairs(train, known_allowlist, weighted=(mode == 'context'))
    return [Rule('triple', p, a, b) for a,b,p in triples]


def path_count(probes, observed_open, cutoff=4):
    """Structural paths, not temporally ordered attacks or user compromises."""
    g = nx.DiGraph()
    g.add_nodes_from([f'h{i}' for i in range(1,7)])
    for p in probes:
        if p.port in RISK_PORTS and observed_open.get(p.triple) == 'OPEN':
            g.add_edge(p.src, p.dst)
    return sum(1 for _ in nx.all_simple_paths(g, ALERTED_SOURCE, CRITICAL, cutoff=cutoff))


def evaluate(scenario_data, before, after):
    for p in scenario_data.evaluate:
        if before.get(p.triple) != 'OPEN':
            raise ValueError(f'baseline TCP failure: {p.triple}={before.get(p.triple)}')
        if after.get(p.triple) not in ('OPEN','BLOCKED'):
            raise ValueError(f'invalid TCP result: {p.triple}={after.get(p.triple)}')
    auth = [p for p in scenario_data.evaluate if p.truth == 'authorized']
    unapproved = [p for p in scenario_data.evaluate if p.truth == 'unapproved']
    before_paths = path_count(scenario_data.evaluate, before)
    after_paths = path_count(scenario_data.evaluate, after)
    return {
        'paths_before':before_paths, 'paths_after':after_paths,
        'path_reduction_pct':round(100 * (before_paths - after_paths)/before_paths, 2) if before_paths else None,
        'authorized_total':len(auth),
        'authorized_blocked':sum(after[p.triple] == 'BLOCKED' for p in auth),
        'unapproved_total':len(unapproved),
        'unapproved_blocked':sum(after[p.triple] == 'BLOCKED' for p in unapproved),
        'probe_pairs_total':len(scenario_data.evaluate),
    }
