"""Pure graph analysis; network telemetry is provided by the Mininet/OVS runner.

The prototype intentionally uses ICMP echo-request telemetry and a transparent
heuristic, NOT an independently validated ransomware classifier.
"""

from dataclasses import asdict, dataclass
from typing import Dict, Iterable, Mapping, Tuple

import networkx as nx

HOSTS = {
    "pc1": "10.0.0.11",
    "pc2": "10.0.0.12",
    "pc3": "10.0.0.13",
    "fileserver": "10.0.0.20",
    "database": "10.0.0.30",
    "dns": "10.0.0.53",
}
WORKSTATIONS = frozenset({"pc1", "pc2", "pc3"})
CRITICAL = frozenset({"fileserver", "database"})

# Service requirements for this particular TEST network, not a production policy.
LEGITIMATE_SERVICES = (
    ("pc1", "dns"),
    ("pc1", "fileserver"),
    ("pc2", "dns"),
    ("pc2", "fileserver"),
    ("pc3", "dns"),
    ("pc3", "database"),
)

# Benign simulation of a compromised workstation initiating unusual probes.
SUSPICIOUS_ATTEMPTS = (
    ("pc1", "pc2"),
    ("pc1", "pc3"),
    ("pc1", "database"),
)

RISK_THRESHOLD = 5  # Experiment-specific heuristic, not an attack confidence.
Edge = Tuple[str, str]


@dataclass(frozen=True)
class RiskFinding:
    source: str
    novel_targets: Tuple[str, ...]
    novel_count: int
    workstation_target_count: int
    critical_target_count: int
    risk_score: int
    triggered: bool

    def as_dict(self):
        return asdict(self)


def observation_graph(counters: Mapping[Edge, int]) -> nx.DiGraph:
    """Construct directed graph ONLY from observed ICMP echo requests.

    A request A->B is an observed directed edge, not proof of a successful
    authentication, session, compromise, or actual lateral movement.
    """
    graph = nx.DiGraph()
    for host in HOSTS:
        role = "workstation" if host in WORKSTATIONS else "service"
        graph.add_node(host, role=role, critical=int(host in CRITICAL))
    for (source, destination), count in counters.items():
        if count > 0:
            graph.add_edge(source, destination, packets=int(count))
    return graph


def analyze_graphs(baseline: nx.DiGraph, current: nx.DiGraph):
    """Flag hosts with several new ICMP destinations, including higher-risk ones.

    New edges are computed from actual OVS counter deltas relative to a
    baseline profile. Policy candidates are graph edges not in the service
    allowlist. The graph algorithm itself does not assert malware is present.
    """
    new_edges = set(current.edges()) - set(baseline.edges())
    allowed = set(LEGITIMATE_SERVICES)
    findings = []
    denied_pairs = set()
    for source in sorted(WORKSTATIONS):
        novel = sorted({dst for src, dst in new_edges if src == source and (src, dst) not in allowed})
        workstations = sum(target in WORKSTATIONS for target in novel)
        critical = sum(target in CRITICAL for target in novel)
        score = len(novel) + workstations + (2 * critical)
        triggered = len(novel) >= 2 and score >= RISK_THRESHOLD
        findings.append(RiskFinding(source, tuple(novel), len(novel), workstations, critical, score, triggered))
        if triggered:
            for destination in novel:
                denied_pairs.add(tuple(sorted((source, destination))))
    return findings, sorted(denied_pairs), sorted(new_edges)


def static_denied_pairs():
    """Traditional fixed workstation-to-workstation separation."""
    peers = sorted(WORKSTATIONS)
    return [(peers[i], peers[j]) for i in range(len(peers)) for j in range(i + 1, len(peers))]
