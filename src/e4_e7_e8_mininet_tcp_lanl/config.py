"""Fixed isolated six-node research topology and independently labelled probes."""
from dataclasses import dataclass

DATA_NET = '10.77.0.'
MGMT_NET = '172.31.250.'
DATA_IP = {f'h{i}': f'{DATA_NET}{i}' for i in range(1, 7)}
MGMT_IP = {f'h{i}': f'{MGMT_NET}{10+i}' for i in range(1, 7)}
MGMT_GATEWAY = MGMT_NET + '1'
CRITICAL = 'h6'
MODES = ('none', 'static', 'heuristic', 'graph', 'context')

@dataclass(frozen=True)
class Flow:
    src: str
    dst: str
    port: int
    kind: str  # 'attack' or 'benign': ground truth FOR EVALUATION ONLY
    note: str = ''

# Artificial ground truth. Analysis must never read `kind` to make a policy.
PROBES = (
    Flow('h1', 'h2', 22, 'attack', 'unapproved entry reconnaissance'),
    Flow('h2', 'h3', 445, 'attack', 'unapproved SMB-port reconnaissance'),
    Flow('h3', 'h6', 5985, 'attack', 'unapproved WinRM-port reconnaissance'),
    Flow('h4', 'h2', 22, 'benign', 'authorized administration (TCP stub only)'),
    Flow('h4', 'h5', 8080, 'benign', 'web application request'),
    Flow('h1', 'h5', 8080, 'benign', 'web application request'),
    Flow('h5', 'h6', 8080, 'benign', 'authorized critical service request'),
)
# Explicit authorization policy, independently defined from `kind` in the probes.
AUTHORIZED = {('h4', 'h2', 22), ('h4', 'h5', 8080),
              ('h1', 'h5', 8080), ('h5', 'h6', 8080)}
PORTS = {22, 445, 5985, 8080}
