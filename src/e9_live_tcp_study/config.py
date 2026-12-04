"""Isolated VM research topology; not production or ransomware emulation."""
DATA_NET = '10.77.0.'
MGMT_NET = '172.31.250.'
DATA_IP = {f'h{i}': f'{DATA_NET}{i}' for i in range(1, 7)}
MGMT_IP = {f'h{i}': f'{MGMT_NET}{i+10}' for i in range(1, 7)}
MGMT_GATEWAY = MGMT_NET + '1'
CRITICAL = 'h6'
ALERTED_SOURCE = 'h1'
MODES = ('none', 'static', 'heuristic', 'graph', 'context')
RISK_PORTS = frozenset((22, 445, 5985))
STATIC_BLOCK_PORTS = frozenset((445, 5985))
PORTS = frozenset((22, 445, 5985, 8080))
