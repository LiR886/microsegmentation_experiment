"""OVS OpenFlow 1.3 exact SYN and SYN-ACK counters (no packet capture)."""
import re
import subprocess
from dataclasses import dataclass
from config import DATA_IP

MONITOR_PRIORITY = 500
BLOCK_PRIORITY = 2000

@dataclass(frozen=True)
class Counts:
    syn: int = 0
    synack: int = 0


def ofctl(*args):
    p = subprocess.run(['ovs-ofctl', '-O', 'OpenFlow13', *args],
                       capture_output=True, text=True, check=False)
    if p.returncode:
        raise RuntimeError('ovs-ofctl ' + ' '.join(args) + ': ' + p.stderr.strip())
    return p.stdout


def key(src, dst, port):
    return f'{src}|{dst}|{port}'


def cookie(index, answer=False):
    return 0x63000000 + index * 2 + int(answer)


def monitor_rules(flow, index):
    a, b = DATA_IP[flow.src], DATA_IP[flow.dst]
    # Reverse SYN-ACK uses reversed src/dst and tp_src, not tp_dst.
    syn = (f'cookie=0x{cookie(index):x},priority={MONITOR_PRIORITY},tcp,'
           f'nw_src={a},nw_dst={b},tp_dst={flow.port},'
           'tcp_flags=+syn-ack,actions=NORMAL')
    ack = (f'cookie=0x{cookie(index, True):x},priority={MONITOR_PRIORITY},tcp,'
           f'nw_src={b},nw_dst={a},tp_src={flow.port},'
           'tcp_flags=+syn+ack,actions=NORMAL')
    return syn, ack


def parse_counters(dump):
    result = {}
    for line in dump.splitlines():
        c = re.search(r'\bcookie=0x([0-9a-fA-F]+)', line)
        n = re.search(r'\bn_packets=(\d+)', line)
        if c and n:
            result[int(c.group(1), 16)] = int(n.group(1))
    return result


def read_counts(flows):
    dump = parse_counters(ofctl('dump-flows', 's1'))
    return {key(f.src, f.dst, f.port): Counts(
        dump.get(cookie(i), 0), dump.get(cookie(i, True), 0))
        for i, f in enumerate(flows)}


def reset_monitor(flows):
    ofctl('del-flows', 's1')
    ofctl('add-flow', 's1', 'priority=0,actions=NORMAL')
    for i, flow in enumerate(flows):
        for rule in monitor_rules(flow, i):
            ofctl('add-flow', 's1', rule)
    # Verify the switch accepted EVERY rule; don't silently report zero telemetry.
    found = parse_counters(ofctl('dump-flows', 's1'))
    missing = [hex(cookie(i, ans)) for i in range(len(flows)) for ans in (False, True)
               if cookie(i, ans) not in found]
    if missing:
        raise RuntimeError('SYN monitoring rules not installed: ' + ', '.join(missing))


def install_block(flow):
    a, b = DATA_IP[flow.src], DATA_IP[flow.dst]
    ofctl('add-flow', 's1', f'priority={BLOCK_PRIORITY},tcp,'
          f'nw_src={a},nw_dst={b},tp_dst={flow.port},actions=drop')


def delta(before, after, k):
    b = before[k]
    a = after[k]
    return Counts(max(0, a.syn-b.syn), max(0, a.synack-b.synack))
