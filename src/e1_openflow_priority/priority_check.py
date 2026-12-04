#!/usr/bin/env python3
"""E1: can one OVS table combine a general DROP and an exact exception?

RECONSTRUCTION. The original E1 check (snapshot experiment_01_flows.txt) was
not preserved. This script was written on 2026-12-04 to repeat the check
described in section 3.1 of the thesis; its results come only from running it.

OpenFlow: when a packet matches several flows, the highest priority wins.
  DROP  priority 300: all IPv4 from and to pc1 (10.0.0.11)
  ALLOW priority 500: IPv4 between pc1 and dns (10.0.0.53), both directions
Probes: pc1 -> dns (expected to pass), pc1 -> fileserver (expected to drop).
Only ICMP echo requests are sent. No malware or scanning.

Run on the Ubuntu host (as root): sudo python3 priority_check.py
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess

BRIDGE = "s1"
OF_PROTOCOL = "OpenFlow13"
HOSTS = {"pc1": "10.0.0.11", "fileserver": "10.0.0.20", "dns": "10.0.0.53"}
DROP_PRIORITY = 300
ALLOW_PRIORITY = 500
SOURCE, EXCEPTION, OTHER = "pc1", "dns", "fileserver"


def rules():
    """Flow table under test (besides priority=0 NORMAL)."""
    src, exc = HOSTS[SOURCE], HOSTS[EXCEPTION]
    return [
        f"priority={DROP_PRIORITY},ip,nw_src={src},actions=drop",
        f"priority={DROP_PRIORITY},ip,nw_dst={src},actions=drop",
        f"priority={ALLOW_PRIORITY},ip,nw_src={src},nw_dst={exc},actions=NORMAL",
        f"priority={ALLOW_PRIORITY},ip,nw_src={exc},nw_dst={src},actions=NORMAL",
    ]


def parse_flows(dump):
    """Return [{priority, match, actions, n_packets, n_bytes}] from dump-flows."""
    flows = []
    for line in dump.splitlines():
        p = re.search(r"\bpriority=(\d+)", line)
        n = re.search(r"\bn_packets=(\d+)", line)
        b = re.search(r"\bn_bytes=(\d+)", line)
        a = re.search(r"\bactions=(\S+)", line)
        if not all((p, n, b, a)):
            continue
        match = line.split(f"priority={p.group(1)}", 1)[1].split(" actions=")[0].strip(",")
        flows.append({"priority": int(p.group(1)), "match": match, "actions": a.group(1),
                      "n_packets": int(n.group(1)), "n_bytes": int(b.group(1))})
    return flows


def ping_received(raw):
    received = re.search(r"\b(\d+)\s+(?:packets\s+)?received\b", raw)
    if received is None:
        raise RuntimeError(f"Unexpected ping output:\n{raw}")
    return int(received.group(1))


def evaluate(flows, received, count_allowed, count_blocked):
    """Compare counters with what the priority rule predicts."""
    src, exc = HOSTS[SOURCE], HOSTS[EXCEPTION]
    pick = lambda prio, *parts: [f for f in flows if f["priority"] == prio
                                 and all(x in f["match"] for x in parts)]
    allow_out = sum(f["n_packets"] for f in pick(ALLOW_PRIORITY, f"nw_src={src}", f"nw_dst={exc}"))
    allow_back = sum(f["n_packets"] for f in pick(ALLOW_PRIORITY, f"nw_src={exc}", f"nw_dst={src}"))
    drops = [f for f in flows if f["priority"] == DROP_PRIORITY]
    dropped = sum(f["n_packets"] for f in drops)
    dropped_bytes = sum(f["n_bytes"] for f in drops)
    checks = {
        "exception_requests_passed": allow_out == count_allowed,
        "exception_replies_passed": allow_back == count_allowed,
        "exception_ping_ok": received[EXCEPTION] == count_allowed,
        "other_ping_blocked": received[OTHER] == 0,
        "drop_counted_blocked_requests": dropped == count_blocked,
    }
    return {
        "allow_packets_pc1_to_dns": allow_out, "allow_packets_dns_to_pc1": allow_back,
        "drop_packets": dropped, "drop_bytes": dropped_bytes,
        "ping_received": received, "checks": checks,
        "exception_has_precedence": all(checks.values()),
    }


def command(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"Command failed: {' '.join(args)}\n{exc.output}") from exc


def ofctl(action, *args):
    return command("ovs-ofctl", "-O", OF_PROTOCOL, action, BRIDGE, *args)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--count-allowed", type=int, default=2, help="pings pc1 -> dns")
    parser.add_argument("--count-blocked", type=int, default=4, help="pings pc1 -> fileserver")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("sudo required for Mininet and OVS")

    from mininet.net import Mininet
    from mininet.node import OVSBridge
    from mininet.topo import Topo

    class PriorityTopology(Topo):
        def build(self):
            switch = self.addSwitch(BRIDGE)
            for name, ip in HOSTS.items():
                self.addLink(self.addHost(name, ip=f"{ip}/24"), switch)

    net = Mininet(topo=PriorityTopology(), switch=OVSBridge, controller=None,
                  autoSetMacs=True, autoStaticArp=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = args.output or Path(__file__).resolve().parent / "results" / f"{stamp}_e1_priority"
    try:
        net.start()
        ofctl("del-flows")
        ofctl("add-flow", "priority=0,actions=NORMAL")
        for rule in rules():
            ofctl("add-flow", rule)
        received = {
            EXCEPTION: ping_received(net.get(SOURCE).cmd(
                f"ping -n -c {args.count_allowed} -W 1 {HOSTS[EXCEPTION]}")),
            OTHER: ping_received(net.get(SOURCE).cmd(
                f"ping -n -c {args.count_blocked} -W 1 {HOSTS[OTHER]}")),
        }
        dump = ofctl("dump-flows")
    finally:
        net.stop()

    result = evaluate(parse_flows(dump), received, args.count_allowed, args.count_blocked)
    output.mkdir(parents=True, exist_ok=True)
    (output / "experiment_01_flows.txt").write_text(dump + "\n")
    (output / "e1_result.json").write_text(json.dumps({
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "hosts": HOSTS, "rules": rules(),
        "probes": {f"{SOURCE}->{EXCEPTION}": args.count_allowed,
                   f"{SOURCE}->{OTHER}": args.count_blocked},
        **result,
    }, indent=2))
    print(dump)
    print()
    for name, ok in result["checks"].items():
        print(f"{'OK  ' if ok else 'FAIL'} {name}")
    print(f"\nDROP: {result['drop_packets']} packets, {result['drop_bytes']} bytes")
    print("RESULT:", output)


if __name__ == "__main__":
    main()
