#!/usr/bin/env python3
"""Graph-guided microsegmentation research lab v2.2: Mininet + Open vSwitch.

Three real OVS enforcement regimes: none, static, adaptive.
The threat is emulated ONLY by safe, local ICMP echo requests.
No malware, exploitation, scanning of external systems, or infection occurs.

Run on the Ubuntu host (as root): sudo python3 experiment.py --repeats 1
"""

import argparse
import csv
from datetime import datetime
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import time
from statistics import mean, stdev

from mininet.net import Mininet
from mininet.node import OVSBridge
from mininet.topo import Topo

from graph_engine import (
    CRITICAL,
    HOSTS,
    LEGITIMATE_SERVICES,
    SUSPICIOUS_ATTEMPTS,
    WORKSTATIONS,
    analyze_graphs,
    observation_graph,
    static_denied_pairs,
)

BRIDGE = "s1"
OF_PROTOCOL = "OpenFlow13"
MODES = ("none", "static", "adaptive")
MONITOR_PRIORITY = 120
POLICY_PRIORITY = 400


class ResearchTopology(Topo):
    def build(self):
        switch = self.addSwitch(BRIDGE)
        for name, ip in HOSTS.items():
            host = self.addHost(name, ip=f"{ip}/24")
            self.addLink(host, switch)


def command(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"Command failed: {' '.join(args)}\n{exc.output}") from exc


def ofctl(action, *args):
    return command("ovs-ofctl", "-O", OF_PROTOCOL, action, BRIDGE, *args)


def add_rule(rule):
    ofctl("add-flow", rule)


def prepare_switch():
    """Remove ONLY flows from lab-owned bridge s1. Mininet owns this bridge."""
    ofctl("del-flows")
    add_rule("priority=0,actions=NORMAL")
    # One dedicated counter per directed ICMP echo-request pair.
    # Echo replies (ICMP type 0) do not create false reverse graph edges.
    for src, ip_src in HOSTS.items():
        for dst, ip_dst in HOSTS.items():
            if src == dst:
                continue
            add_rule(
                f"priority={MONITOR_PRIORITY},icmp,icmp_type=8,"
                f"nw_src={ip_src},nw_dst={ip_dst},actions=NORMAL"
            )


def packet_counters():
    dump = ofctl("dump-flows")
    counters = {(src, dst): 0 for src in HOSTS for dst in HOSTS if src != dst}
    seen = set()
    for line in dump.splitlines():
        # Explicit priority is used for matching instead of output ordering.
        if not re.search(rf"(?:^|[, ])priority={MONITOR_PRIORITY}(?=,|\s)", line):
            continue
        match_src = re.search(r"\bnw_src=(\d+\.\d+\.\d+\.\d+)\b", line)
        match_dst = re.search(r"\bnw_dst=(\d+\.\d+\.\d+\.\d+)\b", line)
        count = re.search(r"\bn_packets=(\d+)\b", line)
        if not all((match_src, match_dst, count)):
            raise RuntimeError(f"Cannot parse OVS monitor flow: {line}")
        reverse_lookup = {ip: host for host, ip in HOSTS.items()}
        pair = (reverse_lookup.get(match_src.group(1)), reverse_lookup.get(match_dst.group(1)))
        if None not in pair and pair[0] != pair[1]:
            counters[pair] = int(count.group(1))
            seen.add(pair)
    if len(seen) != len(counters):
        missing = sorted(set(counters) - seen)
        raise RuntimeError(f"Missing {len(missing)} OVS monitor rules, e.g. {missing[:3]}")
    return counters


def ping(net, src, dst):
    # The command runs inside src's network namespace, and packet traverses OVS.
    raw = net.get(src).cmd(f"ping -n -c 1 -W 1 {HOSTS[dst]}")
    received = re.search(r"\b(\d+)\s+(?:packets\s+)?received\b", raw)
    if received is None:
        raise RuntimeError(f"Unexpected ping output {src}->{dst}:\n{raw}")
    return int(received.group(1)) > 0



def stabilize_approved_baseline(net, max_attempts=8, pause_seconds=0.25):
    """Wait until the OVS monitor has actually counted each training flow.

    A successful ping can precede publication of its userspace OpenFlow counter.
    Treating that initial zero as absence of the legitimate edge would make
    the subsequent graph comparison falsely call approved traffic 'new'.
    """
    for attempt in range(max_attempts):
        counts = packet_counters()
        missing = [(src, dst) for src, dst in LEGITIMATE_SERVICES
                   if counts[(src, dst)] == 0]
        if not missing:
            return counts
        if attempt + 1 < max_attempts:
            time.sleep(pause_seconds)
            # Repeat only service traffic that is not yet represented in OVS.
            for src, dst in missing:
                if not ping(net, src, dst):
                    raise RuntimeError(
                        f"Approved service failed during baseline stabilization: {src}->{dst}"
                    )
    raise RuntimeError(
        "Approved baseline did not stabilize. OVS never counted ICMP echo "
        f"requests for: {missing}. Inspect OVS monitoring rules. "
        "No adaptive comparison should be reported for this run."
    )


def deny_bidirectional(pair):
    first, second = pair
    for source, destination in ((first, second), (second, first)):
        add_rule(
            f"priority={POLICY_PRIORITY},ip,nw_src={HOSTS[source]},"
            f"nw_dst={HOSTS[destination]},actions=drop"
        )


def apply_policy(pairs):
    started = time.perf_counter()
    for pair in pairs:
        deny_bidirectional(pair)
    return round((time.perf_counter() - started) * 1000, 2)


def save_csv(path, fieldnames, records):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)


def write_telemetry(rows, repeat, mode, stage, counters):
    for (src, dst), count in sorted(counters.items()):
        if count > 0:
            rows.append({
                "repeat": repeat, "mode": mode, "stage": stage,
                "source": src, "destination": dst, "icmp_echo_requests": count,
            })


def run_mode(net, mode, repeat, folder, connectivity, attempts, telemetry):
    print(f"\n=== REPEAT {repeat} | {mode.upper()} ===", flush=True)
    prepare_switch()
    policy_pairs = []
    apply_ms = 0.0
    risk_score = 0
    novel_count = 0
    detection_triggered = False

    # In the static regime, restrictions are pre-installed BEFORE the probe.
    if mode == "static":
        policy_pairs = static_denied_pairs()
        apply_ms = apply_policy(policy_pairs)

    print("Training with approved services...")
    for src, dst in LEGITIMATE_SERVICES:
        if not ping(net, src, dst):
            raise RuntimeError(f"Expected legitimate service failed in {mode}: {src}->{dst}")

    baseline_counts = stabilize_approved_baseline(net)
    if mode == "adaptive":
        print("Approved baseline confirmed in OVS counters:",
              {f"{src}->{dst}": baseline_counts[(src, dst)]
               for src, dst in LEGITIMATE_SERVICES}, flush=True)
    # Preserve raw OVS evidence to debug differences across OVS versions.
    if mode == "adaptive":
        (folder / f"debug_flows_baseline_{repeat}.txt").write_text(
            ofctl("dump-flows") + "\n", encoding="utf-8")
        (folder / f"debug_counters_baseline_{repeat}.json").write_text(
            json.dumps({f"{s}->{d}": n for (s, d), n in sorted(baseline_counts.items())}, indent=2) + "\n",
            encoding="utf-8")
    write_telemetry(telemetry, repeat, mode, "baseline", baseline_counts)

    print("Simulating benign ICMP lateral probes from pc1...")
    for src, dst in SUSPICIOUS_ATTEMPTS:
        reached = ping(net, src, dst)
        attempts.append({
            "repeat": repeat, "mode": mode, "source": src,
            "destination": dst, "ping_reached": int(reached),
        })
        print(f"  {src} -> {dst}: {'REACHED' if reached else 'BLOCKED'}")

    observed_counts = packet_counters()
    if mode == "adaptive":
        # OVS datapath counters may be asynchronous. Poll for up to 2 seconds
        # instead of interpreting the first immediate read as definitive.
        for _ in range(10):
            deltas = {
                pair: max(0, observed_counts[pair] - baseline_counts[pair])
                for pair in observed_counts
            }
            if all(deltas[pair] > 0 for pair in SUSPICIOUS_ATTEMPTS):
                break
            time.sleep(0.2)
            observed_counts = packet_counters()
        (folder / f"debug_flows_observed_{repeat}.txt").write_text(
            ofctl("dump-flows") + "\n", encoding="utf-8")
        (folder / f"debug_counters_observed_{repeat}.json").write_text(
            json.dumps({f"{s}->{d}": n for (s, d), n in sorted(observed_counts.items())}, indent=2) + "\n",
            encoding="utf-8")
        print("Monitor: baseline -> observed (delta) for pc1:", flush=True)
        for dst in HOSTS:
            if dst == "pc1":
                continue
            pair = ("pc1", dst)
            print(f"  pc1 -> {dst}: {baseline_counts[pair]} -> "
                  f"{observed_counts[pair]} (+{deltas[pair]})", flush=True)
    write_telemetry(telemetry, repeat, mode, "after_attempts", observed_counts)

    if mode == "adaptive":
        baseline_graph = observation_graph(baseline_counts)
        observed_graph = observation_graph(observed_counts)
        # The activity graph contains packets seen in THIS observation window.
        # The graph analysis still subtracts baseline edges, so repeat traffic
        # on pre-existing edges will not be mislabeled as novel graph edges.
        activity_graph = observation_graph(deltas)
        findings, candidates, new_edges = analyze_graphs(baseline_graph, activity_graph)
        nx_debug = {
            "baseline_pc1": {d: baseline_counts[("pc1", d)] for d in HOSTS if d != "pc1"},
            "observed_pc1": {d: observed_counts[("pc1", d)] for d in HOSTS if d != "pc1"},
            "activity_deltas_pc1": {d: deltas[("pc1", d)] for d in HOSTS if d != "pc1"},
            "new_edges": [list(e) for e in new_edges],
        }
        (folder / f"debug_detection_{repeat}.json").write_text(
            json.dumps(nx_debug, indent=2) + "\n", encoding="utf-8")
        detection_triggered = any(f.triggered for f in findings)
        risk_score = next(f.risk_score for f in findings if f.source == "pc1")
        novel_count = len(new_edges)
        if not detection_triggered:
            raise RuntimeError(
                "Adaptive heuristic did NOT trigger. Inspect debug_flows_baseline_1.txt, "
                "debug_flows_observed_1.txt and debug_detection_1.json inside the "
                "printed results folder. This is NOT a successful containment experiment."
            )
        policy_pairs = candidates
        print("New observed graph edges:", new_edges)
        print("Risk assessment:", [(f.source, f.risk_score, f.triggered) for f in findings])
        print("Graph-selected deny pairs:", policy_pairs)
        apply_ms = apply_policy(policy_pairs)

        import networkx as nx
        nx.write_graphml(baseline_graph, folder / f"graph_baseline_{repeat}.graphml")
        nx.write_graphml(observed_graph, folder / f"graph_observed_{repeat}.graphml")
        delta = observation_graph({e: deltas[e] for e in new_edges})
        nx.write_graphml(delta, folder / f"graph_new_edges_{repeat}.graphml")
        (folder / f"analysis_{repeat}.json").write_text(
            json.dumps({
                "risk_findings": [f.as_dict() for f in findings],
                "new_edges": [list(e) for e in new_edges],
                "denied_pairs": [list(e) for e in candidates],
            }, indent=2, ensure_ascii=False), encoding="utf-8",
        )

    # Measure EFFECT of policies by real ICMP connectivity checks, not by
    # graph reachability assumptions. The metrics are direct ping proxies.
    reach = {}
    for dst in HOSTS:
        if dst == "pc1":
            continue
        reach[dst] = ping(net, "pc1", dst)
        connectivity.append({
            "repeat": repeat, "mode": mode, "kind": "source_reachability",
            "source": "pc1", "destination": dst, "reached": int(reach[dst]),
        })

    legitimate_success = 0
    for src, dst in LEGITIMATE_SERVICES:
        ok = ping(net, src, dst)
        legitimate_success += int(ok)
        connectivity.append({
            "repeat": repeat, "mode": mode, "kind": "legitimate_service",
            "source": src, "destination": dst, "reached": int(ok),
        })

    (folder / f"flows_{mode}_{repeat}.txt").write_text(
        ofctl("dump-flows") + "\n", encoding="utf-8"
    )
    direct = sum(reach.values())
    critical = sum(int(reach[host]) for host in CRITICAL)
    print(
        f"Measured pc1 reachable hosts: {direct}/{len(HOSTS)-1}; "
        f"critical services: {critical}/{len(CRITICAL)}; "
        f"legitimate services: {legitimate_success}/{len(LEGITIMATE_SERVICES)}"
    )
    print(f"Policy pairs: {len(policy_pairs)}; OVS install time: {apply_ms:.2f} ms")
    return {
        "repeat": repeat,
        "mode": mode,
        "direct_reachable_hosts": direct,
        "total_other_hosts": len(HOSTS) - 1,
        "direct_reachable_critical_services": critical,
        "total_critical_services": len(CRITICAL),
        "legitimate_services_pass": legitimate_success,
        "legitimate_services_total": len(LEGITIMATE_SERVICES),
        "denied_host_pairs": len(policy_pairs),
        "installed_drop_rules": len(policy_pairs) * 2,
        "policy_install_ms": apply_ms,
        "graph_new_edges": novel_count,
        "pc1_risk_score": risk_score,
        "heuristic_triggered": int(detection_triggered),
    }


def give_results_to_user(folder):
    # Root owns the lab; make only the newly produced report files editable
    # by the invoking user when run with sudo.
    try:
        uid = int(os.environ.get("SUDO_UID", "-1"))
        gid = int(os.environ.get("SUDO_GID", "-1"))
        if uid >= 0 and gid >= 0:
            for path in [folder, *folder.rglob("*")]:
                os.chown(path, uid, gid)
    except (OSError, ValueError):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", type=int, default=1, help="Full 3-mode cycles (default: 1)")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Mininet needs root: sudo python3 experiment.py --repeats 1")
    if not 1 <= args.repeats <= 30:
        parser.error("--repeats must be between 1 and 30")
    if not Path("/usr/bin/ovs-ofctl").exists() and not command("which", "ovs-ofctl"):
        parser.error("ovs-ofctl is not available")

    base = Path(__file__).resolve().parent
    folder = base / "results" / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    folder.mkdir(parents=True)
    print("Results directory:", folder)
    net = Mininet(topo=ResearchTopology(), switch=OVSBridge,
                  controller=None, autoSetMacs=True)
    summary, connectivity, attempts, telemetry = [], [], [], []
    try:
        net.start()
        net.staticArp()
        command("ovs-vsctl", "set", "Bridge", BRIDGE, f"protocols={OF_PROTOCOL}")
        (folder / "environment.json").write_text(
            json.dumps({
                "date_local": datetime.now().isoformat(timespec="seconds"),
                "platform": command("uname", "-a"),
                "mininet": command("mn", "--version"),
                "openvswitch": command("ovs-ofctl", "--version").splitlines()[0],
                "graph_telemetry": "OVS IPv4 ICMP echo-request pair counters",
                "experiment_repeats": args.repeats,
                "scenario_order": list(MODES),
                "not_ransomware_infection": True,
            }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
        )
        for repeat in range(1, args.repeats + 1):
            for mode in MODES:
                summary.append(run_mode(net, mode, repeat, folder,
                                        connectivity, attempts, telemetry))
        save_csv(folder / "summary.csv", list(summary[0]), summary)
        save_csv(folder / "connectivity.csv",
                 ["repeat", "mode", "kind", "source", "destination", "reached"], connectivity)
        save_csv(folder / "probe_attempts.csv",
                 ["repeat", "mode", "source", "destination", "ping_reached"], attempts)
        save_csv(folder / "telemetry.csv",
                 ["repeat", "mode", "stage", "source", "destination", "icmp_echo_requests"], telemetry)
        if args.repeats > 1:
            aggregated = []
            for mode in MODES:
                subset = [r for r in summary if r["mode"] == mode]
                record = {"mode": mode, "samples": len(subset)}
                for metric in ("direct_reachable_hosts", "direct_reachable_critical_services",
                               "legitimate_services_pass", "policy_install_ms"):
                    values = [r[metric] for r in subset]
                    record[f"{metric}_mean"] = round(mean(values), 4)
                    record[f"{metric}_sample_sd"] = round(stdev(values), 4)
                aggregated.append(record)
            save_csv(folder / "summary_statistics.csv", list(aggregated[0]), aggregated)
        print("\n=== COMPARISON (OBSERVED DIRECT ICMP REACHABILITY) ===")
        for record in summary:
            print(
                f"Repeat {record['repeat']}  {record['mode']:<9} "
                f"reachable={record['direct_reachable_hosts']}/5 "
                f"critical={record['direct_reachable_critical_services']}/2 "
                f"legitimate={record['legitimate_services_pass']}/6"
            )
        print("\nCSV, OVS flow dumps and GraphML are in:", folder)
    except Exception as exc:
        # Preserve evidence from completed modes even if the adaptive phase fails.
        (folder / "ERROR.txt").write_text(f"{type(exc).__name__}: {exc}\n", encoding="utf-8")
        print(f"\nExperiment stopped: {exc}", flush=True)
        raise
    finally:
        if summary:
            save_csv(folder / "summary.csv", list(summary[0]), summary)
        if connectivity:
            save_csv(folder / "connectivity.csv",
                     ["repeat", "mode", "kind", "source", "destination", "reached"], connectivity)
        if attempts:
            save_csv(folder / "probe_attempts.csv",
                     ["repeat", "mode", "source", "destination", "ping_reached"], attempts)
        if telemetry:
            save_csv(folder / "telemetry.csv",
                     ["repeat", "mode", "stage", "source", "destination", "icmp_echo_requests"], telemetry)
        net.stop()
        give_results_to_user(folder)


if __name__ == "__main__":
    main()
