#!/usr/bin/env python3
"""Research Experiment v3: scripted detection quality + simulated lateral ICMP path.

Requires Ubuntu, Mininet, Open vSwitch and NetworkX. Uses ONLY Mininet hosts
connected to the program-owned s1 bridge. No malware or network exploitation.

The experimenter supplies a benign/positive label for each scenario. A 'positive'
means a simulated lateral-pattern label, not ground-truth ransomware detection.

Run: sudo python3 experiment.py --repeats 1
"""

import argparse
import csv
from datetime import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import time
from statistics import mean, stdev

import networkx as nx
from mininet.net import Mininet
from mininet.node import OVSBridge
from mininet.topo import Topo

from graph_engine import (
    CRITICAL, HOSTS, LEGITIMATE_SERVICES, WORKSTATIONS,
    analyze_graphs, observation_graph, static_denied_pairs,
)
from scenario_model import SCENARIOS, confusion_counts

BRIDGE = "s1"
OPENFLOW = "OpenFlow13"
MONITOR_PRIORITY = 120
DROP_PRIORITY = 400
MODES = ("none", "static", "adaptive")


class ResearchTopology(Topo):
    def build(self):
        switch = self.addSwitch(BRIDGE)
        for name, ip in HOSTS.items():
            host = self.addHost(name, ip=f"{ip}/24")
            self.addLink(host, switch)


def command(*parts):
    try:
        return subprocess.check_output(parts, stderr=subprocess.STDOUT, text=True).strip()
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"Command failed: {' '.join(parts)}\n{exc.output}") from exc


def ofctl(action, *parts):
    return command("ovs-ofctl", "-O", OPENFLOW, action, BRIDGE, *parts)


def add_flow(flow):
    ofctl("add-flow", flow)


def reset_flow_table():
    """All rules belong to the lab-owned Mininet bridge; no physical interfaces."""
    ofctl("del-flows")
    add_flow("priority=0,actions=NORMAL")
    for src, src_ip in HOSTS.items():
        for dst, dst_ip in HOSTS.items():
            if src != dst:
                add_flow(
                    f"priority={MONITOR_PRIORITY},icmp,icmp_type=8,"
                    f"nw_src={src_ip},nw_dst={dst_ip},actions=NORMAL"
                )


def read_counters():
    """Each directed ICMP echo-request pair has its own real OVS packet counter."""
    dump = ofctl("dump-flows")
    by_ip = {ip: host for host, ip in HOSTS.items()}
    expected = {(a, b) for a in HOSTS for b in HOSTS if a != b}
    counters = {pair: 0 for pair in expected}
    seen = set()
    for line in dump.splitlines():
        if not re.search(rf"(?:^|[, ])priority={MONITOR_PRIORITY}(?=,|\s)", line):
            continue
        src = re.search(r"\bnw_src=(\d+\.\d+\.\d+\.\d+)\b", line)
        dst = re.search(r"\bnw_dst=(\d+\.\d+\.\d+\.\d+)\b", line)
        count = re.search(r"\bn_packets=(\d+)\b", line)
        if not all((src, dst, count)):
            raise RuntimeError("Invalid monitor OVS flow: " + line)
        pair = (by_ip.get(src.group(1)), by_ip.get(dst.group(1)))
        if pair in expected:
            seen.add(pair)
            counters[pair] = int(count.group(1))
    missing = expected - seen
    if missing:
        raise RuntimeError(f"Missing {len(missing)} OVS monitor flows: {sorted(missing)[:5]}")
    return counters


def ping(net, src, dst):
    """Run one ICMP echo inside a Mininet namespace. No external destinations."""
    assert src in HOSTS and dst in HOSTS and src != dst
    raw = net.get(src).cmd(f"ping -n -c 1 -W 1 {HOSTS[dst]}")
    match = re.search(r"\b(\d+)\s+(?:packets\s+)?received\b", raw)
    if match is None:
        raise RuntimeError(f"Unexpected ping output {src}->{dst}:\n{raw}")
    return int(match.group(1)) > 0


def train_baseline(net):
    for src, dst in LEGITIMATE_SERVICES:
        if not ping(net, src, dst):
            raise RuntimeError(f"Baseline approved service unavailable: {src}->{dst}")
    for retry in range(8):
        counts = read_counters()
        missing = [e for e in LEGITIMATE_SERVICES if counts[e] == 0]
        if not missing:
            return counts
        if retry < 7:
            time.sleep(0.25)
            for src, dst in missing:
                if not ping(net, src, dst):
                    raise RuntimeError(f"Baseline retry failed: {src}->{dst}")
    raise RuntimeError(f"OVS counters did not stabilize for approved services: {missing}")


def observe_window(baseline, expected_pairs, folder, prefix):
    """Require evidence of observed ICMP for each generated scripted probe.

    This wait is not a detector deployed in real-time; it is an experimental
    consistency check for accounting data and should NOT be omitted from timing notes.
    """
    started = time.perf_counter()
    observed = read_counters()
    for index in range(11):
        delta = {e: max(0, observed[e] - baseline[e]) for e in observed}
        missing = [e for e in expected_pairs if delta[e] <= 0]
        if not missing:
            break
        if index == 10:
            break
        time.sleep(0.2)
        observed = read_counters()
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    (folder / f"{prefix}_ovs_flows_observed.txt").write_text(
        ofctl("dump-flows") + "\n", encoding="utf-8"
    )
    (folder / f"{prefix}_counters.json").write_text(
        json.dumps({f"{a}->{b}": {"baseline": baseline[(a,b)],
                                "observed": observed[(a,b)],
                                "delta": delta[(a,b)]}
                    for a, b in sorted(observed)}, indent=2) + "\n", encoding="utf-8"
    )
    if missing:
        raise RuntimeError(
            f"OVS counters missing generated ICMP probes for {missing}. "
            f"Check {prefix}_ovs_flows_observed.txt and {prefix}_counters.json. "
            "This run must NOT be interpreted as valid detection-quality evidence."
        )
    return delta, observed, elapsed_ms


def block_pairs(pairs):
    started = time.perf_counter()
    for first, second in pairs:
        for src, dst in ((first, second), (second, first)):
            add_flow(
                f"priority={DROP_PRIORITY},ip,nw_src={HOSTS[src]},"
                f"nw_dst={HOSTS[dst]},actions=drop"
            )
    return round((time.perf_counter() - started) * 1000, 2)


def save_csv(path, records):
    if not records:
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows(records)


def dump_telemetry(repeat, scenario, mode, stage, counters, output):
    for (source, destination), count in sorted(counters.items()):
        if count > 0:
            output.append({
                "repeat": repeat, "scenario": scenario,
                "mode": mode, "stage": stage, "source": source,
                "destination": destination, "icmp_echo_requests": count,
            })


def check_chain(net, scenario, repeat, mode, phase, connectivity):
    if scenario.chain is None:
        return ""
    outcomes = []
    for src, dst in scenario.chain:
        ok = ping(net, src, dst)
        outcomes.append(ok)
        connectivity.append({
            "repeat": repeat, "scenario": scenario.slug, "mode": mode,
            "phase": phase, "kind": "independent_chain_hop",
            "source": src, "destination": dst, "reached": int(ok),
        })
    # Both direct pings work. This DOES NOT demonstrate packet forwarding through
    # an intermediate host, privilege escalation, or successful host compromise.
    return int(all(outcomes))


def run_case(net, repeat, scenario, mode, folder, probes, connectivity, telemetry):
    identifier = f"r{repeat}_{scenario.slug}_{mode}"
    print(f"\n=== REPEAT {repeat} | {scenario.slug.upper()} | {mode.upper()} ===", flush=True)
    reset_flow_table()
    pairs = []
    install_ms = 0.0
    if mode == "static":
        pairs = static_denied_pairs()
        install_ms = block_pairs(pairs)

    baseline = train_baseline(net)
    dump_telemetry(repeat, scenario.slug, mode, "baseline", baseline, telemetry)
    (folder / f"{identifier}_ovs_flows_baseline.txt").write_text(
        ofctl("dump-flows") + "\n", encoding="utf-8"
    )
    print("Baseline approved services: 6/6 confirmed in OVS counters")

    scenario_started = time.perf_counter()
    attempt_outcomes = []
    for src, dst in scenario.probes:
        reached = ping(net, src, dst)
        attempt_outcomes.append(reached)
        probes.append({
            "repeat": repeat, "scenario": scenario.slug, "label": scenario.label,
            "mode": mode, "source": src, "destination": dst,
            "initial_probe_reached": int(reached),
        })
        print(f"  {src} -> {dst}: {'REACHED' if reached else 'BLOCKED'}")

    chain_before = check_chain(net, scenario, repeat, mode, "before_policy", connectivity)

    detected = ""  # Not measured for none/static; do not count as false negatives.
    risk = ""
    novel_count = ""
    poll_ms = ""
    triggered_hosts = []
    candidates = []
    if mode == "adaptive":
        delta, observed, poll_ms = observe_window(
            baseline, set(scenario.probes), folder, identifier
        )
        dump_telemetry(repeat, scenario.slug, mode, "after_probes", observed, telemetry)
        baseline_graph = observation_graph(baseline)
        activity_graph = observation_graph(delta)
        findings, candidates, new_edges = analyze_graphs(baseline_graph, activity_graph)
        detected = int(any(f.triggered for f in findings))
        triggered_hosts = [f.source for f in findings if f.triggered]
        risk = next(f.risk_score for f in findings if f.source == "pc1")
        novel_count = len(new_edges)
        nx.write_graphml(baseline_graph, folder / f"{identifier}_baseline.graphml")
        nx.write_graphml(activity_graph, folder / f"{identifier}_activity.graphml")
        (folder / f"{identifier}_analysis.json").write_text(
            json.dumps({
                "scenario_label": scenario.label,
                "new_edges": new_edges,
                "graph_findings": [f.as_dict() for f in findings],
                "denied_pairs": candidates,
                "note": "Graph edges reflect ICMP echo requests, not proven compromise.",
            }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"  Graph new edges: {new_edges}")
        print(f"  Risk scores: {[(f.source, f.risk_score) for f in findings]}")
        print(f"  Alert: {bool(detected)} | deny pairs: {candidates}")
        pairs = candidates
        install_ms = block_pairs(pairs)
    else:
        # Still keep physical OVS snapshot for cross-mode auditing.
        (folder / f"{identifier}_ovs_flows_observed.txt").write_text(
            ofctl("dump-flows") + "\n", encoding="utf-8"
        )

    # This includes executing scripted pings, monitoring/polling and policy
    # installation: it is NOT latency measured from an actual compromise.
    scenario_to_policy_ms = (
        round((time.perf_counter() - scenario_started) * 1000, 2)
        if mode == "adaptive" and int(detected) else ""
    )

    direct_outcomes = {}
    for dst in HOSTS:
        if dst == "pc1":
            continue
        ok = ping(net, "pc1", dst)
        direct_outcomes[dst] = int(ok)
        connectivity.append({
            "repeat": repeat, "scenario": scenario.slug, "mode": mode,
            "phase": "after_policy", "kind": "direct_from_pc1",
            "source": "pc1", "destination": dst, "reached": int(ok),
        })

    approved_ok = 0
    for src, dst in LEGITIMATE_SERVICES:
        ok = ping(net, src, dst)
        approved_ok += int(ok)
        connectivity.append({
            "repeat": repeat, "scenario": scenario.slug, "mode": mode,
            "phase": "after_policy", "kind": "approved_service",
            "source": src, "destination": dst, "reached": int(ok),
        })

    workflow_ok = ""
    if scenario.slug == "benign_diagnostics":
        # An authorized administrator can require novel ICMP destinations.
        # Unlike the fixed six service pairs, these represent legitimately
        # desired activity that a naive detector can accidentally disrupt.
        workflow_ok = 0
        for src, dst in scenario.probes:
            ok = ping(net, src, dst)
            workflow_ok += int(ok)
            connectivity.append({
                "repeat": repeat, "scenario": scenario.slug, "mode": mode,
                "phase": "after_policy", "kind": "authorized_diagnostic",
                "source": src, "destination": dst, "reached": int(ok),
            })

    chain_after = check_chain(net, scenario, repeat, mode, "after_policy", connectivity)
    (folder / f"{identifier}_ovs_flows_final.txt").write_text(
        ofctl("dump-flows") + "\n", encoding="utf-8"
    )

    result = {
        "repeat": repeat,
        "scenario": scenario.slug,
        "scenario_label": scenario.label,
        "scenario_positive": int(scenario.positive),
        "mode": mode,
        "detected": detected,
        "pc1_risk_score": risk,
        "new_observed_graph_edges": novel_count,
        "triggered_hosts": ";".join(triggered_hosts),
        "pc1_direct_reachable": sum(direct_outcomes.values()),
        "pc1_direct_total": len(HOSTS) - 1,
        "pc1_critical_reachable": sum(direct_outcomes[dst] for dst in CRITICAL),
        "pc1_critical_total": len(CRITICAL),
        "approved_services_pass": approved_ok,
        "approved_services_total": len(LEGITIMATE_SERVICES),
        "benign_diagnostics_pass": workflow_ok,
        "benign_diagnostics_total": len(scenario.probes) if scenario.slug == "benign_diagnostics" else "",
        "chain_two_independent_hops_before": chain_before,
        "chain_two_independent_hops_after": chain_after,
        "denied_host_pairs": len(pairs),
        "installed_drop_rules": 2 * len(pairs),
        "policy_install_ms": install_ms,
        "ovs_counter_wait_ms": poll_ms,
        "scenario_start_to_policy_ms": scenario_to_policy_ms,
    }
    print(
        f"  RESULT: alert={detected if detected != '' else 'not_measured'} "
        f"reachable={result['pc1_direct_reachable']}/5 "
        f"critical={result['pc1_critical_reachable']}/2 "
        f"approved={approved_ok}/6 "
        f"diagnostics={workflow_ok if workflow_ok != '' else 'n/a'} "
        f"chain(before/after)={chain_before}/{chain_after} "
        f"rules={result['installed_drop_rules']} "
        f"install={install_ms}ms",
        flush=True,
    )
    return result


def write_partial(folder, results, probes, connectivity, telemetry):
    save_csv(folder / "summary.csv", results)
    save_csv(folder / "probe_attempts.csv", probes)
    save_csv(folder / "connectivity.csv", connectivity)
    save_csv(folder / "telemetry.csv", telemetry)


def write_reports(folder, results, repeats):
    quality = confusion_counts(results)
    (folder / "detection_quality.json").write_text(
        json.dumps(quality, indent=2) + "\n", encoding="utf-8"
    )
    rows = []
    for scenario in SCENARIOS:
        for mode in MODES:
            subset = [r for r in results if r["scenario"] == scenario.slug and r["mode"] == mode]
            item = {"scenario": scenario.slug, "mode": mode, "runs": len(subset)}
            for field in (
                "pc1_direct_reachable", "pc1_critical_reachable",
                "approved_services_pass", "policy_install_ms",
            ):
                numbers = [float(r[field]) for r in subset]
                item[f"{field}_mean"] = round(mean(numbers), 3)
                item[f"{field}_sample_sd"] = round(stdev(numbers), 3) if len(numbers) > 1 else ""
            rows.append(item)
    save_csv(folder / "summary_statistics.csv", rows)
    print("\n=== DETECTION QUALITY: ADAPTIVE ONLY (SCRIPTED LABELS) ===")
    print(f"TP={quality['TP']} FP={quality['FP']} TN={quality['TN']} FN={quality['FN']}")
    print(f"Scripted detection rate (TPR): {quality['scenario_detection_rate_TPR']}")
    print(f"Scripted false-positive rate (FPR): {quality['scenario_false_positive_rate_FPR']}")
    print("These are NOT ransomware detection rates in the real world.")
    print("\n=== SUMMARY BY SCENARIO AND MODE ===")
    for row in results:
        print(
            f"r{row['repeat']} {row['scenario']:<20} {row['mode']:<8} "
            f"alert={str(row['detected']):<3} "
            f"reachable={row['pc1_direct_reachable']}/5 "
            f"approved={row['approved_services_pass']}/6"
        )
    print("\nCSV, GraphML and OVS flow snapshots saved at:", folder)


def give_user_files(folder):
    try:
        uid = int(os.environ.get("SUDO_UID", "-1"))
        gid = int(os.environ.get("SUDO_GID", "-1"))
        if uid >= 0 and gid >= 0:
            for path in [folder.parent, folder, *folder.rglob("*")]:
                os.chown(path, uid, gid)
    except (OSError, ValueError):
        pass


def main():
    parser = argparse.ArgumentParser(description="Safe Mininet/OVS v3 research experiment")
    parser.add_argument("--repeats", type=int, default=1, help="Repeat all four scenarios × three modes")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run as root: sudo python3 experiment.py --repeats 1")
    if not 1 <= args.repeats <= 20:
        parser.error("--repeats must be between 1 and 20")
    if subprocess.call(["which", "ovs-ofctl"], stdout=subprocess.DEVNULL) != 0:
        parser.error("Open vSwitch ovs-ofctl not found")

    folder = Path(__file__).resolve().parent / "results" / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    folder.mkdir(parents=True)
    print("Results directory:", folder, flush=True)
    (folder / "environment.json").write_text(
        json.dumps({
            "created": datetime.now().isoformat(timespec="seconds"),
            "os": command("uname", "-a"),
            "mininet_version": command("mn", "--version"),
            "openvswitch_version": command("ovs-ofctl", "--version").splitlines()[0],
            "scenarios": [{"slug": s.slug, "label": s.label, "probes": s.probes}
                          for s in SCENARIOS],
            "modes": MODES,
            "repeats": args.repeats,
            "ground_truth": "Experimenter-authored safe scenario labels, NOT verified malware",
            "telemetry": "ICMPv4 echo-request per-pair OpenFlow counters only",
            "limits": [
                "No ransomware, exploitation or actual host compromise",
                "No real TCP/UDP service tests or real DNS service",
                "No continuous online detector, no external networks",
                "Two-hop check is two independent pings, not pivoting through pc2",
                "Alert can occur after first probe succeeded",
            ],
        }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    results, probes, connectivity, telemetry = [], [], [], []
    net = None
    try:
        net = Mininet(topo=ResearchTopology(), switch=OVSBridge,
                      controller=None, autoSetMacs=True)
        net.start()
        net.staticArp()
        command("ovs-vsctl", "set", "Bridge", BRIDGE, f"protocols={OPENFLOW}")
        for repeat in range(1, args.repeats + 1):
            for scenario in SCENARIOS:
                for mode in MODES:
                    result = run_case(net, repeat, scenario, mode, folder,
                                      probes, connectivity, telemetry)
                    results.append(result)
                    write_partial(folder, results, probes, connectivity, telemetry)
        write_reports(folder, results, args.repeats)
    except BaseException as exc:
        (folder / "ERROR.txt").write_text(
            f"Incomplete run: {type(exc).__name__}: {exc}\n"
            "Do not report incomplete mode/scenario results as successful.\n",
            encoding="utf-8",
        )
        write_partial(folder, results, probes, connectivity, telemetry)
        raise
    finally:
        if net is not None:
            net.stop()
        give_user_files(folder)


if __name__ == "__main__":
    main()
