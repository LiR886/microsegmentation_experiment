# Adaptive Graph-Based Microsegmentation — Research Experiment v2

## What is measured

The project creates **six real Mininet network namespaces** connected by a genuine Open vSwitch bridge (`s1`). The program installs **real OpenFlow 1.3 forwarding and blocking rules**. It compares three modes:

1. `none`: all known hosts can communicate directly (no extra segmentation).
2. `static`: workstation-to-workstation IPv4 traffic is blocked by a fixed policy **before** the suspicious test probes.
3. `adaptive`: a graph is formed from OVS-monitored ICMP echo requests, compared to a baseline, and the graph algorithm installs targeted IPv4 drop rules for newly observed, unauthorized connections from flagged hosts.

A fake workstation (`pc1`) sends **safe, controlled ICMP echo requests** to `pc2`, `pc3`, and `database`. There is no ransomware, exploit, infection, or real lateral movement. The heuristic is research scaffolding and is **not a validated attack detector**.

Only ICMPv4 echo requests are observed and used to infer directed initiation. Policies themselves block bidirectional IPv4 traffic between selected pairs. Other protocols / attack paths have not been validated. The `dns` host is a mock address, **not an actual DNS daemon**. A host pinging another host is *direct reachability*, not successful compromise; the term `direct_reachable_hosts` is a **connectivity proxy**, not a measurement of infected hosts.

## Requirements

Ubuntu with Mininet and Open vSwitch already working (you previously verified `sudo mn --switch ovsbr --controller none --test pingall`).

```bash
sudo apt update
sudo apt install -y python3-networkx mininet openvswitch-switch iputils-ping
```

## Run from this folder

```bash
cd ~/Desktop/microsegmentation_experiment_v2
python3 -m unittest discover -s tests -v
sudo mn -c
sudo python3 experiment.py --repeats 1
```

For repeated measurements:

```bash
sudo python3 experiment.py --repeats 5
```

Only use the experiment on a lab workstation and without other active Mininet projects, because the program resets flows on its own `s1` bridge. The `sudo mn -c` cleanup also affects any other active Mininet labs on the host. **Do not run `mn -c` while another Mininet lab is in use.**

## Expected qualitative results (NOT guaranteed observations)

- `none`: `pc1` can ping 5 other hosts, including 2 critical services.
- `static`: `pc1` can ping `dns`, `fileserver`, and `database` (3 hosts); workstation peers are blocked.
- `adaptive`: new edges from `pc1` to `pc2`, `pc3`, and `database` trigger the graph heuristic; those three pairs get OVS drop rules. `pc1` can still ping `dns` and `fileserver` (2 hosts), with all six baseline permitted service pairs remaining available.

The adaptive policy still leaves `pc1 -> fileserver` open by design. This is a limitation of using the configured service allowlist, **not proof that file services would be safe from ransomware**.

## Evidence produced

Each full run creates a timestamped `results/YYYYMMDD_HHMMSS_microseconds/` directory:

- `environment.json`: experiment date, Mininet and OVS versions, ordered modes and telemetry limitations.
- `summary_statistics.csv` (only for multiple repeats): means and sample standard deviations by mode.
- `summary.csv`: observed direct reachability, critical services reachable, legitimate service availability, number of drop rules, and one-off rule installation duration.
- `connectivity.csv`: actual post-policy ICMP outcomes for each tested pair.
- `probe_attempts.csv`: simulated probe outcomes for each policy mode.
- `telemetry.csv`: observed ICMP echo-request packet counters parsed from OVS.
- `graph_baseline_N.graphml`: observed baseline directed graph.
- `graph_observed_N.graphml`: directed graph after simulated probe activity.
- `graph_new_edges_N.graphml`: edges that appeared after the controlled probes.
- `flows_MODE_N.txt`: actual OpenFlow tables.
- `analysis_N.json`: risk scores, new graph edges, selected denied pairs.

`policy_install_ms` measures how long the local Python process took to add the policy rules. It does **not** measure full detection latency, actual ransomware containment time, or application availability. Single-run times should not be used as statistically meaningful results.

## Architecture

`experiment.py` -> Mininet hosts -> OVS bridge + OpenFlow telemetry -> `graph_engine.py` (NetworkX directed graph and differential analysis) -> new drop rules on OVS -> actual ICMP reachability checks -> CSV/GraphML outputs.

## Troubleshooting

- `ModuleNotFoundError: networkx`: `sudo apt install python3-networkx`.
- Error with missing OVS monitor flows: share the full terminal output plus `sudo ovs-ofctl -O OpenFlow13 dump-flows s1` if the lab is still running.
- If a run errors, the `finally` block calls `net.stop()`; then `sudo mn -c` before retrying.
- No browser, UI, external SDN controller, or separate VM is required.

## v2.1: adaptive monitor troubleshooting (2026-11-01)

If v2 produced `Adaptive heuristic did NOT trigger`, use this release. Changes:

- Saves complete OpenFlow tables and per-pair packet counts both before and after probes.
- Calculates **packet counter differences within the observation window**, rather than relying only on an instantaneous cumulative reading. Graph novelty is still checked against the baseline graph, so pre-existing edges are not automatically classified as novel.
- Re-reads OVS counters for up to 2 seconds to account for asynchronous counter updates.
- Prints `pc1` pair counts to stdout.
- Saves `ERROR.txt` and partial `summary.csv`, `telemetry.csv`, `probe_attempts.csv` even if a mode raises an exception.
- Does not force a positive detection: if expected test traffic is not reflected in OVS, the run stops and diagnostic files are preserved.

### Running on Ubuntu (keep the original v2 folder)

```
cd ~/Desktop/microsegmentation_experiment_v2_1
python3 -m unittest discover -s tests -v
sudo mn -c
sudo python3 experiment.py --repeats 1
```

If it still fails, share the adaptive monitor lines on terminal, `results/<latest>/debug_detection_1.json`, and the `priority=120` flow lines in `debug_flows_observed_1.txt`.

Note: this patch is unit-tested but has **not been executed in a live Mininet/OVS environment** by its author. It is not evidence of a successful experiment until checked on your Linux host.

## v2.2 — baseline stabilization before scientific repeats

The v2.1 run could report approved service flows as "new edges" because the
OpenFlow monitor initially showed zero packets immediately after successful
training pings. v2.2 waits for nonzero counters on **all six approved service
pairs**, retrying their benign ICMP probes where needed. If the baseline never
stabilizes, the experiment fails explicitly instead of using an invalid baseline.
This does not make the ICMP heuristic a ransomware detector.

Run: `sudo python3 experiment.py --repeats 1`, check `New observed graph edges`
(preferably only pc1->pc2, pc1->pc3, pc1->database), and then run 5 repeats.

Install: unzip this archive as its own folder; do not replace your v2.1 folder.
