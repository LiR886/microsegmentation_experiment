# Adaptive Graph-Based Microsegmentation — Experiment v3

**Safe detection-quality and lateral-pattern experiment on Mininet + Open vSwitch.**

This is a new project folder. **Do not overwrite your successful `microsegmentation_experiment_v2_2` or its `results` directory.**

## Purpose

Extend the proven v2.2 model by assessing **alert quality under scripted, researcher-labeled scenarios**, and by verifying whether OVS rules interrupt a **two-hop sequence of separately initiated ICMP probes**. The approach keeps the **same six hosts**, OVS OpenFlow 1.3 priority rules, NetworkX analysis, and pairwise ICMP telemetry from v2.2.

**Crucial interpretation:** Nothing in this project infects a host, compromises an account, pivots traffic through another host, uses ransomware, or detects actual malware. Scenario labels reflect researcher intent, **not independently verified malicious behavior**. The `lateral_chain` scenario tests `pc1 -> pc2` AND `pc2 -> database` using separate ping commands, not a real routed/pivoting lateral move. A successful alert does **not** prove ransomware detection. As in v2.2, only ICMP echo requests are monitored; the `dns` name is a mock host, not a running DNS service.

## Experiment design

Four scenarios; run each under three policy modes (12 distinct cases per repeat):

| Scenario | Researcher label | Generated ICMP requests | Question |
|---|---|---|---|
| `normal_activity` | benign | six known/approved service pairs | Does normal authorized activity trigger false alarms? |
| `benign_diagnostics` | benign | `pc1->pc2`, `pc1->pc3`, `pc1->database` | Does authorized *new* diagnostic activity trigger a false alarm/disrupt a legitimate workflow? |
| `lateral_chain` | simulated positive | `pc1->pc2`, `pc2->database`, `pc1->pc3` | Do two separately tested hops remain accessible after the policy? |
| `critical_access` | simulated positive | `pc1->pc2`, `pc1->pc3`, `pc1->database` | Can OVS deny a new direct route to a critical resource? |

**NOTE:** Benign diagnostics deliberately match the same ICMP edge pattern as the critical-access scenario. A detector looking only at these observations cannot distinguish their different intent. This is an intentional experimental limitation and likely causes false positives; don't adjust the labels to make accuracy look better. The `lateral_chain` scenario deliberately has fewer novel destinations on each source and may cause a false negative.

Policy modes:
- `none`: No additional blocks.
- `static`: Fixed bidirectional workstation-peer blocks installed before any probes.
- `adaptive`: Uses exactly the **same v2.2** graph novelty heuristic (new edges, score threshold 5) to select new bidirectional IPv4 drop pairs **after** observing the scenario. It is not an always-on detector.

## Prerequisites: Ubuntu Linux workstation

Requires an installation where `sudo mn --switch ovsbr --controller none --test pingall` already worked. Tested offline here: Python syntax compilation + pure Python unit tests. **Live Ubuntu Mininet/OVS run must be performed by you.**

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch python3-networkx iputils-ping unzip
```

Do not run other Mininet projects simultaneously. The program owns and resets the OpenFlow table on a Mininet-created bridge named `s1`. Do not run it on a host with an unrelated existing OVS bridge `s1`.

## Running on Ubuntu

First download and unzip `microsegmentation_experiment_v3.zip`. Assuming it is in `~/Downloads`:

```bash
cd ~/Desktop
unzip ~/Downloads/microsegmentation_experiment_v3.zip
cd microsegmentation_experiment_v3
python3 -m unittest discover -s tests -v
```

Run the real network test:

```bash
sudo mn -c
sudo python3 experiment.py --repeats 1
```

Only when the single-repeat test finishes correctly:

```bash
sudo python3 experiment.py --repeats 5
```

`sudo mn -c` deletes other Mininet lab state as well; run it only when you are not using another Mininet session.

The script saves results to `results/YYYYMMDD_HHMMSS_microseconds/` and stops Mininet in a `finally` block even if a scenario fails. If it raises an error, consult the `ERROR.txt` in that run; **don't treat that incomplete run as a successful result**. It intentionally fails if ICMP monitoring evidence is missing.

## Outputs

- `summary.csv`: all per-repeat scenario×mode observations, including `detected` (blank for none/static), `pc1_direct_reachable`, `pc1_critical_reachable`, `approved_services_pass`, `benign_diagnostics_pass`, `chain_two_independent_hops_before/after`, rule counts and timing.
- `summary_statistics.csv`: mean and sample standard deviation for selected per-scenario/per-mode metrics.
- `detection_quality.json`: TP, FP, TN, FN, TPR, FPR, precision, specificity, calculated **only** for `adaptive` using scripted scenario labels.
- `probe_attempts.csv`: results for the initial scenario ICMP tests.
- `connectivity.csv`: separately verified reachability, authorized diagnostics and paired hop checks.
- `telemetry.csv`: baseline and observed OVS monitor packet counts for the adaptive regime, baseline counts for the other modes.
- `r*_..._analysis.json`, `r*_..._baseline.graphml`, `r*_..._activity.graphml`: graph evidence from adaptive runs.
- `r*_..._ovs_flows_*.txt`, `r*_..._counters.json`: actual OVS OpenFlow rules / packet counts.
- `environment.json`: setup, scenario labels and methodological limits.
- `ERROR.txt` only if the run failed; CSVs may then be partial.

Quick access to your most recent results:

```bash
cd ~/Desktop/microsegmentation_experiment_v3
LATEST=$(ls -td results/*/ | head -n 1)
cat "${LATEST}detection_quality.json"
head -n 15 "${LATEST}summary.csv"
```

Optional charts (requires `python3-matplotlib`):

```bash
sudo apt install -y python3-matplotlib
python3 plot_results.py "$LATEST"
```

## Metrics and exact limitations

- `detected`: graph heuristic fired at least once for this scenario (`adaptive` only), based on OVS ICMP echo-request edges.
- TP/FP/TN/FN: **scripted-pattern** alert counts. They do not estimate the detector's actual ransomware sensitivity/specificity.
- Direct reachable: number of destinations (out of 5) accepting one ICMP ping from `pc1` **after** policy enforcement. This is not infected-host count.
- Critical reachable: number of the two critical hosts reachable from `pc1` by direct ICMP ping.
- `approved_services_pass`: number of six predetermined baseline pairs able to complete ICMP pings. This does not establish production application availability.
- `benign_diagnostics_pass`: number of **three additional authorized diagnostic tests** still possible *after* the policy; important because baseline 6/6 alone can conceal false-positive disruption.
- `chain_two_independent_hops_*`: whether both `pc1->pc2` and `pc2->database` separately respond to ICMP. It is **not** a verified multi-hop traversal, pivot or successful infection.
- `policy_install_ms`: wall-clock time for sequential `ovs-ofctl add-flow` calls; doesn't measure time to detect an actual compromise.
- `ovs_counter_wait_ms`: time spent waiting for OVS stats to show generated ICMP probes.
- `scenario_start_to_policy_ms`: from first scripted probe through policy installation for triggered adaptive cases; **not** an attack-to-containment latency and includes ping overhead.

Not controlled here: threshold tuning, varied topology sizes, stochastic workloads, source randomization, alternative policies on identical alert windows, actual TCP/UDP session behavior, dynamic baseline learning, or validation against ransomware traces.

## Interpretation questions

1. Does novel, *authorized* diagnostic traffic create false positives?
2. Does a successful block reduce ICMP reachability to critical resources without disrupting the original six approved pairs?
3. Can a sparse two-hop probe sequence evade a single-source novelty threshold (false negative), while static peer isolation still blocks its first hop?
4. Does static policy block workstation peer probes *before* observation, unlike adaptive after observation?
5. Are both independently measured hops of the mock `pc1 -> pc2 -> database` chain available after applying each policy?
6. Is the heuristic distinguishable from an intentional classifier if malicious and benign scenarios produce identical ICMP edges? **No.**

Refer to `RESEARCH_NOTES_UA.md` for Ukrainian-language interpretation.
