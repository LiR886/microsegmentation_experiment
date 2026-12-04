# Adaptive Network Microsegmentation Based on Graph Analysis

Source code and primary experimental results for the master's thesis by Yelyzaveta Ryzha, "Adaptive network microsegmentation for preventing ransomware lateral movement based on graph analysis" (in Ukrainian: «Адаптивна мікросегментація мережі для запобігання lateral movement ransomware на основі графового аналізу»).

The prototype builds a graph of connections between hosts, selects blocking rules for the Open vSwitch software switch and verifies their effect with probe connections and rule counters in a Mininet virtual network. Separate modules evaluate the same policy modes on recorded traffic from the CICIDS2017 and LANL 2015 datasets.

## Mapping to the experiments in the thesis

| Experiment | What it tests | Code | Results |
|---|---|---|---|
| E1 | OpenFlow rule priorities: can a general DROP and an exact exception coexist in one table | `src/e1_openflow_priority` (reconstructed code, see below) | `results/e1_openflow_priority/live_20261204T191731Z` |
| E2 | v2 ICMP series: does the adaptive mode restrict access without breaking allowed traffic (versions v2, v2.1, v2.2) | `src/e2_icmp_prototype_v2`, `src/e2_icmp_prototype_v2_1`, `src/e2_icmp_prototype_v2_2` | `results/e2_icmp_v2`, `results/e2_icmp_v2_1`, `results/e2_icmp_v2_2` |
| E3 | v3 ICMP series: detection quality of the heuristic, 4 scenarios × 3 modes × 5 repeats | `src/e3_icmp_heuristic_v3` | `results/e3_icmp_v3` |
| E4 | exact rules on TCP: risky chain h1 → h2 → h3 → h6 (ports 22, 445, 5985) and allowed connection h4 → h2 | `src/e4_e7_e8_mininet_tcp_lanl` (`experiment_ch4.py`, `probe.py`, `caldera/`) | screenshots `docs/screenshots/e4_tcp_caldera_20261101` (TCP probes, connected Caldera agents) |
| E5 | offline series: 5 modes on 25 combinations | `src/e5_held_out_study` (reconstructed code, see below) | `results/e5_held_out_offline/reconstructed_20261204`, live run `results/e5_held_out_live/live_20261204T192911Z` |
| E6 | CICIDS2017: policy modes in 15-minute windows after the infiltration alert | `src/e6_cicids2017_temporal` | `results/e6_cicids2017` |
| E7 | LANL 2015: policy modes on events of a large enterprise network | `src/e4_e7_e8_mininet_tcp_lanl` (`lanl_pipeline.py`) | `results/e7_lanl2015`, photos `docs/photos/e7_lanl_pipeline_20261103` |
| E8 | replay of a rule derived from LANL 2015 data in the switch | `src/e4_e7_e8_mininet_tcp_lanl` (`lanl_mininet_replay.py`) | `results/e8_lanl_replay`, photos `docs/photos/e8_lanl_ovs_replay_20261103` |
| E9 | live TCP series: 5 scenarios × 5 modes × 3 repeats = 75 runs | `src/e9_live_tcp_study` | `results/e9_live_tcp` |

For E4 only screenshots were preserved: there is no separate results file for that run. During E4 (2026-11-01), MITRE Caldera 5.3 was deployed and Sandcat agents ran on all six Mininet hosts through the separate management network; the agent on h1 executed a command from the Caldera server (screenshots `2026-11-01_22-02_1.png`, `2026-11-01_22-04.png`, `2026-11-01_22-05.png`).

**Reconstructed code for E1 and E5.** The original files of experiments E1 and E5 were not preserved. The code for these experiments was rewritten on 2026-12-04 from the method description in the thesis; this is stated in the README and in the code of both folders:

- `src/e5_held_out_study/held_out_study.py` reproduces the offline series. Running it produced the files in `results/e5_held_out_offline/reconstructed_20261204`, which match Tables 3.4, 3.5 and B.1 of the thesis in all 25 combinations. The thesis does not name the exact extra links of the traffic profiles, so they were chosen from the profile descriptions and Table B.1 (details in the folder README).
- The same code was run in live mode in Mininet with Open vSwitch on 2026-12-04 (`results/e5_held_out_live/live_20261204T192911Z`): all 125 measurements are identical to the offline series, and the DROP counters are non-zero in all 98 measurements where the rules blocked connections.
- `src/e1_openflow_priority/priority_check.py` repeats the priority check. It was run in Mininet on 2026-12-04 (`results/e1_openflow_priority/live_20261204T191731Z`): each allow rule with priority 500 passed 2 packets, and the DROP rule with priority 300 dropped 4 packets (392 bytes), as reported in the thesis.

## Repository layout

```
src/                              prototype code by experiment
  e1_openflow_priority/           OpenFlow rule priority check (reconstructed code)
  e2_icmp_prototype_v2/           v2 series (first version of the heuristic)
  e2_icmp_prototype_v2_1/         v2.1 series (baseline profile fix, see FIX_UA.md)
  e2_icmp_prototype_v2_2/         v2.2 series (final version of the v2 series, see CHANGELOG_UA.md)
  e3_icmp_heuristic_v3/           v3 series (risk score S = N + W + 2K, plots)
  e4_e7_e8_mininet_tcp_lanl/      TCP testbed (E4), LANL 2015 analysis (E7), OVS replay (E8),
                                  generic dataset analyzer, MITRE Caldera scenarios
  e5_held_out_study/              offline series on the next interval (reconstructed code)
  e6_cicids2017_temporal/         temporal evaluation of policy modes on CICIDS2017
  e9_live_tcp_study/              live TCP series, MITRE Caldera adversary profiles
results/                          primary results
  e1_openflow_priority/           priority check run in Mininet (2026-12-04)
  e2_icmp_v2/                     single run
  e2_icmp_v2_1/                   single run
  e2_icmp_v2_2/                   pilot run (1 repeat) and main run (5 repeats)
  e3_icmp_v3/                     pilot run (1 repeat) and main run (5 repeats)
  e5_held_out_offline/            125 measurements of the offline series, produced by the reconstructed code
  e5_held_out_live/               the same 125 measurements in live mode in Mininet/OVS (2026-12-04)
  e6_cicids2017/                  target 192.168.10.50, target 192.168.10.3, target 192.168.10.50 with paths limited to 3 hops
  e7_lanl2015/                    2 hours of LANL events in 30-minute windows, manifest for E8
  e8_lanl_replay/                 report of the LANL rule replay in Open vSwitch
  e9_live_tcp/                    pilot run (chain scenario) and main series (75 runs)
data/README.md                    where to download the CICIDS2017 and LANL 2015 datasets
docs/
  file_map.csv                    origin of every file and how it was renamed
  screenshots/                    screenshots of runs
  photos/                         photos of the screen with run output
  logs/                           terminal log of the v2 and v3 series
requirements.txt                  Python libraries
LICENSE                           MIT license
```

Results folder names keep the run time, e.g. `main_5_repeats_20261101_130727` is the main run with five repeats on 2026-11-01 at 13:07:27.

## How to run

Unit tests do not need Mininet and run on an ordinary computer with Python 3:

```bash
pip install -r requirements.txt
cd src/e3_icmp_heuristic_v3
python3 -m unittest discover -s tests -v
```

Tests run the same way in every `src/...` folder that has a `tests` folder. In `src/e6_cicids2017_temporal` the tests are in a single file:

```bash
cd src/e6_cicids2017_temporal
python3 -m unittest -v test_research.py
```

There are 76 tests in total, and all of them pass.

Experiments E6 and E7 need datasets that are not included in the repository because of their size. How to obtain them is described in `data/README.md`.

Live experiments change network settings, so they are run only in a dedicated Ubuntu virtual machine with Mininet and Open vSwitch, as root. For example, the main live series:

```bash
cd src/e9_live_tcp_study
sudo mn -c
sudo python3 final_study.py --scenario all --mode all --repeats 3 --confirm-isolated
```

Detailed instructions for each series are in the `README.md`, `RUN_UA.md`, `README_LANL_UA.md` and `README_DATASETS_UA.md` files of the corresponding `src` folders (some of them are in Ukrainian).

## Safety and limitations

- Instead of real SSH, SMB and WinRM services, the hosts run simple TCP stubs that only return a test marker.
- No ransomware or malicious code was executed, and LANL data was not replayed packet by packet: the testbed checks only the mapped connections.
- Experiments E6 and E7 are a retrospective evaluation of recorded data, not blocking in a real network.
- MITRE Caldera 5.3 was deployed and its Sandcat agents were connected to all six hosts, but a full T1046 discovery operation with a Caldera report was not run. In the policy checks the attacker's connections were generated by TCP probes (`probe.py`), not by a Caldera operation.
- The results come from a six-host lab network and are not a statistical sample of real organizations.

## License

The code and results are distributed under the MIT license (see `LICENSE`): they may be freely used and modified with attribution. The CICIDS2017 and LANL 2015 datasets are not included in the repository and are subject to their owners' terms of use.
