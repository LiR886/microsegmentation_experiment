# E5. Offline series on the next interval

> **Reconstructed code.** The original `held_out_study.py` that produced the E5 results in the master's thesis was not preserved. This file was rewritten on 2026-12-04 from the method description in the thesis (sections 2.2, 2.3, 2.7, 3.3 and Appendix B). The results in `results/e5_held_out_offline/reconstructed_20261204` were produced by running this reconstructed code.

## What it does

For each of the 25 "scenario × profile" combinations, the policy is built from the first interval, and the remaining paths and losses of allowed connections are counted on the second interval. Each combination is checked in five modes: none, static, heuristic, graph, context. That gives 125 measurements in total.

- The scenarios (`baseline`, `ssh_chain`, `two_sources`, `ssh_via_h5`, `parallel_paths`) and the allowlist are taken unchanged from `../e4_e7_e8_mininet_tcp_lanl` (`ch4_scenarios.py`, `config.py`).
- Path: a directed simple path to the target over ports 22, 445 and 5985, from 2 to 5 edges long, starting at any host.
- Static mode: port rules for 445 and 5985. Heuristic: port rules for 22, 445 and 5985. Graph: exact rules for every risky first-interval connection on host pairs that lie on paths. Context: graph rules without connections from the allowlist.
- The "allowed" / "not allowed" labels are used only for scoring on the second interval; the `select()` function never reads them (a test checks this).

## Profiles

| Profile | Target | Change in the second interval | How it is defined in the code |
|---|---|---|---|
| stable | h6 | none | both intervals are identical |
| new_diagnostics | h5 | allowed diagnostics on port 445 are added | h4 → h3 (445), in the allowlist |
| alternate_service | h6 | the port of the first risky link changes | the first risky link moves to port 5985 |
| unseen_route | h3 | two new links on port 445 | h4 → h5 (445), h5 → h6 (445) |
| background_route | h5 | extra links in both intervals, one allowed link is missing from the allowlist | h4 → h3 (445) in the allowlist, h2 → h4 (22) not in the allowlist |

The links in the last column are written for the canonical target h6. For targets h5 and h3 the names h6 and the target are swapped, so the code is checked with an arbitrary given target.

**Limitation of the reconstruction.** The thesis does not name the exact extra links of the profiles. They were chosen to match the profile descriptions and Table B.1. This constraint determines them almost, but not completely, uniquely. For example, port 445 instead of 5985 in the alternate_service profile, or the links h3 → h6 (445) and h4 → h3 (445) in the unseen_route profile, give the same numbers.

## How to run

```bash
python3 -m unittest discover -s tests -v
python3 held_out_study.py --offline --seed 20261108 --output results/held_out_reproduction
```

The live variant (only in an isolated Ubuntu virtual machine with Mininet and Open vSwitch) applies the same rules in the switch and checks them with TCP probes. In live mode `study.json` contains `"execution": "live"` and the DROP counters:

```bash
sudo mn -c
sudo python3 held_out_study.py --confirm-isolated --scenario baseline --output results/held_out_live_baseline
```

The live mode was run in Mininet with Open vSwitch on 2026-12-04 (`results/e5_held_out_live/live_20261204T192911Z`): all 125 measurements match the offline series, and the DROP counters are non-zero in all 98 measurements where the rules blocked connections.

## Result files

- `summary.csv`: one row per measurement (scenario, profile, target, mode, paths before and after, allowed and not allowed connections, new connections, number of rules).
- `totals.csv`: sums per mode.
- `pairs.csv`: paired comparisons of the context mode with the static and graph modes (ΔP, ΔL and verdict).
- `study.json`: definitions, profiles, run order and full records with rules and paths.
