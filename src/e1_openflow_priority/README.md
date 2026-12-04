# E1. OpenFlow rule priorities

> **Reconstructed code.** The original snapshot `experiment_01_flows.txt` and the commands of experiment E1 were not preserved. This script was written on 2026-12-04 to repeat the check from section 3.1 of the thesis. It was run in Mininet on 2026-12-04; the results are in `results/e1_openflow_priority/live_20261204T191731Z` (2 packets through each allow rule, 4 packets and 392 bytes dropped by the DROP rule).

## What it tests

Whether a general deny and an exact exception can be combined in one switch table. According to the OpenFlow specification, the rule with the highest priority applies.

- DROP with priority 300: all IPv4 traffic from and to host pc1 (10.0.0.11).
- Allow with priority 500: IPv4 traffic between pc1 and dns (10.0.0.53) in both directions.
- Probes: pc1 → dns (2 ping requests, should pass) and pc1 → fileserver (4 ping requests, should be dropped).

Only ICMP echo requests are sent; no malicious code is run.

## How to run

```bash
python3 -m unittest discover -s tests -v
sudo mn -c
sudo python3 priority_check.py
```

The script saves to `results/<time>_e1_priority/`:

- `experiment_01_flows.txt`: output of `ovs-ofctl dump-flows s1` with counters;
- `e1_result.json`: counters of the allow and DROP rules, ping results and checks.

If the exception really takes precedence, each allow rule counts 2 packets and the DROP rules together drop 4 packets. The number of dropped bytes depends on the ping frame size; for a standard ping it is 98 bytes per packet.
