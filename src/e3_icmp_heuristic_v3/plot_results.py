#!/usr/bin/env python3
"""Optional plots from *actual* v3 summary.csv; no invented observations."""

import argparse
import csv
from collections import defaultdict
from pathlib import Path
from statistics import mean


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("results", type=Path, help="Path to a completed results folder")
    args = parser.parse_args()
    folder = args.results
    if (folder / "ERROR.txt").exists():
        parser.error("This run contains ERROR.txt and is incomplete")
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        parser.error("Install matplotlib: sudo apt install python3-matplotlib")
    with (folder / "summary.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        parser.error("summary.csv is empty")
    scenarios = list(dict.fromkeys(r["scenario"] for r in rows))
    modes = ("none", "static", "adaptive")
    aggregated = defaultdict(list)
    for row in rows:
        aggregated[(row["scenario"], row["mode"])].append(float(row["pc1_direct_reachable"]))
    labels = [s.replace("_", "\n") for s in scenarios]
    positions = list(range(len(scenarios)))
    fig, ax = plt.subplots(figsize=(10, 5))
    width = .26
    for index, mode in enumerate(modes):
        x = [pos + (index - 1) * width for pos in positions]
        ax.bar(x, [mean(aggregated[(s, mode)]) for s in scenarios], width=width, label=mode)
    ax.set_xticks(positions, labels)
    ax.set_ylabel("Mean direct ICMP reachable hosts from PC1 (of 5)")
    ax.set_ylim(0, 5.5)
    ax.legend()
    fig.tight_layout()
    output = folder / "direct_reachability_by_scenario.png"
    fig.savefig(output, dpi=180)
    plt.close(fig)
    print("Saved:", output)


if __name__ == "__main__":
    main()
