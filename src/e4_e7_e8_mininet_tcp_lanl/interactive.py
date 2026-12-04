#!/usr/bin/env python3
"""Keep Mininet alive while the separate Caldera operator sends traffic."""
import os
from pathlib import Path
from mininet.cli import CLI
from lab_topo import start, stop
from telemetry import reset_monitor
from config import PROBES


def main():
    if os.geteuid() != 0:
        raise SystemExit('Run with sudo')
    net, processes = start()
    try:
        reset_monitor(PROBES)
        print('\n===== CONTROLLED LAB IS READY =====')
        print('Data: 10.77.0.1-6; Caldera contact: http://172.31.250.1:8888')
        print('Probe example: h1 python3 '+str(Path(__file__).parent/'probe.py')+' 10.77.0.2 22')
        print('To run live policy: use a SECOND SSH terminal and observe.py')
        print('Do NOT exit this Mininet console until you finish Caldera operations.\n')
        CLI(net)
    finally:
        stop(net, processes)

if __name__=='__main__':
    main()
