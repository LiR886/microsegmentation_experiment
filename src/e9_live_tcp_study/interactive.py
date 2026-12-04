#!/usr/bin/env python3
"""Keep isolated Mininet running while performing Caldera lab operations."""
import os
from pathlib import Path
from mininet.cli import CLI
from lab_topo import start, stop


def main():
    if os.geteuid() != 0:
        raise SystemExit('Run with sudo')
    net, processes = start()
    try:
        print('\n===== FINAL STUDY MININET =====')
        print('Data 10.77.0.0/24 on s1; management 172.31.250.0/24 on sm')
        print('Caldera (if installed): http://172.31.250.1:8888')
        print('Example in mininet> : h1 python3 '+str(Path(__file__).parent/'probe.py')+' 10.77.0.2 22')
        print('Keep this terminal open while caldera_live.py runs in a second SSH session.')
        CLI(net)
    finally:
        stop(net, processes)

if __name__ == '__main__':
    main()
