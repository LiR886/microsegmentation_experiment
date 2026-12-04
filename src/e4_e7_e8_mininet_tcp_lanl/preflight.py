#!/usr/bin/env python3
"""Read-only checks from Lab-Ubuntu. Prints, never changes networking."""
from pathlib import Path
import shutil
import subprocess
import sys


def show(label, cmd):
    if not shutil.which(cmd[0]):
        print(f'[MISSING] {label}: {cmd[0]} not installed')
        return False
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=7)
    except Exception as e:
        print(f'[ERROR] {label}: {e}')
        return False
    summary=(p.stdout or p.stderr).strip().splitlines()[:2]
    print(f"[{'OK' if p.returncode == 0 else 'ERROR'}] {label}: "+' | '.join(summary))
    return p.returncode==0

print('This check does not touch OVS bridges.')
print('Python:',sys.version.split()[0])
checks=[('Mininet','mn','--version'),('Open vSwitch','ovs-vsctl','--version'),
        ('OpenFlow tools','ovs-ofctl','--version')]
for label, *cmd in checks:
    show(label,cmd)
try:
    import networkx
    print('[OK] NetworkX:',networkx.__version__)
except ImportError:
    print('[MISSING] NetworkX')
mem=Path('/proc/meminfo')
if mem.exists():
    for row in mem.read_text().splitlines():
        if row.startswith(('MemTotal:', 'MemAvailable:', 'SwapFree:')):
            print(row)
print('Disk:'); show('disk free','df','-h',str(Path.home()))
