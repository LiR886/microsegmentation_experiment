#!/usr/bin/env python3
"""Non-mutating preflight of the Ubuntu Mininet VM."""
import shutil
import subprocess
import sys
for name,cmd in [
    ('Python',['python3','--version']),
    ('Mininet',['mn','--version']),
    ('Open vSwitch',['ovs-vsctl','--version']),
    ('OpenFlow CLI',['ovs-ofctl','--version']),
]:
    if not shutil.which(cmd[0]):
        print('[MISSING]',name,cmd[0])
        continue
    p=subprocess.run(cmd,text=True,capture_output=True)
    print('[OK]' if p.returncode==0 else '[ERROR]',name,
          (p.stdout or p.stderr).splitlines()[:1])
try:
    import networkx
    print('[OK] NetworkX',networkx.__version__)
except ImportError:
    print('[MISSING] NetworkX')
