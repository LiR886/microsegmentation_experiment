"""Isolated Mininet data switch and independent Caldera management switch."""
import os
from pathlib import Path
import subprocess
import time
from config import DATA_IP, MGMT_IP, MGMT_GATEWAY, PORTS

ROOT = Path(__file__).resolve().parent


def command(*args, check=True):
    return subprocess.run(args, text=True, capture_output=True, check=check)


def clear_management():
    subprocess.run(['ovs-vsctl', '--if-exists', 'del-port', 'sm', 'labm1'],
                   capture_output=True, check=False)
    subprocess.run(['ip', 'link', 'del', 'labm0'], capture_output=True, check=False)


def start():
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo (Mininet needs root)')
    from mininet.net import Mininet
    from mininet.node import OVSBridge
    from mininet.topo import Topo

    class Lab(Topo):
        def build(self):
            ds = self.addSwitch('s1')
            ms = self.addSwitch('sm', dpid='0000000000000002')
            for i in range(1, 7):
                h = self.addHost(f'h{i}')
                self.addLink(h, ds, intfName1=f'h{i}-eth0')
                self.addLink(h, ms, intfName1=f'h{i}-eth1')

    clear_management()
    net = Mininet(topo=Lab(), switch=OVSBridge, controller=None,
                  autoSetMacs=True, autoStaticArp=True, build=True)
    try:
        net.start()
        for name, ip in DATA_IP.items():
            h = net.get(name)
            h.setIP(ip + '/24', intf=f'{name}-eth0')
            h.setIP(MGMT_IP[name] + '/24', intf=f'{name}-eth1')
            # Avoid default internet access from Mininet hosts.
            h.cmd('ip route del default 2>/dev/null || true')
        command('ip', 'link', 'add', 'labm0', 'type', 'veth', 'peer', 'name', 'labm1')
        command('ip', 'addr', 'add', MGMT_GATEWAY + '/24', 'dev', 'labm0')
        command('ip', 'link', 'set', 'labm0', 'up')
        command('ip', 'link', 'set', 'labm1', 'up')
        command('ovs-vsctl', '--may-exist', 'add-port', 'sm', 'labm1')
        procs = []
        for name, addr in DATA_IP.items():
            # Each hX is a namespace with its OWN IP; TCP stubs are not SMB/SSH.
            p = net.get(name).popen(
                ['python3', str(ROOT / 'tcp_services.py'), '--bind', addr,
                 '--ports', *[str(n) for n in sorted(PORTS)]],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(p)
        time.sleep(.8)
        if any(p.poll() is not None for p in procs):
            raise RuntimeError('TCP stub failed to start in one or more namespaces')
        return net, procs
    except BaseException:
        net.stop()
        clear_management()
        raise


def stop(net, processes):
    for p in processes:
        if p.poll() is None:
            p.terminate()
    for p in processes:
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()
    try:
        net.stop()
    finally:
        clear_management()
