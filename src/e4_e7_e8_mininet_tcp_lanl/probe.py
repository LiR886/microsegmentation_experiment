#!/usr/bin/env python3
"""Single bounded TCP handshake + application-marker check, no scanning."""
import argparse
import socket

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('ip')
    p.add_argument('port', type=int)
    p.add_argument('--timeout', type=float, default=1.2)
    a = p.parse_args()
    try:
        with socket.create_connection((a.ip, a.port), timeout=a.timeout) as s:
            s.settimeout(a.timeout)
            result = s.recv(32)
        print('OPEN' if result == b'LAB_TCP_OK\n' else 'UNEXPECTED')
    except (TimeoutError, ConnectionError, OSError):
        print('BLOCKED')
