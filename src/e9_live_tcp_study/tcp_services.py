#!/usr/bin/env python3
"""Non-protocol TCP stub, strictly for network packet generation."""
import argparse
import signal
import socketserver
import threading

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(1)
            self.request.sendall(b'LAB_TCP_OK\n')
        except OSError:
            pass

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--bind', required=True)
    p.add_argument('--ports', type=int, nargs='+', required=True)
    args = p.parse_args()
    servers = [Server((args.bind, port), Handler) for port in args.ports]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    signal.pause()

if __name__ == '__main__':
    main()
