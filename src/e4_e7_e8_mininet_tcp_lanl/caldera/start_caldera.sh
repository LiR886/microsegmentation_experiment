#!/usr/bin/env bash
set -euo pipefail
# Host network lets the Caldera process receive beacons from labm0 (172.31.250.1).
# VBox VM uses NAT and only a localhost-only SSH forward from the desktop host.
sudo docker rm -f microseg-caldera 2>/dev/null || true
sudo docker run -d --name microseg-caldera --network host \
  --cpus 2 --memory 1800m --memory-swap 2300m \
  microseg-caldera:5.3.0
printf 'Caldera container started. Check: sudo docker logs -f microseg-caldera\n'
printf 'SSH tunnel from DESKTOP: ssh -L 8888:127.0.0.1:8888 -p 2222 ubuntu12@127.0.0.1\n'
