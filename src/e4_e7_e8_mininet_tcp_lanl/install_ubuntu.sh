#!/usr/bin/env bash
set -euo pipefail
sudo apt update
sudo apt install -y mininet openvswitch-switch python3-networkx python3-pip \
  python3-venv git curl iproute2 unzip netcat-openbsd
sudo systemctl enable --now openvswitch-switch
printf '\nInstalled. Test: sudo mn --switch ovsbr --controller none --test pingall\n'
