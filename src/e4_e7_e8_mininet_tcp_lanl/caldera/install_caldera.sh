#!/usr/bin/env bash
set -euo pipefail
# Run on the Ubuntu VM, not on Mininet host h1/h2/h3.
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${HOME}/caldera-lab-5.3.0"
if [[ "$EUID" -eq 0 ]]; then echo 'Run as ubuntu12, not sudo.'; exit 1; fi
sudo apt update
sudo apt install -y docker.io git ca-certificates
sudo systemctl enable --now docker
if [[ ! -d "${TARGET}/.git" ]]; then
  git clone --depth 1 --recurse-submodules --shallow-submodules --branch 5.3.0 \
    https://github.com/apache/caldera.git "$TARGET"
fi
mkdir -p "${TARGET}/plugins/stockpile/data/abilities/discovery" \
         "${TARGET}/plugins/stockpile/data/adversaries"
cp "${BASE}"/abilities/*.yml "${TARGET}/plugins/stockpile/data/abilities/discovery/"
cp "${BASE}"/adversaries/*.yml "${TARGET}/plugins/stockpile/data/adversaries/"
cd "$TARGET"
# Slim variant excludes large optional emulation content; still needs disk/time.
sudo docker build --build-arg VARIANT=slim -t microseg-caldera:5.3.0 .
echo 'Build complete. Launch with: bash caldera/start_caldera.sh'
