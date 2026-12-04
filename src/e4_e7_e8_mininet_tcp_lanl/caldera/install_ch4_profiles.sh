#!/usr/bin/env bash
set -euo pipefail
# Run in SSH session of Ubuntu Server VM, as ubuntu12, no sudo before bash.
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="${HOME}/caldera-lab-5.3.0/plugins/stockpile/data"
if [[ ! -d "$REPO" ]]; then
  echo 'Caldera repo missing at ~/caldera-lab-5.3.0; no changes made' >&2; exit 1
fi
mkdir -p "$REPO/abilities/discovery" "$REPO/adversaries"
cp "$BASE"/abilities/lab_t1046_*.yml "$REPO/abilities/discovery/"
cp "$BASE"/adversaries/ch4_*.yml "$REPO/adversaries/"
if ! sudo docker inspect microseg-caldera >/dev/null 2>&1; then
  echo 'Caldera container absent. Profiles are staged in git checkout only.' >&2
  exit 1
fi
# Container is already built: copy to its filesystem; NEVER docker rm here.
for file in "$BASE"/abilities/lab_t1046_*.yml; do
  sudo docker cp "$file" microseg-caldera:/usr/src/app/plugins/stockpile/data/abilities/discovery/
done
for file in "$BASE"/adversaries/ch4_*.yml; do
  sudo docker cp "$file" microseg-caldera:/usr/src/app/plugins/stockpile/data/adversaries/
done
sudo docker restart microseg-caldera
printf '%s\n' 'Profiles staged; Caldera restarted. Check Adversaries for EXP6 CH4 LAB profiles.'
