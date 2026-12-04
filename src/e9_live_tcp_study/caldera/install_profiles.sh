#!/usr/bin/env bash
# Optional: install the four existing, harmless TCP discovery abilities into
# the user's EXISTING CALDERA INSTALL. Does not build/recreate containers.
set -euo pipefail
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="${HOME}/caldera-lab-5.3.0/plugins/stockpile/data"
if [[ ! -d "$REPO/abilities" || ! -d "$REPO/adversaries" ]]; then
  echo "Caldera stockpile installation not found at $REPO" >&2
  echo 'Do not run this installer until the existing Caldera path is confirmed.' >&2
  exit 1
fi
mkdir -p "$REPO/abilities/discovery"
cp "$BASE"/abilities/lab_t1046_*.yml "$REPO/abilities/discovery/"
cp "$BASE"/adversaries/ch4_*.yml "$REPO/adversaries/"
echo "Staged YAML into $REPO"
if ! sudo docker inspect microseg-caldera >/dev/null 2>&1; then
  echo 'Container microseg-caldera not found; files staged in checkout only.'
  exit 0
fi
# The container's application path depends on its image; verify rather than guess.
for candidate in /usr/src/app/plugins/stockpile/data /caldera/plugins/stockpile/data; do
  if sudo docker exec microseg-caldera sh -c "test -d '$candidate/abilities/discovery' && test -d '$candidate/adversaries'" >/dev/null 2>&1; then
    echo "Container stockpile path: $candidate"
    for file in "$BASE"/abilities/lab_t1046_*.yml; do
      sudo docker cp "$file" "microseg-caldera:$candidate/abilities/discovery/"
    done
    for file in "$BASE"/adversaries/ch4_*.yml; do
      sudo docker cp "$file" "microseg-caldera:$candidate/adversaries/"
    done
    echo 'Ability files copied into existing container.'
    echo 'To reload Caldera, WHEN NO OPERATION IS RUNNING: sudo docker restart microseg-caldera'
    exit 0
  fi
done
echo 'WARNING: unable to locate stockpile path inside container. Do not restart it yet.' >&2
exit 2
