#!/usr/bin/env bash
# Makes failed SSH logins against YOUR OWN lab VM so the rules have something to catch.
# Usage: ./simulate.sh <private-ip-of-your-lab-vm>
set -euo pipefail
target="${1:?usage: ./simulate.sh <lab-vm-ip>}"
if ! [[ "$target" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; then
  echo "Refusing: only private lab addresses are allowed." >&2
  exit 1
fi
for i in $(seq 1 8); do
  ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new "labtest$i@$target" true || true
done
echo "Done. Check the Wazuh dashboard for rule 5710 (unknown user)."
