#!/usr/bin/env bash
# Stop or delete the BadSecurityInc lab VM (#98, teardown #61).
#
#   ./teardown.sh stop     stop the VM (keeps the disk; cheap, restart later)
#   ./teardown.sh delete   delete the VM, its disk and the firewall rules (full teardown)
#
# PROJECT is required; ZONE and VM_NAME match provision.sh.

set -euo pipefail

: "${PROJECT:?Set PROJECT to the Google Cloud project of the lab VM}"
ZONE="${ZONE:-europe-west1-b}"
VM_NAME="${VM_NAME:-badsecurityinc-vm}"
FIREWALL="allow-badsecurityinc-lab"
ACTION="${1:-}"

gc() { gcloud --project "$PROJECT" "$@"; }

case "$ACTION" in
  stop)
    gc compute instances stop "$VM_NAME" --zone "$ZONE"
    echo ">> Stopped. Restart with: gcloud --project $PROJECT compute instances start $VM_NAME --zone $ZONE"
    ;;
  delete)
    gc compute instances delete "$VM_NAME" --zone "$ZONE" --quiet || true
    gc compute firewall-rules delete "$FIREWALL" "${FIREWALL}-iap-ssh" --quiet || true
    echo ">> Deleted the VM and the firewall rules. Also remove the DNS record 'dev' at one.com."
    ;;
  *)
    echo "Usage: PROJECT=<project> ./teardown.sh {stop|delete}" >&2
    exit 1
    ;;
esac
