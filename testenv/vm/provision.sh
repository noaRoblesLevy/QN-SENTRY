#!/usr/bin/env bash
# Provision the BadSecurityInc base lab on a Google Cloud VM (#98, docs 12.3).
#
# This brings the existing decoy test environment (testenv/vm) online on a VM: the staging
# site on dev.badsecurityinc.be (80/443) and the decoy SSH (2222). It is the base every
# offensive step (#99 and up) builds on. Run it from a machine where gcloud is authenticated
# (gcloud auth login) and this repo is checked out.
#
# No SSH from your machine is needed: the VM does the whole setup itself through a boot-time
# startup script that this script assembles from the real lab files (one source of truth).
# That avoids the flaky PuTTY/plink SSH path on Windows.
#
# Billable: it creates a VM and a firewall rule. Stop or delete the VM when you are not
# testing (see teardown.sh and #61).
#
# Usage:
#   PROJECT=<gcp-project> ./provision.sh
# Optional overrides (shown with their defaults):
#   ZONE=europe-west1-b VM_NAME=badsecurityinc-vm MACHINE_TYPE=e2-small \
#   STAGING_ADDRESS=dev.badsecurityinc.be PROJECT=<gcp-project> ./provision.sh

set -euo pipefail

: "${PROJECT:?Set PROJECT to the Google Cloud project for the lab VM}"
ZONE="${ZONE:-europe-west1-b}"
VM_NAME="${VM_NAME:-badsecurityinc-vm}"
MACHINE_TYPE="${MACHINE_TYPE:-e2-small}"
STAGING_ADDRESS="${STAGING_ADDRESS:-dev.badsecurityinc.be}"
TAG="badsecurityinc-lab"
FIREWALL="allow-badsecurityinc-lab"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

gc() { gcloud --project "$PROJECT" "$@"; }

# Assemble the startup script: install Docker, write the lab files, bring the stack up.
# Each file is embedded from its real source with a quoted heredoc, so nothing is expanded
# on the way and there is no second copy of the lab to keep in sync.
STARTUP="$(mktemp)"
trap 'rm -f "$STARTUP"' EXIT
emit() {  # emit <source file> <destination path on the VM>
  printf "cat > %s <<'QNSENTRY_LAB_EOF'\n" "$2"
  cat "$1"
  printf '\nQNSENTRY_LAB_EOF\n'
}
{
  echo '#!/usr/bin/env bash'
  echo 'set -euxo pipefail'
  echo 'command -v docker >/dev/null 2>&1 || curl -fsSL https://get.docker.com | sh'
  echo 'mkdir -p /opt/lab/staging /opt/lab/decoy-ssh'
  emit "$SRC/Caddyfile"               /opt/lab/Caddyfile
  emit "$SRC/docker-compose.yml"      /opt/lab/docker-compose.yml
  emit "$SRC/staging/index.html"      /opt/lab/staging/index.html
  emit "$SRC/decoy-ssh/Dockerfile"    /opt/lab/decoy-ssh/Dockerfile
  emit "$SRC/decoy-ssh/banner.py"     /opt/lab/decoy-ssh/banner.py
  printf "printf 'STAGING_ADDRESS=%%s\\\\n' '%s' > /opt/lab/.env\n" "$STAGING_ADDRESS"
  echo 'cd /opt/lab && docker compose up -d --build'
} > "$STARTUP"

echo ">> Project $PROJECT, zone $ZONE, VM $VM_NAME ($MACHINE_TYPE)"

# 1. Firewall: exactly the three published ports, to this VM's tag only.
if ! gc compute firewall-rules describe "$FIREWALL" >/dev/null 2>&1; then
  gc compute firewall-rules create "$FIREWALL" \
    --direction INGRESS --action ALLOW --rules tcp:80,tcp:443,tcp:2222 \
    --source-ranges 0.0.0.0/0 --target-tags "$TAG"
fi

# 2. The VM, with the startup script as metadata. If it already exists, update the metadata
#    and reboot so the (possibly changed) startup script runs again.
if gc compute instances describe "$VM_NAME" --zone "$ZONE" >/dev/null 2>&1; then
  gc compute instances add-metadata "$VM_NAME" --zone "$ZONE" \
    --metadata-from-file startup-script="$STARTUP"
  gc compute instances reset "$VM_NAME" --zone "$ZONE"
else
  gc compute instances create "$VM_NAME" \
    --zone "$ZONE" --machine-type "$MACHINE_TYPE" \
    --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
    --boot-disk-size 20GB --tags "$TAG" \
    --metadata-from-file startup-script="$STARTUP"
fi

IP="$(gc compute instances describe "$VM_NAME" --zone "$ZONE" \
  --format 'value(networkInterfaces[0].accessConfigs[0].natIP)')"

# 3. Wait for the lab: the decoy SSH answers with its banner once the stack is up. The first
#    boot installs Docker and builds an image, so give it a few minutes.
echo ">> VM external IP: $IP. Waiting for the decoy to answer on 2222 (first boot builds Docker)..."
up=""
for _ in $(seq 1 40); do
  line="$(timeout 5 bash -c "exec 3<>/dev/tcp/$IP/2222 && head -c 20 <&3" 2>/dev/null || true)"
  if [[ "$line" == SSH-2.0-* ]]; then up="yes"; break; fi
  sleep 15
done

echo ""
if [[ -n "$up" ]]; then
  echo ">> Lab is up. Decoy SSH on $IP:2222 answered: $line"
else
  echo ">> The decoy did not answer yet. Check the boot log:"
  echo "   gcloud --project $PROJECT compute instances get-serial-port-output $VM_NAME --zone $ZONE"
fi
echo ">> Next: point the DNS A record 'dev.badsecurityinc.be' at $IP (at one.com)."
echo "   Caddy then gets an HTTPS certificate automatically, which also makes"
echo "   dev.badsecurityinc.be appear in Certificate Transparency logs."
echo ">> Stop the VM when you are not testing:  PROJECT=$PROJECT ./teardown.sh stop"
