#!/bin/bash
# ==============================================================================
# connector.sh.tpl — cloudflared in Docker, run by Docker Compose
#
# Rendered by Terraform (templatefile) and run once by cloud-init.
#
#   1  install Docker, the Compose plugin and jq from Ubuntu's archive
#   2  read the tunnel token from Key Vault with the VM's managed identity
#   3  write /opt/cloudflared/compose.yaml and start it: one container,
#      cloudflare/cloudflared:${cloudflared_version}, token from a root-only
#      env file
#
# Docker keeps the container running: restart: unless-stopped brings it
# back after a crash, and because the docker service starts at boot, after
# a reboot too.
#
# The tunnel's routing rules are not here: they live at Cloudflare
# (config_src = "cloudflare") and cloudflared downloads them when it
# connects, so a change to them needs no change on this VM.
# ==============================================================================

set -euo pipefail

exec > >(tee -a /var/log/${prefix}-connector.log) 2>&1

export DEBIAN_FRONTEND=noninteractive

# ------------------------------------------------------------------------------
# Docker and Compose
# ------------------------------------------------------------------------------
# Ubuntu's own packages: docker.io (the engine) and docker-compose-v2 (the
# "docker compose" plugin). No third-party apt repository to add. Retried:
# apt can be locked by unattended-upgrades right after first boot.
# ------------------------------------------------------------------------------

for attempt in $(seq 1 30); do
  apt-get update -y \
    && apt-get install -y docker.io docker-compose-v2 jq && break
  echo "NOTE: apt busy or unreachable (attempt $${attempt}), retrying."
  sleep 10
done
command -v docker >/dev/null || { echo "ERROR: docker did not install."; exit 1; }
systemctl enable --now docker

# ------------------------------------------------------------------------------
# The token
# ------------------------------------------------------------------------------
# The instance metadata service hands out an access token for Key Vault
# for the VM's managed identity; no secret is needed to get it. Retried:
# the vault's access policy for this identity is created only after the
# VM exists, so the first reads are refused.
# ------------------------------------------------------------------------------

token=""
for attempt in $(seq 1 60); do
  access=$(curl -sS --noproxy '*' -H Metadata:true \
    "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net" \
    | jq -r '.access_token // empty' || true)
  if [[ -n "$${access}" ]]; then
    token=$(curl -sS -H "Authorization: Bearer $${access}" \
      "${vault_uri}secrets/${secret_name}?api-version=7.4" \
      | jq -r '.value // empty' || true)
  fi
  [[ -n "$${token}" ]] && break
  echo "NOTE: Token not readable yet (attempt $${attempt}), retrying."
  sleep 10
done
if [[ -z "$${token}" ]]; then
  echo "ERROR: Could not read ${secret_name} from ${vault_uri}."
  exit 1
fi

install -d -m 700 /etc/cloudflared
umask 077
printf 'TUNNEL_TOKEN=%s\n' "$${token}" > /etc/cloudflared/token.env
unset token access
umask 022

# ------------------------------------------------------------------------------
# compose.yaml
# ------------------------------------------------------------------------------
# image          pinned (Terraform variable cloudflared_version), so a new
#                cloudflared release never arrives unannounced; change the
#                variable to upgrade, which rebuilds this VM.
# command        --no-autoupdate: the image is the version. The metrics
#                server answers /ready with 200 once a connection to
#                Cloudflare is up.
# env_file       TUNNEL_TOKEN from the root-only file, not on the command
#                line or in compose.yaml.
# network_mode   host: cloudflared uses the VM's network and DNS directly,
#                and the metrics port stays on the VM's localhost.
# ------------------------------------------------------------------------------

install -d -m 755 /opt/cloudflared
cat > /opt/cloudflared/compose.yaml <<'COMPOSE'
services:
  cloudflared:
    image: cloudflare/cloudflared:${cloudflared_version}
    container_name: cloudflared
    restart: unless-stopped
    network_mode: host
    env_file: /etc/cloudflared/token.env
    command: tunnel --no-autoupdate --metrics 127.0.0.1:20241 run
COMPOSE

# Pull separately so a Docker Hub hiccup at boot is retried, not fatal.
for attempt in $(seq 1 10); do
  docker compose -f /opt/cloudflared/compose.yaml pull && break
  echo "NOTE: Image pull failed (attempt $${attempt}), retrying."
  sleep 10
done

docker compose -f /opt/cloudflared/compose.yaml up -d
docker compose -f /opt/cloudflared/compose.yaml ps
echo "NOTE: Bootstrap complete."
