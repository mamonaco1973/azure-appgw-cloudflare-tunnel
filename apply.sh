#!/bin/bash
# ==============================================================================
# apply.sh — build the Azure Cloudflare Tunnel + Access + Entra ID lab
#
# One terraform apply does everything, with no manual steps:
#
#   1  issues a Let's Encrypt certificate per site (azure-site1.<zone>,
#      azure-site2.<zone>) through a DNS-01 TXT record at Cloudflare
#   2  builds the VNet (nothing listening on the internet, one NAT
#      gateway out), an NGINX backend per site, a private-only
#      Application Gateway with a listener per site (Layer 7), and an
#      SFTP server behind an internal load balancer (Layer 4)
#   3  creates the Entra app registration with admin consent, two lab
#      users and the group "allowed"
#   4  adds Entra ID to Cloudflare Access as the login, with an app per
#      site and a policy for the "allowed" group
#   5  creates ONE Cloudflare Tunnel with a route per name, puts its token
#      in Key Vault, and starts the cloudflared connector VM
#
# The script then waits for the gateway's backends and the tunnel, and
# runs validate.sh, which signs in as both users in a headless browser.
#
# Needs CLOUDFLARE_API_TOKEN and the ARM_* variables in the environment
# (see check_env.sh). Idempotent: a rerun changes nothing.
# ==============================================================================

set -euo pipefail

cd "$(dirname "$0")"

# The zone and host names, shared by every script and Terraform.
source ./lab.env

./check_env.sh

# The ACME provider writes the DNS-01 records with the same token, but
# reads it under this name.
export CLOUDFLARE_DNS_API_TOKEN="${CLOUDFLARE_API_TOKEN}"

# ==============================================================================
# THE SFTP USER'S KEY PAIR
# ==============================================================================
#
# Made here, on this machine, once: keys/<user> (private) and
# keys/<user>.pub. Terraform reads only the .pub file, so the private key
# never leaves keys/ (git-ignored) and is never in state or Azure.
# ==============================================================================

sftp_user="sftpuser"
if [[ ! -f "keys/${sftp_user}" ]]; then
  echo "NOTE: Making the SFTP key pair in keys/${sftp_user}."
  install -d -m 700 keys
  ssh-keygen -q -t ed25519 -N "" -C "${sftp_user}@agw-cft-lab" \
    -f "keys/${sftp_user}"
fi

# ==============================================================================
# THE HEADLESS BROWSER FOR VALIDATE.SH
# ==============================================================================
#
# Entra's sign-in page needs a real browser. Playwright and its Chromium
# go in .venv (git-ignored), once; a rerun reuses them.
# ==============================================================================

if ! .venv/bin/python -c "import playwright" 2>/dev/null; then
  echo "NOTE: Installing Playwright and headless Chromium in .venv."
  python3 -m venv .venv
  .venv/bin/pip install -q playwright
  .venv/bin/playwright install chromium
fi

# ==============================================================================
# BUILD
# ==============================================================================

echo "NOTE: Building the lab: certificates, VNet, gateway, Entra, Access,"
echo "NOTE: one tunnel."

cd 01-lab
terraform init -input=false
terraform apply -auto-approve -input=false
rg=$(terraform output -raw resource_group)
appgw=$(terraform output -raw appgw_name)
account_id=$(terraform output -raw account_id)
tunnel_id=$(terraform output -raw tunnel_id)
cd ..

# ==============================================================================
# WAIT FOR THE BACKENDS
# ==============================================================================
#
# A healthy backend proves NGINX finished its boot script and that the
# gateway trusts its certificate. Polls for up to 10 minutes.
# ==============================================================================

echo "NOTE: Waiting for the gateway's backends to pass the health probe."

healthy=""
for attempt in $(seq 1 60); do
  healthy=$(az network application-gateway show-backend-health \
      -g "${rg}" -n "${appgw}" -o json 2>/dev/null \
    | jq -r '[.backendAddressPools[].backendHttpSettingsCollection[]
              .servers[].health] | if length > 0 and all(. == "Healthy")
              then "yes" else "no" end' || echo no)
  [[ "${healthy}" == "yes" ]] && break
  sleep 10
done
if [[ "${healthy}" != "yes" ]]; then
  echo "ERROR: The gateway has an unhealthy backend:"
  az network application-gateway show-backend-health -g "${rg}" \
    -n "${appgw}" --query "backendAddressPools[].backendHttpSettingsCollection[].servers[]" \
    -o table
  exit 1
fi
echo "NOTE: Every backend is healthy."

# ==============================================================================
# WAIT FOR THE TUNNEL
# ==============================================================================
#
# The connector installs Docker and reads its token at boot, then dials
# Cloudflare; until then Cloudflare answers the sites with error 1033.
# Polls the tunnel's status for up to 10 minutes.
# ==============================================================================

echo "NOTE: Waiting for the cloudflared connector to bring the tunnel up."

status=unknown
for attempt in $(seq 1 60); do
  status=$(curl -sS --max-time 20 \
    -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
    "https://api.cloudflare.com/client/v4/accounts/${account_id}/cfd_tunnel/${tunnel_id}" \
    | jq -r '.result.status // "unknown"')
  [[ "${status}" == "healthy" ]] && break
  sleep 10
done
if [[ "${status}" != "healthy" ]]; then
  echo "ERROR: The tunnel is ${status}. Check the connector with Run Command:"
  echo "       /var/log/agw-cft-connector.log, docker ps"
  exit 1
fi
echo "NOTE: Tunnel is healthy."

./validate.sh
