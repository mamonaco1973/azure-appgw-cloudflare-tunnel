#!/bin/bash
# ==============================================================================
# check_env.sh — confirm tools, the Azure login, the App Gateway feature,
#                the Cloudflare token, zone and Zero Trust organization
#
# The lab needs:
#
#   ARM_CLIENT_ID, ARM_CLIENT_SECRET, ARM_SUBSCRIPTION_ID, ARM_TENANT_ID
#                          a service principal, which Terraform's azurerm
#                          and azuread providers read too. It creates an
#                          app registration, two users and a group, so it
#                          needs a directory role that allows that (User
#                          Administrator + Application Administrator, or
#                          Global Administrator) and, for the Key Vault
#                          and VMs, Contributor on the subscription
#   EnableApplicationGatewayNetworkIsolation
#                          registered on the subscription, for a
#                          private-only Application Gateway (see README)
#   CLOUDFLARE_API_TOKEN   exported in the shell (the provider reads it
#                          from there), with
#                            Zone     DNS                            Edit
#                            Account  Cloudflare Tunnel              Edit
#                            Account  Access: Apps and Policies      Edit
#                            Account  Access: Organizations,
#                                     Identity Providers, and Groups Edit
#                            Account  Access: Service Tokens         Edit
#   ZONE_NAME              an active Cloudflare zone that public DNS is
#                          delegated to (Let's Encrypt checks the DNS-01
#                          record through public DNS)
#   Zero Trust             set up once in the dashboard (a team name and
#                          a plan; Free is enough)
#
# Read-only. Edit permissions can only be proven by writing, so a token
# that can read but not edit shows up at apply time.
# ==============================================================================

set -euo pipefail

cd "$(dirname "$0")"
source ./lab.env

echo "NOTE: Validating that required commands are found in your PATH."
# cloudflared, sftp and ssh-keygen are for SFTP: the key pair and the
# client side of the tunnel. python3 runs the browser sign-in checks.
commands=("az" "terraform" "jq" "openssl" "curl" "dig" "python3" "cloudflared" "sftp" "ssh-keygen")

all_found=true
for cmd in "${commands[@]}"; do
  if ! command -v "$cmd" &> /dev/null; then
    echo "ERROR: $cmd is not found in the current PATH."
    all_found=false
  else
    echo "NOTE: $cmd is found in the current PATH."
  fi
done

if [ "$all_found" = true ]; then
  echo "NOTE: All required commands are available."
else
  echo "ERROR: One or more commands are missing."
  exit 1
fi

# ------------------------------------------------------------------------------
# Azure service principal login
# ------------------------------------------------------------------------------

echo "NOTE: Validating that required environment variables are set."
required_vars=("ARM_CLIENT_ID" "ARM_CLIENT_SECRET" "ARM_SUBSCRIPTION_ID" "ARM_TENANT_ID")

all_set=true
for var in "${required_vars[@]}"; do
  if [ -z "${!var:-}" ]; then
    echo "ERROR: $var is not set or is empty."
    all_set=false
  else
    echo "NOTE: $var is set."
  fi
done

if [ "$all_set" != true ]; then
  echo "ERROR: One or more environment variables are missing."
  exit 1
fi

echo "NOTE: Logging in to Azure using Service Principal..."
if ! az login --service-principal \
    --username "$ARM_CLIENT_ID" \
    --password "$ARM_CLIENT_SECRET" \
    --tenant "$ARM_TENANT_ID" > /dev/null 2>&1; then
  echo "ERROR: Azure login failed. Verify credentials and environment variables."
  exit 1
fi
az account set --subscription "$ARM_SUBSCRIPTION_ID"
echo "NOTE: Successfully logged into Azure."

# ------------------------------------------------------------------------------
# Private-only Application Gateway
# ------------------------------------------------------------------------------
# Without this feature a v2 gateway insists on a public frontend IP. It is
# a one-time, subscription-wide opt-in; the README shows the two commands.
# ------------------------------------------------------------------------------

feature=$(az feature show --namespace Microsoft.Network \
  --name EnableApplicationGatewayNetworkIsolation \
  --query properties.state -o tsv 2>/dev/null || echo unknown)
if [[ "${feature}" != "Registered" ]]; then
  echo "ERROR: EnableApplicationGatewayNetworkIsolation is ${feature}."
  echo "       az feature register --namespace Microsoft.Network \\"
  echo "         --name EnableApplicationGatewayNetworkIsolation"
  echo "       az provider register -n Microsoft.Network --wait"
  exit 1
fi
echo "NOTE: Private-only Application Gateway is enabled (feature registered)."

# ------------------------------------------------------------------------------
# The Cloudflare token
# ------------------------------------------------------------------------------

echo "NOTE: Checking the Cloudflare API token."

if [[ -z "${CLOUDFLARE_API_TOKEN:-}" ]]; then
  echo "ERROR: CLOUDFLARE_API_TOKEN is not set. Create an API token with"
  echo "       Zone > DNS > Edit for ${ZONE_NAME} and export it:"
  echo "         export CLOUDFLARE_API_TOKEN=..."
  exit 1
fi

# ------------------------------------------------------------------------------
# The zone, as the token sees it
# ------------------------------------------------------------------------------
# Listing zones by name works for user and account tokens alike, and an
# empty answer means the token was not given this zone.
# ------------------------------------------------------------------------------

zones=$(curl -sS --max-time 20 \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  "https://api.cloudflare.com/client/v4/zones?name=${ZONE_NAME}")

if [[ "$(jq -r '.success' <<<"${zones}")" != "true" ]]; then
  echo "ERROR: Cloudflare rejected the token:"
  jq -r '.errors[] | "       \(.code) \(.message)"' <<<"${zones}"
  exit 1
fi

zone_status=$(jq -r '.result[0].status // empty' <<<"${zones}")
if [[ -z "${zone_status}" ]]; then
  echo "ERROR: The token cannot see a zone named ${ZONE_NAME}."
  echo "       Check ZONE_NAME in lab.env and the token's zone resources."
  exit 1
fi
if [[ "${zone_status}" != "active" ]]; then
  echo "ERROR: Cloudflare zone ${ZONE_NAME} is ${zone_status}, not active."
  echo "       Point the registrar's name servers at Cloudflare first."
  exit 1
fi
echo "NOTE: The token can see Cloudflare zone ${ZONE_NAME} (active)."

# ------------------------------------------------------------------------------
# Zero Trust: the organization, tunnels, Access apps, identity providers
# ------------------------------------------------------------------------------
# Each list call needs the matching account permission. The organization
# exists only once Zero Trust has been set up in the dashboard; its
# auth_domain is <team>.cloudflareaccess.com.
# ------------------------------------------------------------------------------

account_id=$(jq -r '.result[0].account.id' <<<"${zones}")

cf_get() {
  curl -sS --max-time 20 -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
    "https://api.cloudflare.com/client/v4/accounts/${account_id}/$1"
}

team=$(cf_get "access/organizations" | jq -r '.result.auth_domain // empty')
if [[ -z "${team}" ]]; then
  echo "ERROR: No Zero Trust organization found for this account, or the"
  echo "       token lacks Access: Organizations, Identity Providers, and"
  echo "       Groups. Set up Zero Trust in the dashboard (team name, Free"
  echo "       plan) and check the token."
  exit 1
fi
echo "NOTE: Zero Trust team domain is ${team}."

perm_ok=true
for check in "cfd_tunnel?is_deleted=false|Cloudflare Tunnel" \
             "access/service_tokens|Access: Service Tokens" \
             "access/apps|Access: Apps and Policies" \
             "access/identity_providers|Access: Organizations, Identity Providers, and Groups"; do
  path=${check%%|*}
  perm=${check#*|}
  if [[ "$(cf_get "${path}" | jq -r '.success')" != "true" ]]; then
    echo "ERROR: The token cannot read ${path%%\?*}: add Account > ${perm} > Edit."
    perm_ok=false
  fi
done
if [[ "${perm_ok}" != true ]]; then
  exit 1
fi
echo "NOTE: The token can read tunnels, Access apps and identity providers."

# ------------------------------------------------------------------------------
# Public delegation
# ------------------------------------------------------------------------------
# The records only count if public DNS asks Cloudflare: Let's Encrypt
# and browsers never see a zone the domain is not delegated to.
# ------------------------------------------------------------------------------

cf_ns=$(jq -r '.result[0].name_servers[]' <<<"${zones}" | sort)
public_ns=$(dig +short NS "${ZONE_NAME}" | sed 's/\.$//' | sort)
if [[ "${cf_ns}" != "${public_ns}" ]]; then
  echo "ERROR: Public DNS for ${ZONE_NAME} is not delegated to Cloudflare."
  echo "       Cloudflare: $(echo ${cf_ns})"
  echo "       Public:     $(echo ${public_ns:-none})"
  exit 1
fi
echo "NOTE: ${ZONE_NAME} is served by $(echo ${cf_ns})."
