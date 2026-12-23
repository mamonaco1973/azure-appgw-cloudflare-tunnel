#!/bin/bash
# ==============================================================================
# destroy.sh — tear down the Azure Cloudflare Tunnel + Access + Entra lab
#
# One terraform destroy removes everything the lab made:
#
#   Azure       the resource group and all in it: VNet, NAT gateway and
#               its IP, Application Gateway, load balancer, four VMs,
#               Key Vault (deleted, then purged from soft delete)
#   Entra ID    the app registration and its secret and consent, the two
#               lab users and the group "allowed"
#   Cloudflare  the tunnel, its routes and CNAMEs, the Access apps,
#               policies, service token and Entra login
#   Let's       each site's certificate is revoked
#   Encrypt
#
# Then it checks that nothing is left in any of the three places. The
# Cloudflare zone, its other records, the Zero Trust organization and the
# subscription's App Gateway feature registration are never touched. Safe
# to rerun.
# ==============================================================================

set -euo pipefail

cd "$(dirname "$0")"

# Same names apply.sh used.
source ./lab.env

./check_env.sh > /dev/null
export CLOUDFLARE_DNS_API_TOKEN="${CLOUDFLARE_API_TOKEN}"

cd 01-lab
terraform init -input=false > /dev/null

if [[ -n "$(terraform state list 2>/dev/null)" ]]; then
  echo "NOTE: Destroying the lab in Azure, Entra ID and at Cloudflare."
  # Cloudflare keeps the connector's connections open for a minute or two
  # after the VM is gone, and refuses to delete the tunnel until they
  # close (error 1022). Everything else is gone by then, so waiting and
  # running destroy again finishes the job.
  for attempt in 1 2 3 4; do
    if terraform destroy -auto-approve -input=false; then
      break
    fi
    if [[ "${attempt}" -eq 4 ]]; then
      echo "ERROR: terraform destroy failed four times; rerun destroy.sh."
      exit 1
    fi
    echo "NOTE: Retrying in 60s (the tunnel may still show connections)."
    sleep 60
  done
else
  echo "NOTE: 01-lab has nothing deployed."
fi
cd ..

# The lab users' authenticator secrets (validate.sh's MFA): their
# accounts are gone, so the secrets are useless. The SFTP key pair stays
# for the next build.
rm -f keys/totp-*

# ==============================================================================
# VERIFY: NOTHING LEFT BEHIND
# ==============================================================================
#
# By name and tag, not from state, so it also catches what a failed run
# left. Azure's tag search lags a resource group delete by a minute or
# two, so a hit only counts if it is still there after a few retries.
# ==============================================================================

echo "NOTE: Checking for anything the lab left behind."

tenant_domain=$(az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/domains" \
  --query "value[?isDefault].id | [0]" -o tsv)
account_id=$(curl -sS --max-time 20 \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  "https://api.cloudflare.com/client/v4/zones?name=${ZONE_NAME}" \
  | jq -r '.result[0].account.id')

cf_get() {
  curl -sS --max-time 20 -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
    "https://api.cloudflare.com/client/v4/$1"
}
graph_count() {
  az rest --method GET --url "https://graph.microsoft.com/v1.0/$1" \
    --headers ConsistencyLevel=eventual --query "length(value)" -o tsv \
    2>/dev/null || echo "?"
}

leftovers() {
  # Azure
  if [[ "$(az group exists -n agw-cft-rg)" == "true" ]]; then
    echo "Azure resource group agw-cft-rg"
  fi
  az resource list --tag lab=azure-appgw-cloudflare-tunnel \
    --query "[].id" -o tsv 2>/dev/null
  az keyvault list-deleted --resource-type vault \
    --query "[?starts_with(name, 'agw-cft-kv-')].name" -o tsv 2>/dev/null \
    | sed 's/^/Key Vault in soft delete: /'

  # Entra ID
  local n
  n=$(graph_count "applications?\$filter=displayName%20eq%20'agw-cft-access'")
  [[ "${n}" == "0" ]] || echo "Entra app registration agw-cft-access (${n})"
  for u in allowed denied; do
    n=$(graph_count "users?\$filter=userPrincipalName%20eq%20'${u}@${tenant_domain}'")
    [[ "${n}" == "0" ]] || echo "Entra user ${u}@<tenant>"
  done
  n=$(graph_count "groups?\$filter=displayName%20eq%20'allowed'")
  [[ "${n}" == "0" ]] || echo "Entra group allowed (${n})"

  # Cloudflare
  cf_get "accounts/${account_id}/cfd_tunnel?is_deleted=false&name=agw-cft" \
    | jq -r '.result[]? | "Cloudflare tunnel \(.name) \(.id)"'
  cf_get "accounts/${account_id}/access/apps" \
    | jq -r '.result[]? | select(.name | startswith("agw-cft")) | "Access app \(.name)"'
  cf_get "accounts/${account_id}/access/policies" \
    | jq -r '.result[]? | select(.name | startswith("agw-cft")) | "Access policy \(.name)"'
  cf_get "accounts/${account_id}/access/service_tokens" \
    | jq -r '.result[]? | select(.name | startswith("agw-cft")) | "Service token \(.name)"'
  cf_get "accounts/${account_id}/access/identity_providers" \
    | jq -r '.result[]? | select(.name | contains("agw-cft")) | "Access login \(.name)"'
  local zone_id
  zone_id=$(cf_get "zones?name=${ZONE_NAME}" | jq -r '.result[0].id')
  for name in azure-site1 azure-site2 azure-sftp _acme-challenge.azure-site1 _acme-challenge.azure-site2; do
    cf_get "zones/${zone_id}/dns_records?name=${name}.${ZONE_NAME}" \
      | jq -r '.result[]? | "DNS record \(.type) \(.name)"'
  done
}

left=""
for _ in $(seq 1 12); do
  left=$(leftovers | sed '/^$/d')
  [[ -z "${left}" ]] && break
  sleep 15
done

if [[ -n "${left}" ]]; then
  echo "ERROR: Still present:"
  sed 's/^/       /' <<<"${left}"
  exit 1
fi

echo "NOTE: Nothing left in Azure, Entra ID or Cloudflare."
echo "NOTE: Teardown complete."
