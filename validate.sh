#!/bin/bash
# ==============================================================================
# validate.sh — check both sites, SFTP, the one tunnel, and the Entra
#               sign-ins
#
# For each site (azure-site1, azure-site2):
#
#   <site> record        <site>.<zone> is a proxied CNAME to THE tunnel
#   <site> certificate   the gateway's listener for the site holds the
#                        Let's Encrypt certificate issued for that name
#   <site> backend       the gateway's HTTPS probe finds NGINX healthy,
#                        through the lab CA's certificate
#   <site> /healthz      public: 200 with the site's JSON and no sign-in
#                        (Access bypass), while /healthz/x is refused
#
# Then, once for the lab:
#
#   Private gateway      the Application Gateway's only frontend is a
#                        private address
#   Public IPs           exactly one in the lab, on the NAT gateway; no
#                        NIC, gateway or load balancer has one
#   No inbound           no NSG rule allows any inbound traffic from the
#                        internet, "*" or a public range
#   Tunnel               Cloudflare reports the one tunnel healthy, with
#                        a route for every name
#   Token in Key Vault   the tunnel token is a Key Vault secret, and the
#                        connector's identity may only read secrets
#   Access gate          without a session, every site redirects to the
#                        Access login on the team domain
#   From the VNet        curl on a backend (Run Command) leaves through
#                        the NAT gateway; Access admits that IP without a
#                        sign-in (Service Auth), so every site is 200
#   Login page           Access sends the browser on to the Entra sign-in
#                        for this tenant
#   Entra group          allowed@ is in "allowed", denied@ is not
#   allowed -> site1     signs in (headless browser) and gets site1's
#                        page, which names the user
#   allowed -> site2     same browser: site2 opens WITHOUT a password
#                        (single sign-on)
#   denied               signs in to Entra, and Access refuses (not in
#                        "allowed")
#   sftp record + ILB    azure-sftp.<zone> is a proxied CNAME to the
#                        tunnel, the load balancer is internal and the
#                        SFTP server is in its pool
#   SFTP login           key login through Access (service token) and
#                        the tunnel: put + ls in /upload, chrooted
#   SFTP no shell        the same user asking for a command is refused
#   SFTP needs Access    without the token, azure-sftp.<zone> redirects
#                        to the Access sign-in
#   Key exchange         the edge negotiates X25519MLKEM768
#
# DNS checks ask one of the zone's Cloudflare name servers directly, and
# requests to the sites go to edge addresses from it, so a local DNS cache
# from an earlier run cannot fail them.
# ==============================================================================

set -euo pipefail

cd "$(dirname "$0")"

source ./lab.env

if [[ -z "${CLOUDFLARE_API_TOKEN:-}" ]]; then
  echo "ERROR: CLOUDFLARE_API_TOKEN is not set; several checks read the"
  echo "       records and the tunnel from the Cloudflare API."
  exit 1
fi

# ------------------------------------------------------------------------------
# Lab values
# ------------------------------------------------------------------------------
# One terraform output call for all values: each takes a few seconds.
# ------------------------------------------------------------------------------

outputs=$(terraform -chdir=01-lab output -json 2>/dev/null || echo '{}')
out() {
  jq -r --arg k "$1" '.[$k].value // empty' <<<"${outputs}"
}
# site SITE FIELD — a value from the sites output.
site() {
  jq -r --arg s "$1" --arg f "$2" '.sites.value[$s][$f] // empty' \
    <<<"${outputs}"
}

mapfile -t sites < <(jq -r '.sites.value // {} | keys[]' <<<"${outputs}")
tunnel_id=$(out tunnel_id)
if [[ ${#sites[@]} -eq 0 || -z "${tunnel_id}" ]]; then
  echo "ERROR: The lab is not deployed. Run ./apply.sh first."
  exit 1
fi

zone_id=$(out zone_id)
account_id=$(out account_id)
team=$(out team_domain)
rg=$(out resource_group)
appgw=$(out appgw_name)
tenant_id=$(out tenant_id)
first=${sites[0]}
first_fqdn=$(site "${first}" fqdn)

user_upn() { jq -r --arg u "$1" '.lab_users.value[$u].upn' <<<"${outputs}"; }
user_pass() { jq -r --arg u "$1" '.lab_users.value[$u].password' <<<"${outputs}"; }
user_oid() { jq -r --arg u "$1" '.lab_users.value[$u].object_id' <<<"${outputs}"; }

cf_api() {
  curl -sS --max-time 20 -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
    "https://api.cloudflare.com/client/v4/$1"
}

ns=$(dig +short NS "${ZONE_NAME}" | sed 's/\.$//' | sort | head -n 1 || true)

# One edge address per name, straight from the zone's name server; curl
# --resolve options and Chromium resolver rules send every request there.
declare -A edge_ip
resolve=()
rules=()
sftp_fqdn=$(jq -r '.sftp.value.fqdn' <<<"${outputs}")
for f in $(for s in "${sites[@]}"; do site "${s}" fqdn; done) "${sftp_fqdn}"; do
  edge_ip[${f}]=$(dig +short A "${f}" @"${ns}" \
    | grep -E '^[0-9.]+$' | head -n 1 || true)
  if [[ -n "${edge_ip[${f}]}" ]]; then
    resolve+=(--resolve "${f}:443:${edge_ip[${f}]}")
    rules+=("MAP ${f} ${edge_ip[${f}]}")
  fi
done
signin_resolve=$(IFS=,; echo "${rules[*]}")

echo ""
echo "============================================================"
echo "Azure App Gateway + Cloudflare Tunnel Lab - Validation Output"
echo "============================================================"
echo ""
for s in "${sites[@]}"; do
  printf "NOTE: %-13s %s\n" "${s}:" "https://$(site "${s}" fqdn)/"
done
printf "NOTE: %-13s %s\n" "SFTP:" "${sftp_fqdn}"
printf "NOTE: %-13s %s\n" "Tunnel:" "${tunnel_id} (one, shared)"
printf "NOTE: %-13s %s\n" "Team domain:" "${team}"
echo ""

failed=0
n=0

result() {
  local name=$1 detail=$2 ok=$3 status=PASS
  n=$((n + 1))
  if [[ "${ok}" == "skip" ]]; then
    status=SKIP
  elif [[ "${ok}" != "yes" ]]; then
    status=FAIL
    failed=$((failed + 1))
  fi
  printf "%-2s %-21s %-48s %s\n" "${n}" "${name}" "${detail:0:48}" "${status}"
}

printf "%-2s %-21s %-48s %s\n" "#" "Check" "Result" "Status"
printf "%-2s %-21s %-48s %s\n" "--" "--------------------" \
  "-----------------------------------------------" "------"

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT

# The gateway's backend health, once for all sites (it takes ~20 s).
backend_health=$(az network application-gateway show-backend-health \
  -g "${rg}" -n "${appgw}" -o json 2>/dev/null || echo '{}')

# ==============================================================================
# PER SITE
# ==============================================================================

for s in "${sites[@]}"; do
  fqdn=$(site "${s}" fqdn)

  # ----------------------------------------------------------------------------
  # Record: a proxied CNAME to the one tunnel
  # ----------------------------------------------------------------------------

  ok=no
  record=$(cf_api "zones/${zone_id}/dns_records?type=CNAME&name=${fqdn}" \
    | jq '.result[0] // {}')
  if [[ "$(jq -r '.content // empty' <<<"${record}")" != "${tunnel_id}.cfargotunnel.com" ]]; then
    detail="no CNAME to the tunnel"
  elif [[ "$(jq -r '.proxied' <<<"${record}")" != "true" ]]; then
    detail="not proxied: a tunnel needs the orange cloud"
  elif [[ -z "${edge_ip[${fqdn}]}" ]]; then
    detail="no answer from ${ns}"
  else
    detail="proxied CNAME -> ${tunnel_id:0:8}....cfargotunnel.com"
    ok=yes
  fi
  result "${s} record" "${detail}" "${ok}"

  # ----------------------------------------------------------------------------
  # Certificate: the listener's certificate is the site's Let's Encrypt one
  # ----------------------------------------------------------------------------
  # Azure returns a listener certificate's public part as base64 PKCS#7.
  # Its fingerprint must equal the one Terraform got from Let's Encrypt,
  # and the certificate must name the site and be in date.
  # ----------------------------------------------------------------------------

  ok=no
  site "${s}" cert_pem > "${work}/le.pem"
  az network application-gateway ssl-cert show -g "${rg}" \
      --gateway-name "${appgw}" -n "${s}" --query publicCertData -o tsv \
      2>/dev/null | base64 -d 2>/dev/null \
    | openssl pkcs7 -inform DER -print_certs 2>/dev/null \
    | openssl x509 2>/dev/null > "${work}/gw.pem" || true
  fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null; }
  issuer=$(openssl x509 -in "${work}/le.pem" -noout -issuer 2>/dev/null \
    | sed 's/.*O *= *//; s/,.*//')
  listener_host=$(az network application-gateway http-listener show \
    -g "${rg}" --gateway-name "${appgw}" -n "${s}" \
    --query "hostNames[0] || hostName" -o tsv 2>/dev/null || true)
  if [[ ! -s "${work}/gw.pem" ]]; then
    detail="no certificate on the gateway for ${s}"
  elif [[ "$(fp "${work}/gw.pem")" != "$(fp "${work}/le.pem")" ]]; then
    detail="gateway certificate differs from Terraform's"
  elif ! openssl x509 -in "${work}/le.pem" -noout -checkhost "${fqdn}" \
       | grep -q "does match"; then
    detail="certificate does not name ${fqdn}"
  elif ! openssl x509 -in "${work}/le.pem" -noout -checkend 0 >/dev/null; then
    detail="certificate expired"
  elif [[ "${listener_host}" != "${fqdn}" ]]; then
    detail="listener host is ${listener_host:-unset}"
  else
    detail="${issuer}, on the ${fqdn%%.*} listener"
    ok=yes
  fi
  result "${s} certificate" "${detail}" "${ok}"

  # ----------------------------------------------------------------------------
  # Backend: healthy behind the gateway's HTTPS probe
  # ----------------------------------------------------------------------------

  ok=no
  health=$(jq -r --arg s "${s}" '[.backendAddressPools[]?
      | select(.backendAddressPool.id | endswith("/" + $s))
      | .backendHttpSettingsCollection[].servers[].health] | join(",")' \
    <<<"${backend_health}")
  if [[ "${health}" == "Healthy" ]]; then
    detail="$(site "${s}" backend_ip) Healthy (HTTPS, lab CA checked)"
    ok=yes
  else
    detail="probe says ${health:-nothing}"
  fi
  result "${s} backend" "${detail}" "${ok}"

  # ----------------------------------------------------------------------------
  # /healthz: the public exception
  # ----------------------------------------------------------------------------
  # No cookies, no sign-in: 200 with the site's own JSON. A path below it
  # must NOT get through: the tunnel's /healthz rule matches that exact
  # path only, so it falls to the site's main rule and its token check.
  # ----------------------------------------------------------------------------

  ok=no
  body=$(curl -sS --max-time 15 "${resolve[@]}" -w '\n%{http_code}' \
    "https://${fqdn}/healthz" 2>/dev/null || echo "000")
  code=${body##*$'\n'}
  json=${body%$'\n'*}
  below=$(curl -sS -o /dev/null --max-time 15 "${resolve[@]}" \
    -w '%{http_code}' "https://${fqdn}/healthz/x" 2>/dev/null || echo "000")
  if [[ "${code}" != "200" ]]; then
    detail="/healthz answered ${code}, not 200"
  elif [[ "$(jq -r '.site // empty' <<<"${json}" 2>/dev/null)" != "${s}" ]]; then
    detail="/healthz 200, but not ${s}'s JSON"
  elif [[ "${below}" == "200" ]]; then
    detail="/healthz/x is public too (200)"
  else
    detail="public 200 ($(jq -r .vm <<<"${json}")), /healthz/x ${below}"
    ok=yes
  fi
  result "${s} /healthz" "${detail}" "${ok}"
done

# ==============================================================================
# THE LAB
# ==============================================================================

# ------------------------------------------------------------------------------
# Private gateway: no public frontend
# ------------------------------------------------------------------------------

ok=no
frontends=$(az network application-gateway show -g "${rg}" -n "${appgw}" \
  --query "frontendIPConfigurations[].{ip:privateIPAddress,pub:publicIPAddress.id}" \
  -o json 2>/dev/null || echo '[]')
pub=$(jq '[.[] | select(.pub != null)] | length' <<<"${frontends}")
priv=$(jq -r '[.[] | select(.ip != null) | .ip] | join(",")' <<<"${frontends}")
if [[ "${pub}" != "0" ]]; then
  detail="${pub} public frontend(s)"
elif [[ "${priv}" != "$(out appgw_private_ip)" ]]; then
  detail="frontends: ${priv:-none}"
else
  detail="only frontend: private ${priv}:443"
  ok=yes
fi
result "Private gateway" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# Public IPs: the NAT gateway's, and nothing else
# ------------------------------------------------------------------------------

ok=no
pips=$(az network public-ip list -g "${rg}" -o json 2>/dev/null || echo '[]')
pip_count=$(jq length <<<"${pips}")
pip_owner=$(jq -r '.[0].natGateway.id // .[0].ipConfiguration.id // "none"' \
  <<<"${pips}")
nic_pips=$(az network nic list -g "${rg}" \
  --query "[].ipConfigurations[?publicIPAddress != null] | [] | length(@)" \
  -o tsv 2>/dev/null || echo "?")
if [[ "${pip_count}" != "1" ]]; then
  detail="${pip_count} public IPs in the lab"
elif [[ "${pip_owner}" != */natGateways/* ]]; then
  detail="the one public IP is not the NAT gateway's"
elif [[ "${nic_pips}" != "0" ]]; then
  detail="${nic_pips} NIC(s) have a public IP"
else
  detail="1: $(out nat_public_ip) on the NAT gateway (outbound)"
  ok=yes
fi
result "Public IPs" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# No inbound from the internet
# ------------------------------------------------------------------------------
# Every inbound Allow rule in every NSG of the lab must name private
# addresses (or Azure's VirtualNetwork / AzureLoadBalancer tags). Any
# "*", "Internet", 0.0.0.0/0 or public range fails the check.
# ------------------------------------------------------------------------------

ok=no
open_rules=$(az network nsg list -g "${rg}" -o json 2>/dev/null \
  | jq -r '[.[] | .name as $nsg | (.securityRules + .defaultSecurityRules)[]
      | select(.direction == "Inbound" and .access == "Allow")
      | ([.sourceAddressPrefix] + (.sourceAddressPrefixes // []))[]
      | select(. != null and . != "")
      | select(test("^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)|^VirtualNetwork$|^AzureLoadBalancer$") | not)
      | "\($nsg):\(.)"] | unique | join(" ")')
nsgs=$(az network nsg list -g "${rg}" --query "length(@)" -o tsv 2>/dev/null || echo 0)
if [[ "${nsgs}" == "0" ]]; then
  detail="no NSGs found"
elif [[ -z "${open_rules}" ]]; then
  detail="${nsgs} NSGs: no allow from the internet"
  ok=yes
else
  detail="open: ${open_rules}"
fi
result "No inbound" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# Tunnel: healthy, routes for every name
# ------------------------------------------------------------------------------

ok=no
tunnel=$(cf_api "accounts/${account_id}/cfd_tunnel/${tunnel_id}" \
  | jq '.result // {}')
t_status=$(jq -r '.status // "unknown"' <<<"${tunnel}")
t_conns=$(jq '[.connections[]?] | length' <<<"${tunnel}")
routes=$(cf_api "accounts/${account_id}/cfd_tunnel/${tunnel_id}/configurations" \
  | jq -r '[.result.config.ingress[]?.hostname // empty] | unique | join(",")')
want=$( (for s in "${sites[@]}"; do site "${s}" fqdn; done;
  echo "${sftp_fqdn}") | sort | paste -sd,)
if [[ "${t_status}" != "healthy" || "${t_conns}" -eq 0 ]]; then
  detail="${t_status}, ${t_conns} connections"
elif [[ "${routes}" != "${want}" ]]; then
  detail="routes: ${routes:-none}"
else
  detail="healthy, ${t_conns} conns, 3 names, one tunnel"
  ok=yes
fi
result "Tunnel" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# Token in Key Vault, readable by the connector only
# ------------------------------------------------------------------------------
# The secret's metadata only; its value is never printed. The connector's
# access policy must allow reading secrets and nothing else.
# ------------------------------------------------------------------------------

ok=no
kv=$(out key_vault_name)
secret_id=$(az keyvault secret show --vault-name "${kv}" -n tunnel-token \
  --query id -o tsv 2>/dev/null || true)
conn_oid=$(az vm show -g "${rg}" -n "$(out connector_vm)" \
  --query identity.principalId -o tsv 2>/dev/null || true)
conn_perms=$(az keyvault show -n "${kv}" -o json 2>/dev/null \
  | jq -r --arg o "${conn_oid}" '.properties.accessPolicies[]
      | select(.objectId == $o)
      | [(.permissions.secrets // [])[] | ascii_downcase] | sort | join(",")' \
  || true)
if [[ -z "${secret_id}" ]]; then
  detail="no tunnel-token secret in ${kv}"
elif [[ "${conn_perms}" != "get" ]]; then
  detail="connector may: ${conn_perms:-nothing}"
else
  detail="${kv}/tunnel-token, connector: get only"
  ok=yes
fi
result "Token in Key Vault" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# Access gate, on every site
# ------------------------------------------------------------------------------

ok=yes
gated=()
for s in "${sites[@]}"; do
  f=$(site "${s}" fqdn)
  read -r code location < <(curl -sS -o /dev/null --max-time 15 \
    "${resolve[@]}" -w '%{http_code} %{redirect_url}\n' "https://${f}/" \
    2>/dev/null || echo "000 -")
  if [[ "${code}" == "302" \
        && "${location}" == "https://${team}/cdn-cgi/access/login/${f}"* ]]; then
    gated+=("${s}")
  else
    ok=no
    detail="${s}: ${code} -> ${location:0:30}"
  fi
done
if [[ "${ok}" == yes ]]; then
  detail="${gated[*]} -> 302 to ${team%%.*}"
fi
result "Access gate" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# From the VNet: admitted by IP, no sign-in
# ------------------------------------------------------------------------------
# Run curl on the first site's backend with Run Command. Its requests
# leave through the NAT gateway, so Cloudflare sees the NAT IP, which the
# from_vnet policy (Service Auth) admits without a login. Every site must
# answer 200 with its own page.
# ------------------------------------------------------------------------------

ok=no
nat_ip=$(out nat_public_ip)
probe_script=$(cat <<SCRIPT
echo "egress \$(curl -s --max-time 10 https://checkip.amazonaws.com)"
for f in $(for s in "${sites[@]}"; do site "${s}" fqdn; done | paste -sd' '); do
  curl -s --max-time 15 -o /tmp/p.html -w "\$f %{http_code} " "https://\$f/"
  grep -o '<title>[^<]*</title>' /tmp/p.html || echo none
done
SCRIPT
)
vnet_out=$(az vm run-command invoke -g "${rg}" -n "$(site "${first}" backend_vm)" \
  --command-id RunShellScript --scripts "${probe_script}" \
  --query "value[0].message" -o tsv 2>/dev/null || true)
egress=$(sed -n 's/^egress //p' <<<"${vnet_out}")
passed=0
for s in "${sites[@]}"; do
  grep -q "^$(site "${s}" fqdn) 200 <title>agw-cft ${s}</title>" \
    <<<"${vnet_out}" && passed=$((passed + 1))
done
if [[ -z "${vnet_out}" ]]; then
  detail="could not run curl on the backend"
elif [[ "${egress}" != "${nat_ip}" ]]; then
  detail="egress ${egress:-unknown}, not the NAT IP"
elif [[ ${passed} -ne ${#sites[@]} ]]; then
  detail="from NAT IP: only ${passed}/${#sites[@]} sites 200"
else
  detail="from ${nat_ip}: both sites 200, no sign-in"
  ok=yes
fi
result "From the VNet" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# Login page: Access hands the browser to Entra ID for this tenant
# ------------------------------------------------------------------------------
# The Access page sends the browser on with JavaScript, so take the link
# from the page instead of following a redirect.
# ------------------------------------------------------------------------------

ok=no
# Three tries: the Access page now and then comes back without the link.
idp_url=""
for attempt in 1 2 3; do
  curl -sS -L --max-time 30 "${resolve[@]}" -o "${work}/access.html" \
    "https://${first_fqdn}/" 2>/dev/null || true
  idp_url=$(grep -o 'https://login\.microsoftonline\.com/[^"]*' \
    "${work}/access.html" 2>/dev/null | head -n 1 | sed 's/&amp;/\&/g' || true)
  [[ -n "${idp_url}" ]] && break
  sleep 5
done
if [[ "${idp_url}" == "https://login.microsoftonline.com/${tenant_id}/"* ]]; then
  detail="Entra ID sign-in, tenant ${tenant_id:0:8}..."
  ok=yes
else
  detail="no Entra link: ${idp_url:0:30}"
fi
result "Login page" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# Entra group membership
# ------------------------------------------------------------------------------

ok=no
gid=$(out allowed_group_id)
members=$(az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/groups/${gid}/members?\$select=id" \
  --query "value[].id" -o tsv 2>/dev/null | sort | paste -sd,)
if [[ "${members}" == "$(user_oid allowed)" ]]; then
  detail="\"allowed\" = {allowed@}, denied@ not in it"
  ok=yes
else
  detail="members: ${members:-none}"
fi
result "Entra group" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# The sign-ins, in a headless browser
# ------------------------------------------------------------------------------
# signin.py follows Access to Entra, types the account and password, and
# reports where each URL ended. allowed visits both sites in one browser
# (the second must not ask for the password); denied visits the first.
# Security defaults make each new account register MFA at its first
# sign-in; signin.py registers an authenticator app and keeps its secret
# in keys/totp-<user object id> (git-ignored), then types its codes. A
# fresh account can take a minute to be usable, so a run that ends in an
# error is retried.
# ------------------------------------------------------------------------------

signin() {
  local who=$1 attempt res
  shift
  for attempt in 1 2 3; do
    res=$(SIGNIN_PASSWORD="$(user_pass "${who}")" \
      SIGNIN_RESOLVE="${signin_resolve}" \
      SIGNIN_TOTP_FILE="keys/totp-$(user_oid "${who}")" \
      .venv/bin/python -I signin.py "$(user_upn "${who}")" "$@" 2>/dev/null \
      || true)
    if [[ -n "${res}" ]] \
       && ! jq -e 'select(.result == "error")' <<<"${res}" >/dev/null; then
      break
    fi
    sleep 30
  done
  echo "${res}"
}

allowed=$(user_upn allowed)
mapfile -t allowed_runs < <(signin allowed \
  $(for s in "${sites[@]}"; do echo "https://$(site "${s}" fqdn)/"; done))

for i in "${!sites[@]}"; do
  s=${sites[$i]}
  r=${allowed_runs[$i]:-'{}'}
  ok=no
  res=$(jq -r '.result // "none"' <<<"${r}")
  user=$(jq -r '.user // empty' <<<"${r}")
  asked=$(jq -r '.password_asked // false' <<<"${r}")
  hop=$(jq -r '.backend_tls // empty' <<<"${r}")
  if [[ "${res}" != "page" ]]; then
    detail="${res}: $(jq -r '.detail // .final_url // ""' <<<"${r}")"
  elif [[ "$(jq -r .title <<<"${r}")" != "agw-cft ${s}" ]]; then
    detail="wrong page: $(jq -r .title <<<"${r}")"
  elif [[ "${user}" != "${allowed}" ]]; then
    detail="page, but user '${user}'"
  elif [[ "${i}" -eq 0 && "$(jq -r .proto <<<"${r}")" != "https" ]]; then
    detail="page, but proto $(jq -r .proto <<<"${r}")"
  elif [[ "${i}" -gt 0 && "${asked}" == "true" ]]; then
    detail="asked for the password again"
  elif [[ "${i}" -eq 0 ]]; then
    detail="${s} page as allowed@, gw->backend ${hop}"
    ok=yes
  else
    detail="${s} page, no password (single sign-on)"
    ok=yes
  fi
  result "allowed -> ${s}" "${detail}" "${ok}"
done

# ------------------------------------------------------------------------------
# denied
# ------------------------------------------------------------------------------
# Entra accepts the password; Access then refuses, because the account is
# not in "allowed". Access answers on its own page with "That account does
# not have access." (HTTP 200, not 403).
# ------------------------------------------------------------------------------

ok=no
r=$(signin denied "https://${first_fqdn}/")
r=${r:-'{}'}
res=$(jq -r '.result // "none"' <<<"${r}")
if [[ "${res}" == "denied" ]]; then
  detail="signed in to Entra, Access: no access"
  ok=yes
elif [[ "${res}" == "page" ]]; then
  detail="reached a site page"
else
  detail="${res}: $(jq -r '.detail // .final_url // ""' <<<"${r}")"
fi
result "denied" "${detail}" "${ok}"

# ==============================================================================
# SFTP
# ==============================================================================
#
# azure-sftp.<zone> goes through the same tunnel to the internal load
# balancer and the SFTP server. The client side is cloudflared access ssh
# as the SSH ProxyCommand, with the service token in the environment.
# ==============================================================================

sftp_user=$(jq -r '.sftp.value.user' <<<"${outputs}")
sftp_key="keys/${sftp_user}"

# ------------------------------------------------------------------------------
# SFTP record and load balancer
# ------------------------------------------------------------------------------

ok=no
record=$(cf_api "zones/${zone_id}/dns_records?type=CNAME&name=${sftp_fqdn}" \
  | jq '.result[0] // {}')
lb=$(az network lb show -g "${rg}" -n "$(jq -r '.sftp.value.ilb_name' <<<"${outputs}")" \
  -o json 2>/dev/null || echo '{}')
lb_pub=$(jq '[.frontendIPConfigurations[]? | select(.publicIPAddress != null)] | length' <<<"${lb}")
lb_ip=$(jq -r '.frontendIPConfigurations[0].privateIPAddress // empty' <<<"${lb}")
pool_ip=$(az network lb address-pool show -g "${rg}" \
  --lb-name "$(jq -r '.sftp.value.ilb_name' <<<"${outputs}")" -n sftp \
  --query "backendIPConfigurations[0].id" -o tsv 2>/dev/null || true)
if [[ "$(jq -r '.content // empty' <<<"${record}")" != "${tunnel_id}.cfargotunnel.com" \
      || "$(jq -r '.proxied' <<<"${record}")" != "true" ]]; then
  detail="no proxied CNAME to the tunnel"
elif [[ "${lb_pub}" != "0" || "${lb_ip}" != "$(jq -r '.sftp.value.ilb_ip' <<<"${outputs}")" ]]; then
  detail="load balancer not private-only"
elif [[ "${pool_ip}" != *"/agw-cft-sftp-nic/"* ]]; then
  detail="SFTP server not in the pool"
else
  detail="CNAME -> tunnel, ILB ${lb_ip}:22 -> sftp VM"
  ok=yes
fi
result "sftp record + ILB" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# sftp_run BATCHFILE — through Access and the tunnel
# ------------------------------------------------------------------------------
# A known_hosts file of our own, so the server's host key (new on every
# build) is accepted on first use without touching ~/.ssh.
# ------------------------------------------------------------------------------

export TUNNEL_SERVICE_TOKEN_ID TUNNEL_SERVICE_TOKEN_SECRET
TUNNEL_SERVICE_TOKEN_ID=$(jq -r '.sftp.value.token_client_id' <<<"${outputs}")
TUNNEL_SERVICE_TOKEN_SECRET=$(out sftp_token_secret)
ssh_opts=(-i "${sftp_key}" -o IdentitiesOnly=yes -o BatchMode=yes
  -o "UserKnownHostsFile=${work}/known_hosts"
  -o StrictHostKeyChecking=accept-new -o ConnectTimeout=20
  -o "ProxyCommand=cloudflared access ssh --hostname %h")

sftp_run() {
  timeout 60 sftp "${ssh_opts[@]}" -b "$1" "${sftp_user}@${sftp_fqdn}" 2>&1
}

# ------------------------------------------------------------------------------
# SFTP login: upload, list, and the chroot
# ------------------------------------------------------------------------------

ok=no
probe_file="validate-$(openssl rand -hex 3).txt"
echo "written by validate.sh" > "${work}/${probe_file}"
cat > "${work}/batch" <<BATCH
pwd
put ${work}/${probe_file} ${probe_file}
ls -1 /
ls -1
rm ${probe_file}
BATCH
sftp_out=""
if [[ ! -f "${sftp_key}" ]]; then
  detail="no private key at ${sftp_key}"
else
  sftp_out=$(sftp_run "${work}/batch" || true)
fi
root_list=$(sed -n '/^sftp> ls -1 \/$/,/^sftp> ls -1$/p' <<<"${sftp_out}" \
  | grep -v '^sftp>' | sed 's#^/##' | paste -sd,)
if [[ -z "${sftp_out}" ]]; then
  [[ -f "${sftp_key}" ]] && detail="no answer through the tunnel"
elif ! grep -q "Remote working directory: /upload" <<<"${sftp_out}"; then
  detail="login failed: $(tail -n 1 <<<"${sftp_out}" | cut -c1-30)"
elif ! grep -qx "${probe_file}" <<<"${sftp_out}"; then
  detail="logged in, but the upload is missing"
elif [[ "${root_list}" != "upload" ]]; then
  detail="/ shows ${root_list:-nothing}: not chrooted"
else
  detail="key login, put + ls in /upload, / = {upload}"
  ok=yes
fi
result "SFTP login" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# No shell
# ------------------------------------------------------------------------------

ok=no
shell_out=$(timeout 60 ssh "${ssh_opts[@]}" "${sftp_user}@${sftp_fqdn}" id \
  2>&1 || true)
if grep -q "uid=" <<<"${shell_out}"; then
  detail="a command ran: $(grep -o 'uid=[^ ]*' <<<"${shell_out}")"
elif grep -qi "sftp connections only" <<<"${shell_out}"; then
  detail="refused: \"This service allows sftp ... only\""
  ok=yes
else
  detail="no answer: $(tail -n 1 <<<"${shell_out}" | cut -c1-30)"
fi
result "SFTP no shell" "${detail}" "${ok}"
unset TUNNEL_SERVICE_TOKEN_ID TUNNEL_SERVICE_TOKEN_SECRET

# ------------------------------------------------------------------------------
# SFTP needs Access
# ------------------------------------------------------------------------------

ok=no
read -r code location < <(curl -sS -o /dev/null --max-time 15 \
  "${resolve[@]}" -w '%{http_code} %{redirect_url}\n' \
  "https://${sftp_fqdn}/" 2>/dev/null || echo "000 -")
if [[ "${code}" == "302" \
      && "${location}" == "https://${team}/cdn-cgi/access/login/${sftp_fqdn}"* ]]; then
  detail="no token: 302 to the Access sign-in"
  ok=yes
else
  detail="${code} -> ${location:0:30}"
fi
result "SFTP needs Access" "${detail}" "${ok}"

# ------------------------------------------------------------------------------
# Post-quantum key exchange, browser to edge
# ------------------------------------------------------------------------------

ok=no
if ! openssl list -kem-algorithms 2>/dev/null | grep -qi mlkem768; then
  detail="local OpenSSL has no ML-KEM (needs 3.5+)"
  ok=skip
else
  hs=$(timeout 15 openssl s_client -connect "${edge_ip[${first_fqdn}]}:443" \
    -servername "${first_fqdn}" -groups X25519MLKEM768 </dev/null 2>&1 \
    || true)
  group=$(sed -n 's/.*Negotiated TLS1.3 group: *//p' <<<"${hs}" | head -n 1)
  if [[ "${group}" == "X25519MLKEM768" ]]; then
    detail="X25519MLKEM768 at the edge"
    ok=yes
  else
    detail="ML-KEM refused${group:+ (${group})}"
  fi
fi
result "Key exchange" "${detail}" "${ok}"

echo ""
echo "NOTE: Sign in on any site with:"
printf "NOTE:   %-8s %s\n" "allowed" "$(user_pass allowed)  (in group \"allowed\")"
printf "NOTE:   %-8s %s\n" "denied" "$(user_pass denied)  (not in it)"
echo "NOTE:   as allowed@ / denied@ the tenant's default domain"
echo ""

if [[ ${failed} -gt 0 ]]; then
  echo "ERROR: ${failed} of ${n} checks failed."
  exit 1
fi
echo "NOTE: SFTP (a browser opens for the Entra sign-in the first time):"
echo "NOTE:   sftp -i ${sftp_key} -o ProxyCommand=\"cloudflared access ssh --hostname %h\" ${sftp_user}@${sftp_fqdn}"
echo ""
echo "NOTE: All ${n} checks passed."
