#!/bin/bash
# ==============================================================================
# backend.sh.tpl — NGINX on HTTPS behind the Application Gateway
#
# Rendered by Terraform (templatefile) and run once by cloud-init. Serves
# one page on port 443, /health for the gateway's probe, and /healthz for
# the public exception.
#
# The request reaches this server like this:
#
#   browser -> Cloudflare        Cloudflare's edge certificate, then the
#                                Access sign-in with Entra ID
#   Cloudflare -> cloudflared    the tunnel the connector opened outbound
#   cloudflared -> App Gateway   the site's Let's Encrypt certificate
#                                (cloudflared checks it against the name)
#   App Gateway -> here          this server's certificate from the lab's
#                                private CA (the gateway checks it too)
#
# The page shows who Access signed in (Cf-Access-Authenticated-User-Email,
# added by Cloudflare), CF-Ray (the edge request), X-Forwarded-Proto
# (added by the gateway: how cloudflared reached it) and NGINX's own
# $ssl_protocol for the last hop.
# ==============================================================================

set -euo pipefail

exec > >(tee -a /var/log/${prefix}-bootstrap.log) 2>&1

export DEBIAN_FRONTEND=noninteractive

# apt can be locked by unattended-upgrades for a while after first boot.
for attempt in $(seq 1 30); do
  apt-get update -y && apt-get install -y nginx jq && break
  echo "NOTE: apt busy or unreachable (attempt $${attempt}), retrying."
  sleep 10
done
command -v nginx >/dev/null || { echo "ERROR: nginx did not install."; exit 1; }

# ------------------------------------------------------------------------------
# The certificate the gateway checks
# ------------------------------------------------------------------------------
# Signed by the lab's private CA for backend.${prefix}.internal, the host
# name the gateway sends and verifies (appgw.tf).
# ------------------------------------------------------------------------------

install -d -m 755 /etc/nginx/ssl
cat > /etc/nginx/ssl/backend.crt <<'PEM'
${cert_pem}
PEM
umask 077
cat > /etc/nginx/ssl/backend.key <<'PEM'
${key_pem}
PEM
umask 022

# ------------------------------------------------------------------------------
# Instance identity, for the page
# ------------------------------------------------------------------------------
# Azure's instance metadata service: name, private address, zone.
# ------------------------------------------------------------------------------

meta=$(curl -s -H Metadata:true --noproxy '*' \
  "http://169.254.169.254/metadata/instance?api-version=2021-02-01")
vm_name=$(jq -r '.compute.name' <<<"$${meta}" 2>/dev/null || echo unknown)
private_ip=$(jq -r '.network.interface[0].ipv4.ipAddress[0].privateIpAddress' \
  <<<"$${meta}" 2>/dev/null || echo unknown)
region=$(jq -r '.compute.location' <<<"$${meta}" 2>/dev/null || echo unknown)

# ------------------------------------------------------------------------------
# The page
# ------------------------------------------------------------------------------
# @USER@, @CF_RAY@, @PROTO@ and @BACKEND_TLS@ are filled in per request by
# sub_filter below. The email_off comments stop Cloudflare's Email
# Obfuscation (on by default) from replacing the signed-in address with
# "[email protected]" and a script; Cloudflare removes the comments.
# ------------------------------------------------------------------------------

cat > /var/www/html/index.html <<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${prefix} ${site}</title>
<style>
  body { margin: 0; min-height: 100vh; display: flex; align-items: flex-start;
         justify-content: center; background: #0d1117; color: #e6edf3;
         font-family: -apple-system, "Segoe UI", Helvetica, Arial,
         sans-serif; }
  /* Sized in vw, so the page fills the window at any size and the host
     name stays on one line (the page is shown on video). */
  main { width: 92vw; padding: 3vw 0; }
  h1 { font-size: max(24px, 4.4vw); margin: 0 0 1vw; white-space: nowrap; }
  .lock { color: ${accent}; }
  p { font-size: max(15px, 1.6vw); color: #8b949e; line-height: 1.5; }
  .flow { font-size: max(16px, 1.9vw); margin: 2vw 0; color: #e6edf3; }
  .flow b { color: ${accent}; }
  table { border-collapse: collapse; font-size: max(15px, 1.5vw); }
  td { padding: 6px 32px 6px 0; }
  td:first-child { color: #8b949e; }
</style>
</head>
<body>
<main>
  <h1><span class="lock">&#128274;</span> ${fqdn}</h1>
  <p>Signed in by Cloudflare Access with Microsoft Entra ID, then carried
     down a Cloudflare Tunnel to a private-only Application Gateway.
     Nothing in this VNet accepts connections from the internet: the
     tunnel connector dialed out to Cloudflare.</p>
  <div class="flow">Browser <b>&mdash;HTTPS&rarr;</b> Cloudflare Access
     <b>&mdash;tunnel&rarr;</b> cloudflared
     <b>&mdash;HTTPS (Let's Encrypt)&rarr;</b> App Gateway
     <b>&mdash;HTTPS (private CA)&rarr;</b> this server</div>
  <table>
    <tr><td>Site (one of several on the same tunnel)</td><td id="site">${site}</td></tr>
    <tr><td>Signed in as</td><td id="user"><!--email_off-->@USER@<!--/email_off--></td></tr>
    <tr><td>Cloudflare request (CF-Ray)</td><td id="cf_ray">@CF_RAY@</td></tr>
    <tr><td>cloudflared reached the gateway over</td><td id="proto">@PROTO@</td></tr>
    <tr><td>The gateway reached this server over</td>
        <td id="backend_tls">@BACKEND_TLS@</td></tr>
    <tr><td>Backend VM</td><td>$${vm_name}</td></tr>
    <tr><td>Private IP</td><td>$${private_ip}</td></tr>
    <tr><td>Region</td><td>$${region}</td></tr>
  </table>
</main>
</body>
</html>
HTML

# ------------------------------------------------------------------------------
# /healthz: public, no sign-in
# ------------------------------------------------------------------------------
# Cloudflare Access has a Bypass application for exactly this path
# (access.tf), and the tunnel routes it without the Access token check
# (tunnel.tf). It names the site and the VM so a monitor can tell which
# backend answered, and says nothing about the visitor.
#
# /health (no z) is the gateway's own probe; it never leaves the VNet.
# ------------------------------------------------------------------------------

cat > /var/www/html/healthz.json <<JSON
{"status":"ok","site":"${site}","vm":"$${vm_name}","region":"$${region}"}
JSON

cat > /etc/nginx/sites-available/default <<'NGINX'
server {
    listen 443 ssl default_server;
    ssl_certificate     /etc/nginx/ssl/backend.crt;
    ssl_certificate_key /etc/nginx/ssl/backend.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    root /var/www/html;
    index index.html;

    location = /health {
        access_log off;
        return 200 "ok\n";
    }

    location = /healthz {
        default_type application/json;
        add_header Cache-Control "no-store" always;
        try_files /healthz.json =404;
    }

    location / {
        sub_filter_once on;
        sub_filter '@USER@' '$http_cf_access_authenticated_user_email';
        sub_filter '@CF_RAY@' '$http_cf_ray';
        sub_filter '@PROTO@' '$http_x_forwarded_proto';
        sub_filter '@BACKEND_TLS@' '$ssl_protocol';
        try_files $uri $uri/ =404;
    }
}
NGINX

nginx -t
systemctl enable nginx
systemctl restart nginx
echo "NOTE: Bootstrap complete."
