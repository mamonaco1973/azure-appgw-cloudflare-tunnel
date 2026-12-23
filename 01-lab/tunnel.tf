# ==============================================================================
# CLOUDFLARE TUNNEL
# ==============================================================================
#
# A named tunnel in the Cloudflare account. config_src = "cloudflare"
# means its routing rules live at Cloudflare (the _config resource below)
# rather than in a file on the connector, so the connector only needs the
# tunnel token to start.
#
# The tunnel itself has no address. cloudflared connects out to Cloudflare
# from inside the VNet (four connections, to two Cloudflare data centers)
# and Cloudflare sends requests back down them.
# ==============================================================================

resource "cloudflare_zero_trust_tunnel_cloudflared" "lab" {
  account_id = local.account_id
  name       = local.prefix
  config_src = "cloudflare"
}

# The token cloudflared starts with: account, tunnel ID and tunnel secret
# in one string. Anyone holding it can run a connector for this tunnel, so
# it reaches the connector through Key Vault (connector.tf).
data "cloudflare_zero_trust_tunnel_cloudflared_token" "lab" {
  account_id = local.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.lab.id
}

# ==============================================================================
# ROUTING: LAYER 7 AND LAYER 4 ON ONE TUNNEL
# ==============================================================================
#
# cloudflared reads each request's host name and takes the first rule
# that matches:
#
#   azure-site1.<zone>/healthz -> https://10.0.0.10, no token needed
#   azure-site1.<zone>         -> https://10.0.0.10  (the App Gateway)
#   azure-site2.<zone>/healthz -> https://10.0.0.10, no token needed
#   azure-site2.<zone>         -> https://10.0.0.10
#   azure-sftp.<zone>          -> ssh://10.0.1.100:22 (internal LB)
#   anything else              -> 404
#
# Both sites go to the SAME address: the gateway picks the listener, and
# so the certificate and backend, from the host name cloudflared sends.
#
# For each web rule:
#
# origin_server_name  the name cloudflared asks for (SNI) and checks the
#                     gateway's certificate against. An IP address is
#                     never on a certificate; <site>.<zone> is. TLS
#                     verification stays on (no_tls_verify is false), so
#                     a wrong or expired certificate is refused.
# access              cloudflared requires a valid Access token
#                     (Cf-Access-Jwt-Assertion) for THAT site's Access
#                     application on every request, and refuses the rest.
#                     A token for site1 does not open site2.
#
# The /healthz rules are the public exception (end of access.tf). path is
# a regular expression; ^/healthz$ matches that path alone, so
# /healthz/anything falls through to the site's main rule and its token
# check.
# ==============================================================================

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "lab" {
  account_id = local.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.lab.id

  config = {
    ingress = concat(
      flatten([
        for site, v in local.sites : [
          {
            hostname = v.fqdn
            path     = "^/healthz$"
            service  = "https://${local.appgw_private_ip}"
            origin_request = {
              origin_server_name = v.fqdn
            }
          },
          {
            hostname = v.fqdn
            service  = "https://${local.appgw_private_ip}"
            origin_request = {
              origin_server_name = v.fqdn
              access = {
                required  = true
                team_name = local.team_name
                aud_tag   = [cloudflare_zero_trust_access_application.lab[site].aud]
              }
            }
          },
        ]
      ]),
      [
        # Layer 4: ssh:// carries the TCP stream as it is; SSH brings its
        # own keys, so no certificate is involved. The Access token is
        # still required.
        {
          hostname = local.sftp_fqdn
          service  = "ssh://${local.ilb_ip}:22"
          origin_request = {
            access = {
              required  = true
              team_name = local.team_name
              aud_tag   = [cloudflare_zero_trust_access_application.sftp.aud]
            }
          }
        },
        {
          service = "http_status:404"
        },
      ],
    )
  }
}

# ==============================================================================
# THE PUBLIC NAMES
# ==============================================================================
#
# <site>.<zone> CNAME <tunnel id>.cfargotunnel.com, proxied, for every
# site: all point at the SAME tunnel. Only a proxied record works for a
# tunnel: cfargotunnel.com names resolve to nothing on the public
# internet. Cloudflare's edge answers for the name and forwards the
# request down the tunnel, where the rules above pick the site.
# ==============================================================================

resource "cloudflare_dns_record" "app" {
  for_each = local.sites

  zone_id = data.cloudflare_zone.zone.zone_id
  name    = each.value.fqdn
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.lab.id}.cfargotunnel.com"
  ttl     = 1
  proxied = true
  comment = "${each.key} of the ${local.lab} lab"
}
