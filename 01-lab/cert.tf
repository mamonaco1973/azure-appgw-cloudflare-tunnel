# ==============================================================================
# CERTIFICATES: LET'S ENCRYPT, DNS-01 AT CLOUDFLARE
# ==============================================================================
#
# The AWS lab had ACM. Azure has no free public CA of its own for an
# Application Gateway, so each site's certificate comes from Let's
# Encrypt, issued during the apply:
#
#   1  an ACME account (a key pair, registered with Let's Encrypt)
#   2  per site, an order for <site>.<zone>; Let's Encrypt asks for a TXT
#      record _acme-challenge.<site>.<zone>, which the provider writes in
#      the Cloudflare zone, waits for, and deletes again (DNS-01)
#   3  the issued certificate and key, as a password-protected PFX, go
#      onto the gateway's listener for that site (appgw.tf)
#
# DNS-01 needs nothing reachable from the internet: the gateway stays
# private-only and the certificate is still publicly trusted, so
# cloudflared verifies it BY NAME (origin_server_name in tunnel.tf) with
# no extra CA and no noTLSVerify.
#
# The ACME provider calls Cloudflare itself, with CLOUDFLARE_DNS_API_TOKEN
# from the environment (apply.sh sets it from CLOUDFLARE_API_TOKEN), so
# the token never lands in state.
#
# Let's Encrypt allows 5 certificates for the same name in 7 days. Each
# apply issues one per site; rebuilding more often than that needs other
# site names (var.sites).
# ==============================================================================

provider "acme" {
  server_url = "https://acme-v02.api.letsencrypt.org/directory"
}

resource "tls_private_key" "acme_account" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

# Let's Encrypt no longer mails expiry notices, but the account still
# wants a contact; a lab address on the zone, never a person's.
resource "acme_registration" "lab" {
  account_key_pem = tls_private_key.acme_account.private_key_pem
  email_address   = "lab-certs@${var.zone_name}"
}

resource "random_password" "pfx" {
  for_each = local.sites
  length   = 24
  special  = false
}

resource "acme_certificate" "site" {
  for_each = local.sites

  account_key_pem          = acme_registration.lab.account_key_pem
  common_name              = each.value.fqdn
  key_type                 = "RSA2048"
  certificate_p12_password = random_password.pfx[each.key].result

  # Cloudflare's public resolver sees a new record in a Cloudflare zone
  # at once, so the propagation check does not wait on a stale cache.
  recursive_nameservers = ["1.1.1.1:53"]

  dns_challenge {
    provider = "cloudflare"
  }
}
