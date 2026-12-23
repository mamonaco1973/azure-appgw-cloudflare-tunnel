# ==============================================================================
# OUTPUTS
# ==============================================================================
#
# validate.sh checks the lab with these and signs in as both users;
# apply.sh waits on the gateway's backends and the tunnel.
# ==============================================================================

output "resource_group" {
  value = azurerm_resource_group.lab.name
}

output "appgw_name" {
  value = azurerm_application_gateway.lab.name
}

output "appgw_private_ip" {
  value = local.appgw_private_ip
}

# One entry per site, with everything validate.sh checks for it.
output "sites" {
  value = {
    for site, v in local.sites : site => {
      fqdn           = v.fqdn
      backend_ip     = v.backend_ip
      backend_vm     = azurerm_linux_virtual_machine.backend[site].name
      access_app_aud = cloudflare_zero_trust_access_application.lab[site].aud
      cert_pem       = acme_certificate.site[site].certificate_pem
    }
  }
}

# The address Cloudflare sees for anything in the VNet (the from_vnet
# policy admits it). The lab's only public IP.
output "nat_public_ip" {
  value = azurerm_public_ip.nat.ip_address
}

output "zone_id" {
  value = data.cloudflare_zone.zone.zone_id
}

output "account_id" {
  value = local.account_id
}

output "team_domain" {
  value = local.team_domain
}

output "tunnel_id" {
  value = cloudflare_zero_trust_tunnel_cloudflared.lab.id
}

output "connector_vm" {
  value = azurerm_linux_virtual_machine.connector.name
}

output "key_vault_name" {
  value = azurerm_key_vault.lab.name
}

output "tenant_id" {
  value = data.azurerm_client_config.current.tenant_id
}

output "entra_app_client_id" {
  value = azuread_application.access.client_id
}

output "allowed_group_id" {
  value = azuread_group.allowed.object_id
}

# The lab users' sign-in details. Sensitive keeps them out of the apply
# log; validate.sh reads them with terraform output -json and prints them
# for you to use in a browser.
output "lab_users" {
  value = {
    for k in local.lab_users : k => {
      upn       = azuread_user.lab[k].user_principal_name
      object_id = azuread_user.lab[k].object_id
      password  = random_password.user[k].result
    }
  }
  sensitive = true
}

# SFTP: everything a client and validate.sh need, except the private key
# (keys/, made by apply.sh) and the service token's secret (below).
output "sftp" {
  value = {
    fqdn            = local.sftp_fqdn
    user            = var.sftp_user
    ilb_name        = azurerm_lb.sftp.name
    ilb_ip          = local.ilb_ip
    server_ip       = local.sftp_ip
    server_vm       = azurerm_linux_virtual_machine.sftp.name
    token_client_id = cloudflare_zero_trust_access_service_token.sftp.client_id
  }
}

output "sftp_token_secret" {
  value     = cloudflare_zero_trust_access_service_token.sftp.client_secret
  sensitive = true
}
