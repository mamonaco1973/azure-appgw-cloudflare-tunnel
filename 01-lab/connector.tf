# ==============================================================================
# THE TUNNEL TOKEN, IN KEY VAULT
# ==============================================================================
#
# The AWS lab kept it in an SSM SecureString; here it is a Key Vault
# secret. The connector VM reads it at boot with its own managed identity,
# so the token never appears in custom data (which anyone allowed to read
# the VM model can see).
#
# Access policies, not Azure RBAC: a policy works the moment it is made,
# where a fresh role assignment can take minutes to reach Key Vault, and
# both Terraform's write and the VM's first-boot read would race it.
#
#   Terraform's service principal   set, read, delete and purge secrets
#   the connector VM's identity     read secrets, nothing else
#
# Soft delete keeps a deleted vault for 7 days (the minimum); the provider
# purges it on destroy (main.tf), and destroy.sh checks that it is gone.
#
# The token is still in Terraform state, as every secret Terraform makes
# is. Keep the state private.
# ==============================================================================

resource "azurerm_key_vault" "lab" {
  name                       = "${local.prefix}-kv-${random_id.suffix.hex}"
  location                   = azurerm_resource_group.lab.location
  resource_group_name        = azurerm_resource_group.lab.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  rbac_authorization_enabled = false
  purge_protection_enabled   = false
  soft_delete_retention_days = 7
  tags                       = local.tags
}

resource "azurerm_key_vault_access_policy" "terraform" {
  key_vault_id       = azurerm_key_vault.lab.id
  tenant_id          = data.azurerm_client_config.current.tenant_id
  object_id          = data.azurerm_client_config.current.object_id
  secret_permissions = ["Get", "List", "Set", "Delete", "Purge", "Recover"]
}

resource "azurerm_key_vault_access_policy" "connector" {
  key_vault_id       = azurerm_key_vault.lab.id
  tenant_id          = data.azurerm_client_config.current.tenant_id
  object_id          = azurerm_linux_virtual_machine.connector.identity[0].principal_id
  secret_permissions = ["Get"]
}

resource "azurerm_key_vault_secret" "tunnel_token" {
  name         = "tunnel-token"
  value        = data.cloudflare_zero_trust_tunnel_cloudflared_token.lab.token
  key_vault_id = azurerm_key_vault.lab.id
  tags         = local.tags

  depends_on = [azurerm_key_vault_access_policy.terraform]
}

# ==============================================================================
# THE CONNECTOR: CLOUDFLARED IN DOCKER, ON A SMALL VM
# ==============================================================================
#
# Ubuntu 26.04, fixed private address (the NSG rules name it), no public
# IP, no inbound rule that reaches it. At boot it reads the token from Key
# Vault, installs Docker and Compose, and starts cloudflared from
# /opt/cloudflared/compose.yaml; cloudflared then dials Cloudflare through
# the NAT gateway.
#
# The VM boots before its access policy exists (the policy needs the VM's
# identity), so the boot script retries the read until it is allowed.
#
# One connector is a single point of failure. For high availability run
# two or more with the same token, in different zones: Cloudflare spreads
# requests across every connector of a tunnel.
# ==============================================================================

resource "azurerm_network_interface" "connector" {
  name                = "${local.prefix}-connector-nic"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.vms.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.connector_ip
  }
}

resource "azurerm_linux_virtual_machine" "connector" {
  name                  = "${local.prefix}-connector"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.vm_size
  admin_username        = "ubuntu"
  network_interface_ids = [azurerm_network_interface.connector.id]
  tags                  = local.tags

  identity {
    type = "SystemAssigned"
  }

  admin_ssh_key {
    username   = "ubuntu"
    public_key = tls_private_key.vm_ssh.public_key_openssh
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "canonical"
    offer     = "ubuntu-26_04-lts"
    sku       = "server"
    version   = "latest"
  }

  # Only the vault's address and the secret's name, never the token.
  custom_data = base64encode(templatefile("${path.module}/scripts/connector.sh.tpl", {
    prefix              = local.prefix
    vault_uri           = azurerm_key_vault.lab.vault_uri
    secret_name         = "tunnel-token"
    cloudflared_version = var.cloudflared_version
  }))

  depends_on = [azurerm_subnet_nat_gateway_association.vms]
}
