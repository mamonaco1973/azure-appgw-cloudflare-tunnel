# ==============================================================================
# LAYER 4: SFTP BEHIND AN INTERNAL STANDARD LOAD BALANCER
# ==============================================================================
#
#   sftp client --ProxyCommand: cloudflared access ssh--> Cloudflare Access
#     --> the same tunnel --> cloudflared connector --TCP 22--> internal
#     load balancer 10.0.1.100 --> SFTP server
#
# The web sites go through the gateway, which reads HTTP (Layer 7). SSH is
# not HTTP, so its tunnel route is ssh://<load balancer>:22 and the load
# balancer is Layer 4: it forwards TCP and knows nothing about SSH. No
# certificate is involved; SSH has its own encryption and keys.
#
# One user, key only, locked into its own directory (scripts/sftp.sh.tpl).
# Its key pair is made by apply.sh in keys/ (git-ignored): only the PUBLIC
# key is read here, so the private key never enters Terraform state, the
# repo or Azure.
# ==============================================================================

variable "sftp_user" {
  description = "The SFTP server's only user"
  type        = string
  default     = "sftpuser"
}

locals {
  sftp_fqdn = "azure-sftp.${var.zone_name}"

  # Missing only when destroying from a copy without keys/: the key then
  # does not matter.
  sftp_key_path   = "${path.module}/../keys/${var.sftp_user}.pub"
  sftp_public_key = fileexists(local.sftp_key_path) ? trimspace(file(local.sftp_key_path)) : ""
}

# ==============================================================================
# THE INTERNAL LOAD BALANCER
# ==============================================================================
#
# Standard SKU, private frontend only: TCP 22 in, TCP 22 to the server,
# with a TCP probe on 22. It keeps the client's address, so the server
# (and the NSG rule in network.tf) sees the connector's.
# ==============================================================================

resource "azurerm_lb" "sftp" {
  name                = "${local.prefix}-sftp-ilb"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  sku                 = "Standard"
  tags                = local.tags

  frontend_ip_configuration {
    name                          = "private"
    subnet_id                     = azurerm_subnet.vms.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.ilb_ip
  }
}

resource "azurerm_lb_backend_address_pool" "sftp" {
  name            = "sftp"
  loadbalancer_id = azurerm_lb.sftp.id
}

resource "azurerm_lb_probe" "sftp" {
  name                = "ssh"
  loadbalancer_id     = azurerm_lb.sftp.id
  protocol            = "Tcp"
  port                = 22
  interval_in_seconds = 5
}

resource "azurerm_lb_rule" "sftp" {
  name                           = "ssh"
  loadbalancer_id                = azurerm_lb.sftp.id
  protocol                       = "Tcp"
  frontend_port                  = 22
  backend_port                   = 22
  frontend_ip_configuration_name = "private"
  backend_address_pool_ids       = [azurerm_lb_backend_address_pool.sftp.id]
  probe_id                       = azurerm_lb_probe.sftp.id
}

# ==============================================================================
# THE SFTP SERVER
# ==============================================================================

resource "azurerm_network_interface" "sftp" {
  name                = "${local.prefix}-sftp-nic"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.vms.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.sftp_ip
  }
}

resource "azurerm_network_interface_backend_address_pool_association" "sftp" {
  network_interface_id    = azurerm_network_interface.sftp.id
  ip_configuration_name   = "internal"
  backend_address_pool_id = azurerm_lb_backend_address_pool.sftp.id
}

resource "azurerm_linux_virtual_machine" "sftp" {
  name                  = "${local.prefix}-sftp"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.vm_size
  admin_username        = "ubuntu"
  network_interface_ids = [azurerm_network_interface.sftp.id]
  tags                  = local.tags

  # Azure's required admin key, thrown away (backend.tf); AllowUsers in
  # sshd_config keeps "ubuntu" out anyway.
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

  custom_data = base64encode(templatefile("${path.module}/scripts/sftp.sh.tpl", {
    prefix     = local.prefix
    sftp_user  = var.sftp_user
    public_key = local.sftp_public_key
  }))

  depends_on = [azurerm_subnet_nat_gateway_association.vms]

  lifecycle {
    precondition {
      condition     = local.sftp_public_key != ""
      error_message = "keys/${var.sftp_user}.pub is missing: run ./apply.sh, which makes the key pair."
    }
  }
}

# ==============================================================================
# CLOUDFLARE: THE NAME, THE ACCESS APP, THE SERVICE TOKEN
# ==============================================================================
#
# azure-sftp.<zone> is one more proxied CNAME to the SAME tunnel. Its
# Access app, evaluated in order:
#
#   1  the service token (Service Auth): for scripts and validate.sh, no
#      browser. cloudflared access ssh reads it from TUNNEL_SERVICE_TOKEN_ID
#      and TUNNEL_SERVICE_TOKEN_SECRET.
#   2  the Entra group "allowed": for people. On the first connection
#      cloudflared opens a browser to sign in, then keeps the token.
# ==============================================================================

resource "cloudflare_dns_record" "sftp" {
  zone_id = data.cloudflare_zone.zone.zone_id
  name    = local.sftp_fqdn
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.lab.id}.cfargotunnel.com"
  ttl     = 1
  proxied = true
  comment = "SFTP of the ${local.lab} lab"
}

# The secret is in Terraform state (keep it private); validate.sh passes
# it to cloudflared through the environment, never on a command line.
resource "cloudflare_zero_trust_access_service_token" "sftp" {
  account_id = local.account_id
  name       = "${local.prefix} sftp (validate.sh and scripts)"
  duration   = "8760h"
}

resource "cloudflare_zero_trust_access_policy" "sftp_token" {
  account_id = local.account_id
  name       = "${local.prefix}: sftp service token"
  decision   = "non_identity"

  include = [
    {
      service_token = {
        token_id = cloudflare_zero_trust_access_service_token.sftp.id
      }
    },
  ]
}

resource "cloudflare_zero_trust_access_application" "sftp" {
  account_id = local.account_id
  name       = "${local.prefix} sftp"
  type       = "self_hosted"
  domain     = local.sftp_fqdn

  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.entra.id]
  auto_redirect_to_identity = true
  session_duration          = "1h"
  app_launcher_visible      = false

  policies = [
    {
      id         = cloudflare_zero_trust_access_policy.sftp_token.id
      precedence = 1
    },
    {
      id         = cloudflare_zero_trust_access_policy.allowed_group.id
      precedence = 2
    },
  ]
}
