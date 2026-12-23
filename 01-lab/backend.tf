# ==============================================================================
# THE BACKENDS' OWN CERTIFICATE
# ==============================================================================
#
# The last hop, gateway -> NGINX, is HTTPS too. Unlike an ALB, an
# Application Gateway v2 DOES check its backends' certificates: the chain
# must end in a root it trusts and the name must match the host name it
# sends. So the lab makes a small private CA, gives the gateway its root
# (trusted_root_certificate in appgw.tf), and signs one ten-year server
# certificate for "backend.agw-cft.internal", which every backend serves.
# No browser ever sees it.
#
# The server key reaches the VMs in custom data (readable by anyone who
# can read the VM model). Fine for a lab's internal hop; production would
# pull it from Key Vault with the VM's identity, as the connector does
# with the tunnel token.
# ==============================================================================

locals {
  backend_host = "backend.${local.prefix}.internal"
}

resource "tls_private_key" "backend_ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "backend_ca" {
  private_key_pem       = tls_private_key.backend_ca.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = 87600
  allowed_uses          = ["cert_signing", "crl_signing"]

  subject {
    common_name  = "${local.prefix} backend CA"
    organization = "${local.prefix} lab"
  }
}

resource "tls_private_key" "backend" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "backend" {
  private_key_pem = tls_private_key.backend.private_key_pem
  dns_names       = [local.backend_host]

  subject {
    common_name = local.backend_host
  }
}

resource "tls_locally_signed_cert" "backend" {
  cert_request_pem      = tls_cert_request.backend.cert_request_pem
  ca_private_key_pem    = tls_private_key.backend_ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.backend_ca.cert_pem
  validity_period_hours = 87600
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]
}

# ==============================================================================
# THE BACKENDS: NGINX, ONE VM PER SITE
# ==============================================================================
#
# Ubuntu 26.04 on the smallest B-series size, fixed private address, no
# public IP. Azure insists on an SSH key for a Linux VM; nothing can reach
# port 22 on these (the NSG), so the key is made and thrown away. Run
# Command (az vm run-command) is the way in for debugging.
# ==============================================================================

resource "tls_private_key" "vm_ssh" {
  algorithm = "ED25519"
}

resource "azurerm_network_interface" "backend" {
  for_each = local.sites

  name                = "${local.prefix}-${each.key}-nic"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.vms.id
    private_ip_address_allocation = "Static"
    private_ip_address            = each.value.backend_ip
  }
}

resource "azurerm_linux_virtual_machine" "backend" {
  for_each = local.sites

  name                  = "${local.prefix}-${each.key}"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.vm_size
  admin_username        = "ubuntu"
  network_interface_ids = [azurerm_network_interface.backend[each.key].id]
  tags                  = local.tags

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

  custom_data = base64encode(templatefile("${path.module}/scripts/backend.sh.tpl", {
    site     = each.key
    fqdn     = each.value.fqdn
    accent   = each.value.accent
    prefix   = local.prefix
    cert_pem = tls_locally_signed_cert.backend.cert_pem
    key_pem  = tls_private_key.backend.private_key_pem
  }))

  # The NAT gateway must be in place for the first boot's apt-get.
  depends_on = [azurerm_subnet_nat_gateway_association.vms]
}
