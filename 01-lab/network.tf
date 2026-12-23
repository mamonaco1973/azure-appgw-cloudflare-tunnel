# ==============================================================================
# NETWORK
# ==============================================================================
#
#   VNet 10.0.0.0/16
#     appgw  10.0.0.0/24   the Application Gateway only (Azure requires a
#                          subnet of its own); private frontend 10.0.0.10
#     vms    10.0.1.0/24   connector, backends, SFTP server, and the
#                          internal load balancer's frontend
#
# Neither subnet has default outbound access. The vms subnet leaves
# through a NAT gateway, whose public IP is the lab's only one: the
# connector needs it to dial Cloudflare, the VMs to install packages. The
# appgw subnet needs no way out at all: the gateway's certificates are
# given to it directly (appgw.tf), and a private-only gateway is managed
# by Azure without traffic in this subnet.
# ==============================================================================

locals {
  appgw_private_ip = cidrhost(azurerm_subnet.appgw.address_prefixes[0], 10)
  connector_ip     = cidrhost(azurerm_subnet.vms.address_prefixes[0], 5)
  sftp_ip          = cidrhost(azurerm_subnet.vms.address_prefixes[0], 20)
  ilb_ip           = cidrhost(azurerm_subnet.vms.address_prefixes[0], 100)
}

resource "azurerm_virtual_network" "lab" {
  name                = "${local.prefix}-vnet"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  address_space       = ["10.0.0.0/16"]
  tags                = local.tags
}

resource "azurerm_subnet" "appgw" {
  name                            = "appgw"
  resource_group_name             = azurerm_resource_group.lab.name
  virtual_network_name            = azurerm_virtual_network.lab.name
  address_prefixes                = ["10.0.0.0/24"]
  default_outbound_access_enabled = false

  # A private-only (network isolated) gateway needs its subnet delegated
  # to Application Gateway.
  delegation {
    name = "appgw"
    service_delegation {
      name    = "Microsoft.Network/applicationGateways"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_subnet" "vms" {
  name                            = "vms"
  resource_group_name             = azurerm_resource_group.lab.name
  virtual_network_name            = azurerm_virtual_network.lab.name
  address_prefixes                = ["10.0.1.0/24"]
  default_outbound_access_enabled = false
}

# ==============================================================================
# NAT GATEWAY: THE WAY OUT, AND THE LAB'S ONLY PUBLIC IP
# ==============================================================================
#
# Outbound only: a NAT gateway never accepts a connection that did not
# start inside. Cloudflare sees this address for everything the VMs send,
# which access.tf uses for the "from the VNet" exception.
# ==============================================================================

resource "azurerm_public_ip" "nat" {
  name                = "${local.prefix}-nat-pip"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.tags
}

resource "azurerm_nat_gateway" "lab" {
  name                = "${local.prefix}-nat"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  sku_name            = "Standard"
  tags                = local.tags
}

resource "azurerm_nat_gateway_public_ip_association" "lab" {
  nat_gateway_id       = azurerm_nat_gateway.lab.id
  public_ip_address_id = azurerm_public_ip.nat.id
}

resource "azurerm_subnet_nat_gateway_association" "vms" {
  subnet_id      = azurerm_subnet.vms.id
  nat_gateway_id = azurerm_nat_gateway.lab.id
}

# ==============================================================================
# NETWORK SECURITY GROUPS
# ==============================================================================
#
# The AWS lab's security groups, as Azure rules. Every allow names a
# private address inside the VNet; none names the internet, "*" or any
# public range, and a deny at 4000 shuts out the rest of the VNet that
# Azure's default AllowVnetInBound would let in:
#
#   appgw  443  from the connector only
#   vms    443  from the appgw subnet to the backends only
#          22   from the connector to the SFTP server only
#
# Each NSG also allows AzureLoadBalancer (168.63.129.16, the platform's
# health probes) above the deny. Azure's own default rule for it sits at
# 65001, below the deny, and without the probes the gateway's private
# frontend and the SFTP load balancer mark every instance down and drop
# all traffic. The NAT gateway brings replies back in for connections the
# VMs opened; it never forwards a new one.
#
# The 443 rule names the whole appgw subnet as destination, not the
# frontend IP: traffic reaches the gateway's instance addresses, and a
# rule on 10.0.0.10 alone never matches.
# ==============================================================================

resource "azurerm_network_security_group" "appgw" {
  name                = "${local.prefix}-appgw-nsg"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  security_rule {
    name                       = "https-from-connector"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "${local.connector_ip}/32"
    destination_address_prefix = azurerm_subnet.appgw.address_prefixes[0]
  }

  security_rule {
    name                       = "lb-probes"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "AzureLoadBalancer"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "deny-rest-of-vnet"
    priority                   = 4000
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = "*"
  }
}

resource "azurerm_network_security_group" "vms" {
  name                = "${local.prefix}-vms-nsg"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  security_rule {
    name                       = "https-from-appgw"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = azurerm_subnet.appgw.address_prefixes[0]
    destination_address_prefixes = [
      for s in local.sites : "${s.backend_ip}/32"
    ]
  }

  # The internal load balancer keeps the client's address (the
  # connector's), so the rule can name it. Both the frontend and the
  # server are listed: the server is what the NIC sees after the load
  # balancer forwards.
  security_rule {
    name                         = "ssh-from-connector"
    priority                     = 110
    direction                    = "Inbound"
    access                       = "Allow"
    protocol                     = "Tcp"
    source_port_range            = "*"
    destination_port_range       = "22"
    source_address_prefix        = "${local.connector_ip}/32"
    destination_address_prefixes = ["${local.sftp_ip}/32", "${local.ilb_ip}/32"]
  }

  security_rule {
    name                       = "lb-probes"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "AzureLoadBalancer"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "deny-rest-of-vnet"
    priority                   = 4000
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "appgw" {
  subnet_id                 = azurerm_subnet.appgw.id
  network_security_group_id = azurerm_network_security_group.appgw.id
}

resource "azurerm_subnet_network_security_group_association" "vms" {
  subnet_id                 = azurerm_subnet.vms.id
  network_security_group_id = azurerm_network_security_group.vms.id
}
