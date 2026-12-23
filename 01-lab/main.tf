# ==============================================================================
# THE WHOLE LAB, IN ONE APPLY
# ==============================================================================
#
# Two web sites and an SFTP server in a VNet that nothing on the internet
# can connect to, published through ONE Cloudflare Tunnel and signed in
# by Cloudflare Access with Microsoft Entra ID:
#
#   Let's Encrypt certificate per site, DNS-01 at Cloudflare   (cert.tf)
#   VNet, private subnets, NAT gateway, NSGs                   (network.tf)
#   NGINX backend per site, HTTPS, private address only        (backend.tf)
#   private-only Application Gateway v2: Layer 7, a listener
#     per site with its certificate                            (appgw.tf)
#   internal Standard Load Balancer: Layer 4, SFTP             (sftp.tf)
#   Cloudflare Tunnel, routes, records                         (tunnel.tf)
#   Key Vault with the tunnel token, cloudflared connector VM  (connector.tf)
#   Entra app registration, two lab users, group "allowed"     (entra.tf)
#   Cloudflare Access: Entra login, apps, policies             (access.tf)
#
# The only public IP in the lab is the NAT gateway's, and it carries
# traffic out, never in. The connector dials out to Cloudflare and keeps
# the tunnel open; Cloudflare sends requests back down it only after
# Access has signed the visitor in with Entra ID:
#
#   browser -> Cloudflare edge -> Access (Entra sign-in, group policy)
#           -> tunnel -> cloudflared -> App Gateway (L7) -> NGINX
#   sftp    -> cloudflared access ssh -> Access -> tunnel -> cloudflared
#           -> internal load balancer (L4) -> sshd
# ==============================================================================

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.0"
    }
    azuread = {
      source = "hashicorp/azuread"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
    acme = {
      source = "vancluever/acme"
    }
    random = {
      source = "hashicorp/random"
    }
    tls = {
      source = "hashicorp/tls"
    }
  }
}

# Credentials come from ARM_CLIENT_ID and friends, as in check_env.sh.
provider "azurerm" {
  features {
    key_vault {
      # The vault is soft-deleted on destroy; purge it too, so the name
      # and the secret are really gone and a rebuild starts clean.
      purge_soft_delete_on_destroy = true
    }
    resource_group {
      prevent_deletion_if_contains_resources = true
    }
  }
}

# The same service principal, for the Entra objects (entra.tf).
provider "azuread" {}

# Reads CLOUDFLARE_API_TOKEN from the environment, so the token is never
# in a .tf file, a tfvars file or the state.
provider "cloudflare" {}

# ==============================================================================
# INPUTS
# ==============================================================================

variable "zone_name" {
  description = "Existing Cloudflare zone. Set in lab.env."
  type        = string
}

variable "sites" {
  description = "Host labels of the web sites; each becomes <label>.<zone>"
  type        = list(string)
  default     = ["azure-site1", "azure-site2"]
}

variable "location" {
  description = "Azure region for everything"
  type        = string
  default     = "eastus"
}

variable "vm_size" {
  description = "Size of the backends, the connector and the SFTP server"
  type        = string
  default     = "Standard_B1s"
}

variable "cloudflared_version" {
  description = "cloudflare/cloudflared image tag the connector runs"
  type        = string
  default     = "2026.12.2"
}

data "azurerm_client_config" "current" {}

locals {
  lab    = "azure-appgw-cloudflare-tunnel"
  prefix = "agw-cft"

  # Every resource that takes tags carries the lab's name, so a portal
  # search (and destroy.sh's leftover check) finds the whole lab.
  tags = { lab = local.lab }

  # One entry per site. The accent colour tells the demo pages apart; the
  # backend gets a fixed address so the App Gateway pool can name it.
  accents = ["#3fb950", "#58a6ff", "#d29922", "#f778ba"]
  sites = {
    for i, name in var.sites : name => {
      fqdn       = "${name}.${var.zone_name}"
      accent     = local.accents[i % length(local.accents)]
      backend_ip = cidrhost(azurerm_subnet.vms.address_prefixes[0], 10 + i)
    }
  }

  account_id = data.cloudflare_zone.zone.account.id

  # <team>.cloudflareaccess.com: Entra sends users back here, and
  # cloudflared checks Access tokens against this team.
  team_domain = data.cloudflare_zero_trust_organization.org.auth_domain
  team_name   = split(".", local.team_domain)[0]
}

# Looked up, never managed: destroy leaves the zone, its other records and
# the Zero Trust organization alone.
data "cloudflare_zone" "zone" {
  filter = {
    name = var.zone_name
  }
}

data "cloudflare_zero_trust_organization" "org" {
  account_id = data.cloudflare_zone.zone.account.id
}

# Short random suffix for the globally unique Key Vault name.
resource "random_id" "suffix" {
  byte_length = 3
}

resource "azurerm_resource_group" "lab" {
  name     = "${local.prefix}-rg"
  location = var.location
  tags     = local.tags
}
