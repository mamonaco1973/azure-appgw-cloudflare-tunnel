# ==============================================================================
# MICROSOFT ENTRA ID: THE APP CLOUDFLARE ACCESS SIGNS IN WITH
# ==============================================================================
#
# The AWS lab's Cognito pool and app client, as one Entra app
# registration in this tenant:
#
#   redirect URI      https://<team>.cloudflareaccess.com/cdn-cgi/access/
#                     callback, where Entra returns the sign-in to Access
#   client secret     Access trades the code for tokens with it
#   group claims      the ID token lists the user's security groups, so the
#                     Access policy can match the "allowed" group
#   Graph permissions the delegated ones Cloudflare's Entra login asks
#                     for (sign-in, profile, and reading group
#                     memberships), with admin consent granted here, so no
#                     user ever sees a consent prompt
#
# Single tenant: only accounts in this directory can sign in at all.
# ==============================================================================

data "azuread_domains" "default" {
  only_default = true
}

data "azuread_application_published_app_ids" "well_known" {}

data "azuread_service_principal" "graph" {
  client_id = data.azuread_application_published_app_ids.well_known.result["MicrosoftGraph"]
}

locals {
  tenant_domain = data.azuread_domains.default.domains[0].domain_name

  # The delegated Microsoft Graph permissions Cloudflare documents for its
  # Entra ID login with group support.
  graph_scopes = [
    "openid", "email", "profile", "offline_access",
    "User.Read", "Directory.Read.All", "GroupMember.Read.All",
  ]
}

resource "azuread_application" "access" {
  display_name     = "${local.prefix}-access"
  sign_in_audience = "AzureADMyOrg"

  # Security groups the user is in, as object IDs, in the ID token.
  group_membership_claims = ["SecurityGroup"]

  web {
    redirect_uris = ["https://${local.team_domain}/cdn-cgi/access/callback"]
  }

  required_resource_access {
    resource_app_id = data.azuread_application_published_app_ids.well_known.result["MicrosoftGraph"]

    dynamic "resource_access" {
      for_each = local.graph_scopes
      content {
        id   = data.azuread_service_principal.graph.oauth2_permission_scope_ids[resource_access.value]
        type = "Scope"
      }
    }
  }
}

resource "azuread_service_principal" "access" {
  client_id = azuread_application.access.client_id
}

# Admin consent for everyone in the tenant (no user_object_id), the same
# as "Grant admin consent" in the portal.
resource "azuread_service_principal_delegated_permission_grant" "access" {
  service_principal_object_id          = azuread_service_principal.access.object_id
  resource_service_principal_object_id = data.azuread_service_principal.graph.object_id
  claim_values                         = local.graph_scopes
}

resource "azuread_application_password" "access" {
  application_id = azuread_application.access.id
  display_name   = "cloudflare-access"
  end_date       = timeadd(timestamp(), "8760h")

  lifecycle {
    ignore_changes = [end_date]
  }
}

# ==============================================================================
# TWO LAB USERS AND THE GROUP "allowed"
# ==============================================================================
#
#   allowed@<tenant domain>   member of "allowed": gets in
#   denied@<tenant domain>    signs in to Entra fine, and Access refuses
#
# Random passwords, no change forced at first sign-in, no expiry. Neither
# account has a mailbox or a licence; they exist only to sign in.
# ==============================================================================

locals {
  lab_users = ["allowed", "denied"]
}

resource "random_password" "user" {
  for_each = toset(local.lab_users)

  length      = 20
  special     = false
  min_upper   = 2
  min_lower   = 2
  min_numeric = 2
}

resource "azuread_user" "lab" {
  for_each = toset(local.lab_users)

  user_principal_name         = "${each.key}@${local.tenant_domain}"
  display_name                = "${local.prefix} ${each.key}"
  mail_nickname               = "${local.prefix}-${each.key}"
  password                    = random_password.user[each.key].result
  force_password_change       = false
  disable_password_expiration = true
}

resource "azuread_group" "allowed" {
  display_name     = "allowed"
  description      = "Lab group: members may open the ${local.lab} sites"
  security_enabled = true
  members          = [azuread_user.lab["allowed"].object_id]
}
