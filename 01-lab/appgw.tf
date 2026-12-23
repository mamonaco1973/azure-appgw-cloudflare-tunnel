# ==============================================================================
# LAYER 7: A PRIVATE-ONLY APPLICATION GATEWAY V2
# ==============================================================================
#
# The AWS lab's internal ALBs, as ONE gateway with a listener per site:
#
#   10.0.0.10:443, Host azure-site1.<zone> -> site1's cert -> site1's NGINX
#   10.0.0.10:443, Host azure-site2.<zone> -> site2's cert -> site2's NGINX
#
# Layer 7 means the gateway ends TLS, reads the HTTP request, and picks the
# listener by its host name (SNI and Host header); the connector's
# requests carry the site's name, so one address serves both sites.
#
# Private-only: the gateway's only frontend is a private address. A v2
# gateway used to need a public frontend IP even when nothing listened on
# it; network isolation (subscription feature
# EnableApplicationGatewayNetworkIsolation, registered once, see the
# README) drops that requirement, and with it the public IP, the
# GatewayManager inbound rule and the subnet's internet route.
#
# Each listener's certificate is the site's Let's Encrypt certificate
# (cert.tf), given to the gateway as a PFX. cloudflared checks it by name,
# the way it checked ACM's on the ALB.
#
# Autoscaling from 0 extra instances keeps the bill near the fixed price:
# the lab's traffic never needs a second one.
# ==============================================================================

locals {
  appgw_name = "${local.prefix}-appgw"
}

resource "azurerm_application_gateway" "lab" {
  name                = local.appgw_name
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  sku {
    name = "Standard_v2"
    tier = "Standard_v2"
  }

  autoscale_configuration {
    min_capacity = 0
    max_capacity = 2
  }

  gateway_ip_configuration {
    name      = "gateway"
    subnet_id = azurerm_subnet.appgw.id
  }

  # The ONLY frontend: private, fixed.
  frontend_ip_configuration {
    name                          = "private"
    subnet_id                     = azurerm_subnet.appgw.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.appgw_private_ip
  }

  frontend_port {
    name = "https"
    port = 443
  }

  # TLS 1.2 and 1.3 only, Microsoft's current predefined policy.
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20220101S"
  }

  # ----------------------------------------------------------------------------
  # Per site: certificate, listener, pool, rule
  # ----------------------------------------------------------------------------

  dynamic "ssl_certificate" {
    for_each = local.sites
    content {
      name     = ssl_certificate.key
      data     = acme_certificate.site[ssl_certificate.key].certificate_p12
      password = random_password.pfx[ssl_certificate.key].result
    }
  }

  dynamic "http_listener" {
    for_each = local.sites
    content {
      name                           = http_listener.key
      frontend_ip_configuration_name = "private"
      frontend_port_name             = "https"
      protocol                       = "Https"
      host_name                      = http_listener.value.fqdn
      require_sni                    = true
      ssl_certificate_name           = http_listener.key
    }
  }

  dynamic "backend_address_pool" {
    for_each = local.sites
    content {
      name         = backend_address_pool.key
      ip_addresses = [backend_address_pool.value.backend_ip]
    }
  }

  dynamic "request_routing_rule" {
    for_each = { for i, s in var.sites : s => i }
    content {
      name                       = request_routing_rule.key
      priority                   = 100 + request_routing_rule.value
      rule_type                  = "Basic"
      http_listener_name         = request_routing_rule.key
      backend_address_pool_name  = request_routing_rule.key
      backend_http_settings_name = "backend-https"
    }
  }

  # ----------------------------------------------------------------------------
  # To the backends: HTTPS, certificate checked
  # ----------------------------------------------------------------------------
  # The gateway sends Host backend.agw-cft.internal and checks that the
  # backend's certificate carries that name and chains to the lab's CA
  # (backend.tf). The visitor's original host name is still in
  # X-Original-Host / X-Forwarded-Host for the page.
  # ----------------------------------------------------------------------------

  trusted_root_certificate {
    name = "backend-ca"
    data = base64encode(tls_self_signed_cert.backend_ca.cert_pem)
  }

  backend_http_settings {
    name                           = "backend-https"
    protocol                       = "Https"
    port                           = 443
    cookie_based_affinity          = "Disabled"
    request_timeout                = 30
    host_name                      = local.backend_host
    probe_name                     = "health"
    trusted_root_certificate_names = ["backend-ca"]
  }

  probe {
    name                = "health"
    protocol            = "Https"
    host                = local.backend_host
    path                = "/health"
    interval            = 10
    timeout             = 5
    unhealthy_threshold = 3

    match {
      status_code = ["200"]
    }
  }

  depends_on = [azurerm_subnet_network_security_group_association.appgw]
}
