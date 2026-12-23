# Zero Trust for Azure Apps — Cloudflare Tunnel, Cloudflare Access and Microsoft Entra ID (Layer 7 and Layer 4)

This lab publishes **two web sites** and an **SFTP server** that run in a
private Azure VNet **with no public IP except the NAT gateway's, and no
inbound rule from the internet**. A small `cloudflared` connector inside
the VNet dials *out* to Cloudflare and holds a **Cloudflare Tunnel** open.
Cloudflare sends requests back down that **one** tunnel, but only after
**Cloudflare Access** has signed the visitor in with **Microsoft Entra
ID**, and only members of one Entra group get through.

The hook is **Layer 7 versus Layer 4** behind the same tunnel:

* **Layer 7, the web sites.** `azure-site1` and `azure-site2` go to a
  **private-only Application Gateway v2**: one private address, a listener
  per site chosen by host name, a **Let's Encrypt certificate** per site
  that `cloudflared` verifies **by name**, and HTTPS on to an NGINX
  backend per site.
* **Layer 4, SFTP.** `azure-sftp` goes to an **internal Standard Load
  Balancer** that forwards TCP 22 to an SFTP-only OpenSSH server. The
  client side is `cloudflared access ssh` as the SSH `ProxyCommand`.

Two exceptions to the sign-in, as in the AWS version of this lab:
**`/healthz` is public** on both sites, for monitors, and anything
**inside the VNet** gets in without a login, recognised by the NAT
gateway's public IP.

One `./apply.sh` builds all of it, with no portal steps:

* **A Let's Encrypt certificate per site**, issued during the apply
  through a DNS-01 TXT record that Terraform writes into the Cloudflare
  zone. Nothing has to be reachable from the internet for that.
* **A VNet with nothing listening on the internet:** the Application
  Gateway (private frontend only), two NGINX backends, the SFTP server
  behind an internal load balancer, and the connector, all on private
  addresses; a NAT gateway is the only way out.
* **Microsoft Entra ID**: an app registration for Access, with group
  claims and admin consent granted by Terraform; two lab users,
  `allowed@<tenant>` and `denied@<tenant>`; and a security group
  `allowed` containing only the first.
* **Cloudflare Access**, with Entra ID as the login, an application per
  name, and one policy, shared by all, that admits the `allowed` group.
* **One Cloudflare Tunnel** with a route per name, a proxied CNAME per
  name (all to the same tunnel), and the tunnel token in **Key Vault**,
  read at boot by the connector VM's managed identity.

`./apply.sh` then runs **`./validate.sh`**, which checks all of it and
signs in as both users **in a headless browser**: the one in the group
gets site1, then site2 without typing the password again; the other signs
in to Entra and is turned away by Access. `./destroy.sh` removes
everything and then checks Azure, Entra ID and Cloudflare for leftovers.

## How it fits together

### The path of a request

```
browser ──HTTPS──▶ Cloudflare edge ──▶ Access: Entra ID sign-in, group "allowed"
                                          │
                                  the tunnel (dialed out by cloudflared)
                                          │
                     ┌────────────────────┴─────────────────────┐
             azure-site1 / azure-site2                      azure-sftp
                     │ Layer 7                                  │ Layer 4
     cloudflared ──HTTPS, cert checked by name──▶     cloudflared ──TCP 22──▶
     App Gateway 10.0.0.10 (listener per host)        internal LB 10.0.1.100
                     │ HTTPS, lab CA checked                    │
              NGINX 10.0.1.10 / .11                     sshd 10.0.1.20
```

| Name | Tunnel route | Lands on | Layer |
|---|---|---|---|
| `azure-site1.<zone>` | `https://10.0.0.10`, SNI `azure-site1.<zone>` | gateway listener `azure-site1` → NGINX `10.0.1.10` | 7 |
| `azure-site2.<zone>` | `https://10.0.0.10`, SNI `azure-site2.<zone>` | gateway listener `azure-site2` → NGINX `10.0.1.11` | 7 |
| `azure-sftp.<zone>` | `ssh://10.0.1.100:22` | load balancer → sshd `10.0.1.20` | 4 |

Both sites go to the **same address**. The Application Gateway reads the
host name (SNI for the certificate, the `Host` header for the listener)
and picks the site; that is what Layer 7 buys. The load balancer sees
only TCP packets to port 22; it cannot tell SSH from anything else, and
there is no certificate in that path at all (SSH has its own keys).

### Three TLS hops on the web path, every one verified

| Hop | Certificate | Who checks it |
|---|---|---|
| browser → Cloudflare | Cloudflare's edge certificate | the browser |
| `cloudflared` → App Gateway | the site's **Let's Encrypt** certificate | `cloudflared`, against `origin_server_name = <site>.<zone>` |
| App Gateway → NGINX | a certificate from the lab's **private CA**, for `backend.agw-cft.internal` | the gateway (trusted root + host name) |

The tunnel's routes never set `noTLSVerify`. The gateway's address is an
IP, which no certificate names, so each route tells `cloudflared` which
name to ask for and check. An Application Gateway v2, unlike an AWS ALB,
also checks its backends' certificates, so the lab makes a small CA with
Terraform's `tls` provider and gives the gateway its root.

### The private-only Application Gateway

An Application Gateway v2 has, for years, needed a **public** frontend IP
even when every listener is private: Azure managed it through that
address. **Network isolation** removes that requirement: the gateway can
have a private frontend only, no public IP at all, and its subnet needs
no `GatewayManager` inbound rule and no route to the internet.

It is an opt-in per subscription, registered once (it stays registered
and changes nothing for existing gateways):

```bash
az feature register --namespace Microsoft.Network \
  --name EnableApplicationGatewayNetworkIsolation
az provider register -n Microsoft.Network --wait
```

`check_env.sh` stops with these two commands if the feature is not
registered. The gateway's subnet is delegated to
`Microsoft.Network/applicationGateways`, which a network-isolated gateway
requires.

### The certificates: Let's Encrypt with DNS-01

The AWS lab used ACM. Azure has no free public CA for an Application
Gateway, so the Terraform `acme` provider gets one from Let's Encrypt per
site during the apply: it writes `_acme-challenge.<site>.<zone>` TXT
records in the Cloudflare zone, Let's Encrypt checks them, and the
certificate and key come back as a PFX that goes straight onto the
gateway listener. The ACME provider reads the Cloudflare token from the
environment (`apply.sh` sets `CLOUDFLARE_DNS_API_TOKEN`), so the token
never lands in Terraform state.

Let's Encrypt issues at most **5 certificates for the same set of names
in 7 days**, and every apply gets a new one per site. To stay clear of
that, each certificate also carries a throwaway name,
`<random hex>.<site>.<zone>`, new on every build, so no two builds ask
for the same set. Nothing connects to that name and it needs no DNS
record; the site's own name is still the one `cloudflared` checks. The
remaining limit is 50 certificates a week for the whole domain, about 25
builds.

### Entra ID as the Access login

`entra.tf` makes the app registration that Cloudflare's **Entra ID**
login (`azureAD`) uses:

* redirect URI `https://<team>.cloudflareaccess.com/cdn-cgi/access/callback`
* a client secret, handed to Access
* `group_membership_claims = ["SecurityGroup"]`
* the delegated Microsoft Graph permissions Cloudflare documents
  (`openid`, `email`, `profile`, `offline_access`, `User.Read`,
  `Directory.Read.All`, `GroupMember.Read.All`), with **admin consent**
  granted by Terraform, so no user sees a consent prompt

The Access policy then includes **Azure AD group = the `allowed` group's
object ID**. `denied@` has a working Entra account and signs in fine;
Access refuses it with *"That account does not have access."*

**MFA.** A tenant with security defaults on (the default for new
tenants) makes every account register an MFA method at its first sign-in,
and Microsoft no longer offers "Skip for now". `signin.py` does what a
person would: it picks *Set up a different authentication app*, opens
*Can't scan the QR code?*, keeps the secret key in
`keys/totp-<user object id>` (git-ignored, mode 600), and types a code it
computes itself (RFC 6238). Later sign-ins type a fresh code whenever
Entra asks for one. `destroy.sh` deletes the secret files with the users.
To sign in by hand as a lab user, add that secret to any authenticator
app.

The service principal that runs Terraform needs a directory role that can
create app registrations, users and groups and grant consent (Global
Administrator, or Application Administrator + User Administrator +
Privileged Role Administrator).

### Two checks at the origin, not just the edge

Each web route and the SFTP route carry `access.required = true` with the
app's `aud` tag: `cloudflared` itself checks the Access token on every
request and refuses anything Access did not sign for **that** name. A
token for `azure-site1` does not open `azure-site2`.

### The exceptions: public `/healthz`, and the VNet itself

* **`/healthz`**: a second Access app per site, for
  `<site>.<zone>/healthz` only, with a Bypass policy; the tunnel has a
  matching `^/healthz$` route without the token check. `/healthz/x` is
  still refused.
* **From the VNet**: a Service Auth (`non_identity`) policy on the NAT
  gateway's IP, first on each site app. Bypass would not do: it issues no
  token, and `cloudflared` would refuse the request.

### The tunnel token in Key Vault

The AWS lab kept the token in an SSM SecureString. Here it is a Key Vault
secret: the connector VM's **system-assigned managed identity** gets an
access policy for `get` on secrets and nothing else, and its boot script
asks the instance metadata service for a Key Vault token and reads the
secret. The token is never in custom data. Access policies, not Azure
RBAC, because a policy works at once where a new role assignment can take
minutes. On destroy the vault is deleted **and purged** from soft delete.

### Why nothing is open

| Where | Inbound allowed |
|---|---|
| appgw subnet NSG | 443 from the connector's address only (to the subnet: the gateway's instances, not just 10.0.0.10) |
| vms subnet NSG | 443 from the appgw subnet to the backends; 22 from the connector to the SFTP server |
| both | `AzureLoadBalancer` (platform health probes) at 200, then `deny-rest-of-vnet` at 4000 |
| public IPs | one, on the NAT gateway: outbound only |

Two things that look optional and are not:

* **The `AzureLoadBalancer` allow above the deny.** Azure's own default
  rule for the probes sits at 65001, below any deny you add. Without the
  probes, a private-only gateway's frontend drops every connection
  (`cloudflared` logs `context canceled`, the sites time out) even though
  the backend health page says *Healthy*.
* **The appgw subnet as the 443 destination.** A rule whose destination
  is only the frontend IP never matches: the traffic is evaluated against
  the gateway's instance addresses.

## Prerequisites

* An **Azure subscription** and a service principal in `ARM_CLIENT_ID`,
  `ARM_CLIENT_SECRET`, `ARM_SUBSCRIPTION_ID`, `ARM_TENANT_ID`, with
  Contributor and User Access Administrator on the subscription and the
  directory role above.
* `EnableApplicationGatewayNetworkIsolation` registered (above).
* A **Cloudflare zone** whose public DNS is delegated to Cloudflare, with
  **Zero Trust** set up (team name, Free plan), and an API token in
  `CLOUDFLARE_API_TOKEN` with:
  * Zone · DNS · Edit
  * Account · Cloudflare Tunnel · Edit
  * Account · Access: Apps and Policies · Edit
  * Account · Access: Organizations, Identity Providers, and Groups · Edit
  * Account · Access: Service Tokens · Edit
* Tools: `az`, `terraform`, `jq`, `openssl` (3.5+ for the ML-KEM check),
  `curl`, `dig`, `python3` with `venv`, `cloudflared`, `sftp`,
  `ssh-keygen`. `apply.sh` installs Playwright and its headless Chromium
  into `.venv` on first run.

Set your zone in `lab.env`.

## Deploy

```bash
./apply.sh
```

Build time: about **19 minutes** for the whole `./apply.sh` on a fresh
subscription, validate included (68 resources). The Application Gateway
is most of it. `./destroy.sh` takes about 11 minutes.

## Validate

```bash
./validate.sh
```

```
#  Check                 Result                                           Status
-- --------------------  -----------------------------------------------  ------
1  azure-site1 record    proxied CNAME -> 25e1f703....cfargotunnel.com    PASS
2  azure-site1 certificate Let's Encrypt, on the azure-site1 listener       PASS
3  azure-site1 backend   10.0.1.10 Healthy (HTTPS, lab CA checked)        PASS
4  azure-site1 /healthz  public 200 (agw-cft-azure-site1), /healthz/x 403 PASS
5  azure-site2 record    proxied CNAME -> 25e1f703....cfargotunnel.com    PASS
6  azure-site2 certificate Let's Encrypt, on the azure-site2 listener       PASS
7  azure-site2 backend   10.0.1.11 Healthy (HTTPS, lab CA checked)        PASS
8  azure-site2 /healthz  public 200 (agw-cft-azure-site2), /healthz/x 403 PASS
9  Private gateway       only frontend: private 10.0.0.10:443             PASS
10 Public IPs            1: 168.62.62.198 on the NAT gateway (outbound)   PASS
11 No inbound            2 NSGs: no allow from the internet               PASS
12 Tunnel                healthy, 4 conns, 3 names, one tunnel            PASS
13 Token in Key Vault    agw-cft-kv-5f566c/tunnel-token, connector: get o PASS
14 Access gate           azure-site1 azure-site2 -> 302 to bold-violet-21 PASS
15 From the VNet         from 168.62.62.198: both sites 200, no sign-in   PASS
16 Login page            Entra ID sign-in, tenant 2125a2f5...             PASS
17 Entra group           "allowed" = {allowed@}, denied@ not in it        PASS
18 allowed -> azure-site1 azure-site1 page as allowed@, gw->backend TLSv1. PASS
19 allowed -> azure-site2 azure-site2 page, no password (single sign-on)   PASS
20 denied                signed in to Entra, Access: no access            PASS
21 sftp record + ILB     CNAME -> tunnel, ILB 10.0.1.100:22 -> sftp VM    PASS
22 SFTP login            key login, put + ls in /upload, / = {upload}     PASS
23 SFTP no shell         refused: "This service allows sftp ... only"     PASS
24 SFTP needs Access     no token: 302 to the Access sign-in              PASS
25 Key exchange          X25519MLKEM768 at the edge                       PASS

NOTE: All 25 checks passed.
```

The first run registers an authenticator app for each lab user (see
*MFA* above), which adds a minute.

## Teardown

```bash
./destroy.sh
```

One `terraform destroy` (retried while Cloudflare still sees the
connector's connections, error 1022), then a check for leftovers:

* the resource group and anything tagged `lab=azure-appgw-cloudflare-tunnel`
* a Key Vault `agw-cft-kv-*` still in soft delete
* the Entra app registration `agw-cft-access`, the users `allowed@` and
  `denied@`, and the group `allowed`
* the `agw-cft` tunnel, Access apps, policies, service token and Entra
  login, and the `azure-*` and `_acme-challenge` DNS records

It leaves the Cloudflare zone, the Zero Trust organization and the
subscription's feature registration alone.

## Cost

About **$0.38 an hour** in East US while it runs:

| Item | $/hour |
|---|---|
| Application Gateway Standard_v2 (fixed + ~1 capacity unit) | 0.254 |
| NAT gateway + its public IP | 0.050 |
| internal Standard Load Balancer (1 rule) | 0.025 |
| 4 × Standard_B1s VMs | 0.042 |
| 4 × 30 GB Standard HDD OS disks | 0.008 |
| Key Vault, Let's Encrypt, Cloudflare Free / Zero Trust Free | ~0 |

## Files

```
azure-appgw-cloudflare-tunnel/
├── lab.env            ZONE_NAME
├── apply.sh           check_env → key pair → Playwright → apply → backends healthy → tunnel healthy → validate
├── validate.sh        numbered checks, "All N checks passed"
├── destroy.sh         destroy (1022 retry) → leftover check in Azure, Entra ID, Cloudflare
├── check_env.sh       tools, Azure login, feature flag, Cloudflare token / zone / Zero Trust
├── signin.py          headless-browser sign-in through Access and Entra ID (Playwright)
└── 01-lab/
    ├── main.tf        providers, inputs, resource group
    ├── network.tf     VNet, subnets, NAT gateway, NSGs
    ├── cert.tf        Let's Encrypt via DNS-01 at Cloudflare
    ├── backend.tf     lab CA, NGINX backend VMs
    ├── appgw.tf       private-only Application Gateway v2 (Layer 7)
    ├── sftp.tf        internal load balancer, SFTP VM, its Access app (Layer 4)
    ├── connector.tf   Key Vault + token, cloudflared connector VM
    ├── tunnel.tf      tunnel, routes, CNAMEs
    ├── entra.tf       app registration, consent, users, group
    ├── access.tf      Entra login, policies, site and /healthz apps
    ├── outputs.tf
    └── scripts/       backend.sh.tpl, connector.sh.tpl, sftp.sh.tpl
```
