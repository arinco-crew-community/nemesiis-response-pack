---
mode: agent
description: 'NemesIIS step 2: rank systems by internet exposure and decide the action for each'
---
Using the files in `output/` from step 1, triage exposure to CVE-2026-142748. Follow `.github/copilot-instructions.md`.

1. Run both `queries/arg-ingress-paths.kql` and `queries/arg-firewall-dnat.kql`. The first identifies public IP, gateway and load-balancer paths; the second lists DNAT rules from Firewall Policy rule groups and classic Azure Firewalls, including nonstandard destination ports. Resolve each translation using `translatedAddress` or `translatedFqdn` and `translatedPort`, and map it to the firewall's public IP and backend. Where mapping needs backend details, query them with `az network application-gateway show` or `az network lb show` and record the backends.
2. Assign every in-scope system one tier:
   - **Tier 1**: reachable from the internet (public IP, published through a gateway, load balancer, DNAT, reverse proxy or CDN).
   - **Tier 2**: reachable from partner, VPN or broad user networks.
   - **Tier 3**: internal only.
3. For each Tier 1 and Tier 2 system, choose the first action:
   - **WAF now, patch next**: traffic already passes through an Azure WAF we can update.
   - **Patch now**: no WAF path, patch can be applied within 24 hours.
   - **Take offline from the internet**: no WAF path and cannot be patched quickly, or the OS is unsupported (Server 2012/2012 R2). Recommend removing the public route (DNAT, public IP, listener) until patched.
4. Flag every system that runs Exchange, SharePoint, WSUS, RD Web Access or Citrix StoreFront: these are high-value targets.
5. Write `output/triage.md` with a table: system, tier, ingress path, first action, owner (ask me if unknown), evidence required to close.
6. Write a five-line summary I can paste into the customer war room channel.
