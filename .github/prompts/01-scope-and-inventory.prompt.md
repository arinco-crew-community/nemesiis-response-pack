---
mode: agent
description: 'NemesIIS step 1: build the inventory of everything that could run ASP.NET on .NET Framework'
---
You are helping respond to CVE-2026-142748 (NemesIIS) for the customer named in ${input:customer:Customer name}. Follow `.github/copilot-instructions.md`.

Goal: a complete, evidence-backed inventory of systems that could host ASP.NET on .NET Framework, so we can prioritise mitigation and patching.

1. Confirm the signed-in Azure context with `az account show` and list the subscriptions in scope with `az account list --query "[].{name:name,id:id}" -o table`. Ask me which subscriptions are in scope before going further if there are more than five. Record the selected subscription IDs and use them explicitly for every query.
2. Run each Resource Graph query in `queries/` that starts with `arg-` using `Search-AzGraph -First 1000 -Subscription <selected IDs>`. Follow each returned `SkipToken` until no continuation token remains; do not treat one page as a complete inventory. Combine pages before saving `output/<query-name>.json`.
3. Run `scripts/Get-AppServiceExposure.ps1 -SubscriptionId $subscriptionIds` and `scripts/Get-WafPolicyInventory.ps1 -SubscriptionId $subscriptionIds`. Do not run anything that changes resources. App Service runtime classification needs `Microsoft.Web/sites/config/list/action`; if unavailable, preserve `Unknown` results and request access rather than inferring a platform category.
4. Ask me whether the customer has on-premises or other-cloud Windows servers, and which tool manages them (ConfigMgr, Intune, Arc, other). Note the answer.
5. Produce `output/inventory-summary.md` with:
   - counts by category: Windows VMs, Arc machines, App Service by platform category (including Unknown), AKS Windows pools, WAF policies by CVE rule status
   - a table of Windows machines with a public IP
   - gaps: anything you could not query, and why; explicitly reconcile VM scale sets, Cloud Services (extended support), Service Fabric and App Service slots against customer inventory, and map Application Gateway for Containers routes/backends separately
6. List the assumptions you made and the data you still need from the customer.

Do not recommend fixes yet. That is step 2.
