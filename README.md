# CVE-2026-142748 (NemesIIS) response pack

Arinco response pack, version 1.0, 11 December 2026.

CVE-2026-142748 is a critical (CVSS 9.8) unauthenticated remote code execution vulnerability in ASP.NET on .NET Framework. Microsoft's advisory (revision 2.1, 9 December 2026) confirms attacks in the wild. This pack gives Azure customers three things:

1. **Bicep templates** that add Microsoft's v4.0 Azure WAF custom rule to an existing Front Door or Application Gateway WAF policy, without touching managed rules, exclusions or other custom rules.
2. **Discovery and verification tooling**: PowerShell scripts and Resource Graph, Log Analytics and Defender queries that find exposed systems, confirm patch status and hunt for exploitation.
3. **GitHub Copilot prompts** (`.github/prompts/`) that walk an engineer through scope, triage, WAF deployment, server discovery, patch planning, PaaS checks, threat hunting and status reporting.

The WAF rule is temporary protection. The fix is the December 2026 .NET Framework security update plus a restart.

## Disclaimer

This pack is provided "as is" and without warranties of any kind, express or implied, to the extent permitted by law. It is general information, not security, legal, compliance or operational advice. You are responsible for reviewing the scripts, queries, rules and templates, checking them against current Microsoft guidance and your environment, and obtaining required approvals before use. Test changes outside production first. This pack does not guarantee that it will prevent or detect exploitation. Arinco accepts no liability for loss arising from use of or reliance on this material.

## Order of work

| Step | What | Tooling |
|---|---|---|
| 1 | Inventory everything that could run ASP.NET on .NET Framework | `01-scope-and-inventory`, `queries/arg-*`, `Get-WafPolicyInventory.ps1`, `Get-AppServiceExposure.ps1` |
| 2 | Rank by internet exposure; decide WAF, patch or take offline | `02-exposure-triage`, `queries/arg-ingress-paths.kql`, `queries/arg-firewall-dnat.kql` |
| 3 | Deploy the WAF rule to every policy in front of ASP.NET workloads | `03-waf-mitigation`, `Deploy-WafCveRule.ps1`, `bicep/` |
| 4 | Scan servers for IIS, ASP.NET, affected products and fix KBs | `04-server-discovery`, `Invoke-AzVmExposureScan.ps1`, `Find-NemesiisExposure.ps1` |
| 5 | Patch out of band, internet-facing first | `05-patch-plan`, `queries/arg-patch-status.kql`, `reference/msrc-fix-kbs.csv` |
| 6 | App Service, Functions, containers | `06-appservice-and-containers` |
| 7 | Hunt for exploitation; turn on enhanced monitoring | `07-threat-hunt`, `queries/law-*`, `queries/mde-*` |
| 8 | Report status and keep evidence | `08-status-update` |

## Prerequisites

- PowerShell 7.2+ with `Az.Accounts`, `Az.Resources`, `Az.ResourceGraph`, `Az.Compute`, `Az.Websites`.
- Bicep CLI on PATH (`az bicep install`, or the standalone binary).
- Reader on in-scope subscriptions for Resource Graph discovery. `Get-AppServiceExposure.ps1` also needs `Microsoft.Web/sites/config/list/action` to read runtime settings, including `FUNCTIONS_EXTENSION_VERSION`; without it, affected Windows apps are reported as `Unknown`. Network Contributor (or a custom role with write on WAF policies) on the policy resource groups for deployment. Virtual Machine Contributor (or `runCommand/action`) for VM scans.
- VS Code with GitHub Copilot Chat in Agent mode for the prompts. Open this folder as the workspace, type `/` in Copilot Chat and pick a prompt.

## WAF deployment

```powershell
Connect-AzAccount -Tenant <tenant-id>
./scripts/Get-WafPolicyInventory.ps1                      # writes output/waf-policy-inventory.csv
# Set Deploy=Yes only on approved rows; set PriorityOverride per row if preflight identifies a safe free priority.
# Set SetPreventionMode=Yes per row only if approval covers managed-rule enforcement.
./scripts/Deploy-WafCveRule.ps1 -InventoryCsv ./output/waf-policy-inventory.csv -Mode WhatIf  # skips priority clashes and Allow rules that run first
./scripts/Deploy-WafCveRule.ps1 -InventoryCsv ./output/waf-policy-inventory.csv -Mode Deploy -ChangeReference CHG0012345
```

Use `scripts/Deploy-WafCveRule.ps1` for policy writes. Direct Bicep deployments require `expectedEtag` from a fresh preflight and bypass the wrapper's per-policy approval and evidence log.

The templates are coded to compare the preflight ETag with `reference(..., 'Full').etag` and fail when the value is missing or different. That live reference has not been verified against ARM for either policy type; test both against non-production policies before relying on it. Even if confirmed, the comparison and full policy update are not atomic, so a later concurrent write can still race. What-If is advisory because ARM may not evaluate all runtime references inside nested modules.

What the templates do:

- Read the live policy using the latest stable API version and carry forward properties returned by that API, replacing recognized NemesIIS rule names with the current Microsoft rule. Re-running upgrades an older pack rule in place.
- Pick the variant automatically. Front Door: Standard/Premium rule (priority 17) or Classic rule (priority 15) by SKU. Application Gateway: CRS 3.2 / DRS 2.x rule (priority 9) or CRS 3.1 rule (priority 6) by managed ruleset. Override with `ruleVariant` and `priority`.
- Leave policy mode alone by default. Set `SetPreventionMode=Yes` only on individually approved rows; Prevention also enforces managed rules.
- Remove a rule with `operation=Remove`. Raw ARM snapshots under `output/backups/` are evidence/reference files, not directly deployable rollback templates.
- Coordinate one writer and avoid concurrent edits; the ETag comparison is not a lock or an atomic conditional write.

Rule definitions in `rules/` are based on Microsoft's v4.0 JSON (Azure Network Security Blog, updated 10 December 2026); the templates override rule name, priority, action and state.

### Manual portal entry

Microsoft's Azure Network Security Blog post names the Front Door Standard/Premium rule `CVE2028142748` (a typo). The template uses `CVE2026142748`; use the corrected name if entering the rule manually in the Azure portal.

## Known limits

- Windows Server 2012 / 2012 R2 do not appear in the public MSRC table. Treat them as unpatchable unless the customer has ESU and Microsoft confirms a fix: WAF plus removing internet access.
- `Find-NemesiisExposure.ps1` marks `Patched` only when every detected .NET Framework 3.5/4.x `System.Web.dll` copy meets its OS-specific fixed build. KB matches are supporting evidence, not proof by themselves. Confirm with Azure Update Manager or the customer's patch tool.
- The Resource Graph inventory does not include VM scale sets, Cloud Services (extended support), Service Fabric or App Service deployment slots. Application Gateway for Containers links are counted where the WAF policy API exposes them, but the ingress queries do not map their routes or backends; reconcile those separately.
- `arg-ingress-paths.kql` and `arg-firewall-dnat.kql` identify some public routes and legacy Application Gateway WAF configurations; they do not prove that every route or backend is covered. Cross-check application routes, direct public IPs, other reverse proxies and VPN paths.
- `Find-NemesiisExposure.ps1` reports `Unknown` when IIS inventory cannot be read. Any unrecognised Windows release has no confirmed fixed-build profile; do not treat its file-version result as proof of patching.
- The IIS log and Defender queries are heuristics for triage, not proof of compromise or of its absence. An empty result is meaningful only if the expected log tables are populated and the lookback covers retained data.
- An earlier Allow rule at priority 1 cannot be outranked; move or redesign that rule before relying on this mitigation.

## Sources

- MSRC: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- Azure WAF guidance: https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359
- App Service: https://azure.github.io/AppService/2026/12/08/dotnet-framework-security-update-app-service-windows.html
