#Requires -Version 7.2
#Requires -Modules Az.Accounts, Az.ResourceGraph
<#
.SYNOPSIS
Lists every Front Door and Application Gateway WAF policy the signed-in account can see and assesses each for CVE-2026-142748.

.DESCRIPTION
Read-only. Uses Azure Resource Graph, so it covers all subscriptions in the current tenant context
unless -SubscriptionId narrows it. The CSV it writes feeds Deploy-WafCveRule.ps1: set the Deploy
column to Yes for the policies covered by the approved change.

.EXAMPLE
Connect-AzAccount -Tenant <tenant-id>
./Get-WafPolicyInventory.ps1 -OutputPath ./output/waf-policy-inventory.csv
#>
[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
    [string]$OutputPath = './output/waf-policy-inventory.csv'
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NemesiisWaf.psm1') -Force

$query = @'
resources
| where type in~ ('microsoft.network/frontdoorwebapplicationfirewallpolicies',
                  'microsoft.network/applicationgatewaywebapplicationfirewallpolicies')
| project id, name, type, sku, properties
'@

$params = @{ Query = $query; First = 1000 }
if ($SubscriptionId) { $params.Subscription = $SubscriptionId }

$rows = [System.Collections.Generic.List[object]]::new()
do {
    $page = Search-AzGraph @params
    $data = if ($page.PSObject.Properties.Name -contains 'Data') { $page.Data } else { $page }
    foreach ($r in $data) { $rows.Add($r) }
    $params.SkipToken = if ($page.PSObject.Properties.Name -contains 'SkipToken') { $page.SkipToken } else { $null }
} while ($params.SkipToken)

Write-Host "Found $($rows.Count) WAF policies."

$results = foreach ($row in $rows) {
    # Resource Graph returns nested objects; round-trip through JSON so the assessment sees plain PSCustomObjects.
    $policy = $row | ConvertTo-Json -Depth 30 | ConvertFrom-Json
    $assessment = Get-NemesiisPolicyAssessment -Policy $policy
    $assessment | Add-Member -NotePropertyName Deploy -NotePropertyValue 'No' -PassThru | Add-Member -NotePropertyName SetPreventionMode -NotePropertyValue 'No' -PassThru | Add-Member -NotePropertyName PriorityOverride -NotePropertyValue '' -PassThru
}

$dir = Split-Path $OutputPath -Parent
if ($dir) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$results | Sort-Object Platform, SubscriptionId, PolicyName | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding utf8

$results | Group-Object CveRuleStatus | Select-Object Name, Count | Format-Table -AutoSize
Write-Host "Inventory written to $OutputPath. Set Deploy=Yes on approved rows, then run Deploy-WafCveRule.ps1."
