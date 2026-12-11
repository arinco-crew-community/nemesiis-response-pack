#Requires -Version 7.2
#Requires -Modules Az.Accounts, Az.Resources
<#
.SYNOPSIS
Deploys (or removes) the CVE-2026-142748 custom rule on the WAF policies marked Deploy=Yes in the inventory CSV.

.DESCRIPTION
For each row: runs preflight (which exports a rollback copy), skips policies with priority clashes or an Allow rule first, then runs an ARM what-if. Deploy/Remove applies the Bicep template with an ETag comparison that has not been validated against live ARM and verifies the result. The comparison is not atomic; a concurrent edit after it can still race with the write. Test on non-production policies before relying on the guard.
Requires the Bicep CLI on PATH (az bicep install, or the standalone bicep binary).

Modes:
  WhatIf  - preflight + what-if only. No changes. Default.
  Deploy  - preflight + deployment + verification. Prompts per policy unless -Confirm:$false.
  Remove  - deletes only the CVE rule (rollback). Prompts per policy unless -Confirm:$false.

.EXAMPLE
./Deploy-WafCveRule.ps1 -InventoryCsv ./output/waf-policy-inventory.csv -Mode WhatIf
./Deploy-WafCveRule.ps1 -InventoryCsv ./output/waf-policy-inventory.csv -Mode Deploy -ChangeReference CHG0012345
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$InventoryCsv,
    [ValidateSet('WhatIf', 'Deploy', 'Remove')][string]$Mode = 'WhatIf',
    [string]$ChangeReference = '',
    [string]$OutputPath = './output'
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NemesiisWaf.psm1') -Force

$bicepRoot = Join-Path (Split-Path $PSScriptRoot -Parent) 'bicep'
$rows = Import-Csv $InventoryCsv | Where-Object { $_.Deploy -eq 'Yes' }
if (-not $rows) { throw "No rows with Deploy=Yes in $InventoryCsv." }
if ($Mode -in @('Deploy', 'Remove') -and [string]::IsNullOrWhiteSpace($ChangeReference)) { throw 'ChangeReference is required for Deploy and Remove modes.' }

$log = [System.Collections.Generic.List[object]]::new()

foreach ($row in $rows) {
    $result = [ordered]@{
        PolicyName = $row.PolicyName; Platform = $row.Platform; Mode = $Mode; Change = $ChangeReference
        Outcome = ''; Detail = ''; BackupFile = ''; TimestampUtc = (Get-Date).ToUniversalTime().ToString('o')
    }
    try {
        if ($row.ResourceId -notmatch '^/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/Microsoft\.Network/([^/]+)/([^/]+)$') {
            throw "ResourceId '$($row.ResourceId)' is not a supported WAF policy resource ID."
        }
        $idParts = $Matches.Clone()
        $subscriptionId = $idParts[1]
        $resourceGroup = $idParts[2]
        $resourceType = $idParts[3]
        $policyName = $idParts[4]
        $platform = Get-NemesiisPolicyType -ResourceType $resourceType
        if ($row.SubscriptionId -and $row.SubscriptionId -ine $subscriptionId) { throw 'SubscriptionId does not match ResourceId.' }
        if ($row.ResourceGroup -and $row.ResourceGroup -ine $resourceGroup) { throw 'ResourceGroup does not match ResourceId.' }
        if ($row.PolicyName -and $row.PolicyName -ine $policyName) { throw 'PolicyName does not match ResourceId.' }
        if ($row.Platform -and $row.Platform -ine $platform) { throw 'Platform does not match ResourceId.' }

        Set-AzContext -Subscription $subscriptionId | Out-Null
        $priority = if ($row.PSObject.Properties.Name -contains 'PriorityOverride' -and $row.PriorityOverride) { [int]$row.PriorityOverride } else { 0 }
        $setPreventionMode = $Mode -eq 'Deploy' -and $row.PSObject.Properties.Name -contains 'SetPreventionMode' -and $row.SetPreventionMode -eq 'Yes'
        $pre = & (Join-Path $PSScriptRoot 'Invoke-WafPreflight.ps1') -ResourceId $row.ResourceId -Priority $priority -BackupPath (Join-Path $OutputPath 'backups')
        $result.BackupFile = $pre.BackupFile
        if ([string]::IsNullOrWhiteSpace([string]$pre.PolicyETag)) { throw 'ARM did not return a WAF policy ETag; refusing a full-policy update.' }

        if ($Mode -ne 'Remove' -and -not $pre.ReadyToDeploy) {
            $result.Outcome = 'Skipped'
            $result.Detail = $pre.Issues
            Write-Warning "$policyName`: skipped. $($pre.Issues)"
            continue
        }

        $template = if ($platform -eq 'FrontDoor') { 'frontdoor-waf-cve.bicep' } else { 'appgw-waf-cve.bicep' }
        $params = @{
            policyName        = $policyName
            expectedEtag      = $pre.PolicyETag
            operation         = if ($Mode -eq 'Remove') { 'Remove' } else { 'Apply' }
            priority          = $priority
            setPreventionMode = [bool]$setPreventionMode
        }
        $deployName = "cve2026142748-$($Mode.ToLower())-$((Get-Date).ToString('yyyyMMddHHmmss'))"
        $common = @{
            ResourceGroupName       = $resourceGroup
            TemplateFile            = (Join-Path $bicepRoot $template)
            TemplateParameterObject = $params
        }

        if ($Mode -eq 'WhatIf') {
            $whatIf = Get-AzResourceGroupDeploymentWhatIfResult @common
            $result.Outcome = 'WhatIf'
            $result.Detail = "Variant $($pre.RuleVariant), priority $($pre.TargetPriority), rule status $($pre.CveRuleStatus). $($pre.Issues)"
            $whatIf | Out-String | Write-Host
            continue
        }

        if ($PSCmdlet.ShouldProcess("$policyName ($platform)", "$Mode CVE-2026-142748 rule")) {
            New-AzResourceGroupDeployment @common -Name $deployName | Out-Null
            $post = & (Join-Path $PSScriptRoot 'Invoke-WafPreflight.ps1') -ResourceId $row.ResourceId -Priority $priority -BackupPath (Join-Path $OutputPath 'backups') -SkipBackup
            if ($Mode -eq 'Remove') {
                $result.Outcome = if ($post.CveRuleStatus -eq 'Missing') { 'Succeeded' } else { 'VerifyFailed' }
            }
            elseif ($post.CveRuleStatus -ne 'Current') {
                $result.Outcome = 'VerifyFailed'
            }
            elseif ($post.CveRuleAction -eq 'Block' -and $post.CveRuleEnabled -eq 'Enabled' -and $post.Mode -eq 'Prevention') {
                $result.Outcome = 'Succeeded'
            }
            else {
                $result.Outcome = 'AppliedNotEnforcing'
            }
            $result.Detail = "Rule $($post.CveRuleStatus), action $($post.CveRuleAction), state $($post.CveRuleEnabled), policy mode $($post.Mode). $($post.Issues)"
        }
        else {
            $result.Outcome = 'NotConfirmed'
        }
    }
    catch {
        $result.Outcome = 'Failed'
        $result.Detail = $_.Exception.Message
        Write-Warning "$($row.PolicyName): $($_.Exception.Message)"
    }
    finally {
        $log.Add([pscustomobject]$result)
    }
}

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$logFile = Join-Path $OutputPath ("deployment-log-{0}.csv" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
$log | Export-Csv -Path $logFile -NoTypeInformation -Encoding utf8
$log | Format-Table PolicyName, Platform, Outcome -AutoSize
Write-Host "Evidence log: $logFile"
