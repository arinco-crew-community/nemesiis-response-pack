#Requires -Version 7.2
#Requires -Modules Az.Accounts
<#
.SYNOPSIS
Pre-change check for one WAF policy. Saves the raw ARM response as a reference snapshot, not as a directly deployable rollback file.

.DESCRIPTION
Read-only apart from writing the pre-change reference snapshot. Checks:
  - policy is linked to a live Front Door endpoint or Application Gateway
  - policy mode (Prevention vs Detection) and state
  - which Microsoft rule variant applies (Front Door Std/Premium or Classic; App Gateway CRS 3.2/DRS or CRS 3.1)
  - whether the CVE rule is missing, current (Microsoft v4.0) or outdated
  - exports the pre-change policy response unless -SkipBackup is supplied

.EXAMPLE
./Invoke-WafPreflight.ps1 -ResourceId /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/<name>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceId,
    [int]$Priority = 0,
    [string]$BackupPath = './output/backups',
    [switch]$SkipBackup
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NemesiisWaf.psm1') -Force

$live = Get-NemesiisPolicyFromArm -ResourceId $ResourceId
$assessment = Get-NemesiisPolicyAssessment -Policy $live.Policy -Priority $Priority

$file = $null
if (-not $SkipBackup) {
    New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $file = Join-Path $BackupPath ("{0}_{1}_{2}.json" -f $assessment.SubscriptionId, $assessment.PolicyName, $stamp)
    Set-Content -Path $file -Value $live.Raw -Encoding utf8NoBOM
}

    $assessment | Add-Member -NotePropertyName PolicyETag -NotePropertyValue $live.Policy.etag
    $assessment | Add-Member -NotePropertyName BackupFile -NotePropertyValue $file -PassThru
