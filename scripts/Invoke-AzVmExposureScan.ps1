#Requires -Version 7.2
#Requires -Modules Az.Accounts, Az.Compute, Az.ResourceGraph
<#
.SYNOPSIS
Runs Find-NemesiisExposure.ps1 on running Azure Windows VMs through VM Run Command and collects the results.

.DESCRIPTION
Read-only on the VMs (the scan script makes no changes). Run Command needs the VM agent and
Microsoft.Compute/virtualMachines/runCommand/action permission. For Azure Arc machines use
New-AzConnectedMachineRunCommand; for on-premises servers without Arc, run Find-NemesiisExposure.ps1
through ConfigMgr, Intune or Invoke-Command.

.EXAMPLE
./Invoke-AzVmExposureScan.ps1 -SubscriptionId <sub> -ThrottleLimit 10
#>
[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
    [int]$ThrottleLimit = 8,
    [string]$OutputPath = './output/vm-exposure-scan.csv'
)

$ErrorActionPreference = 'Stop'
$scanScript = Join-Path $PSScriptRoot 'Find-NemesiisExposure.ps1'

$query = @'
resources
| where type =~ 'microsoft.compute/virtualmachines'
| where tostring(properties.storageProfile.osDisk.osType) =~ 'Windows'
| extend power = tostring(properties.extended.instanceView.powerState.code)
| project id, name, resourceGroup, subscriptionId, power
'@
$params = @{ Query = $query; First = 1000 }
if ($SubscriptionId) { $params.Subscription = $SubscriptionId }
$vms = [System.Collections.Generic.List[object]]::new()
do {
    $page = Search-AzGraph @params
    $data = if ($page.PSObject.Properties.Name -contains 'Data') { $page.Data } else { $page }
    foreach ($vm in $data) { $vms.Add($vm) }
    $params.SkipToken = if ($page.PSObject.Properties.Name -contains 'SkipToken') { $page.SkipToken } else { $null }
} while ($params.SkipToken)
$runningCount = @($vms | Where-Object { $_.power -eq 'PowerState/running' }).Count
Write-Host "Found $($vms.Count) Windows VMs; $runningCount are running and eligible for Run Command."

$contextBySub = @{}
foreach ($sub in @($vms | Select-Object -ExpandProperty subscriptionId -Unique)) {
    Set-AzContext -Subscription $sub | Out-Null
    $contextBySub[$sub] = Get-AzContext
}
$scanScriptContent = Get-Content $scanScript -Raw
$results = @($vms | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel {
    $vm = $_
    if ($vm.power -ne 'PowerState/running') {
        [pscustomobject]@{
            ComputerName = $vm.name
            Verdict      = 'NotScanned'
            ResourceId   = $vm.id
            Reason       = if ($vm.power) { "VM state is $($vm.power)." } else { 'Power state unavailable in Resource Graph.' }
        }
        return
    }
    try {
        $contexts = $using:contextBySub
        $context = $contexts[$vm.subscriptionId]
        $run = Invoke-AzVMRunCommand -ResourceGroupName $vm.resourceGroup -VMName $vm.name -CommandId 'RunPowerShellScript' `
            -DefaultProfile $context -ScriptString ("& {`n" + $using:scanScriptContent + "`n} | ConvertTo-Json -Compress")
        $messages = @($run.Value)
        $stdout = (($messages | Where-Object { $_.Code -like '*StdOut*' } | ForEach-Object Message) -join "`n").Trim()
        $stderr = (($messages | Where-Object { $_.Code -like '*StdErr*' } | ForEach-Object Message) -join "`n").Trim()
        if ([string]::IsNullOrWhiteSpace($stdout)) {
            $detail = if ($stderr) { "Run Command returned no scan output. StdErr: $stderr" } else { 'Run Command returned no scan output.' }
            throw $detail
        }
        try { $obj = $stdout | ConvertFrom-Json -ErrorAction Stop }
        catch {
            if ($stderr) { throw "Run Command output was not valid scan JSON. StdErr: $stderr. JSON error: $($_.Exception.Message)" }
            throw
        }
        if ($stderr -and @($messages | Where-Object { $_.Code -like '*StdErr*failed*' }).Count -gt 0) {
            throw "Run Command reported failure. StdErr: $stderr"
        }
        $obj | Add-Member -NotePropertyName ResourceId -NotePropertyValue $vm.id -PassThru
    }
    catch {
        [pscustomobject]@{ ComputerName = $vm.name; Verdict = 'ScanFailed'; ResourceId = $vm.id; Error = $_.Exception.Message }
    }
})

$columns = @(
    'ComputerName', 'CollectedUtc', 'Verdict', 'OS', 'OSVersion', 'IsServer',
    'NetFramework4', 'NetFramework35', 'SystemWebVersion', 'SystemWebAtOrAboveFix',
    'SystemWeb35Version', 'SystemWeb35AtOrAboveFix', 'FixKbInstalled', 'RebootPending',
    'IisInstalled', 'IisRunning', 'AspNetFeatures', 'ManagedAppPoolCount', 'SiteCount',
    'AspNetProducts', 'ResourceId', 'Error', 'Reason', 'CheckNote'
)
$results = foreach ($result in $results) {
    $row = [ordered]@{}
    foreach ($column in $columns) {
        $row[$column] = if ($result.PSObject.Properties.Name -contains $column) { $result.$column } else { $null }
    }
    [pscustomobject]$row
}

$dir = Split-Path $OutputPath -Parent
if ($dir) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
if ($results.Count -gt 0) {
    $results | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding utf8
}
else {
    Set-Content -Path $OutputPath -Value ($columns -join ',') -Encoding utf8
}
$results | Group-Object Verdict | Select-Object Name, Count | Format-Table -AutoSize
Write-Host "Results written to $OutputPath"
