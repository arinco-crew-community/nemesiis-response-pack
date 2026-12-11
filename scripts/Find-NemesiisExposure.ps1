#Requires -Version 5.1
<#
.SYNOPSIS
Run on a Windows machine to check exposure to CVE-2026-142748 (ASP.NET on .NET Framework, "NemesIIS").

.DESCRIPTION
Read-only. Works in Windows PowerShell 5.1 so it can run through Azure VM Run Command, Azure Arc
Run Command, Intune/ConfigMgr scripts, or Invoke-Command. Reports OS and .NET versions, System.Web.dll
builds, IIS/ASP.NET host evidence, affected products, installed fix KBs, pending reboot and a verdict.
The script does not use a KB match alone as proof that the vulnerable framework files are fixed.

Absence of a listed KB is not proof of exposure if a later cumulative .NET update is installed:
the System.Web.dll check covers that case. Confirm with Azure Update Manager or your patch tool.

.EXAMPLE
.\Find-NemesiisExposure.ps1 | ConvertTo-Json -Depth 5
#>
[CmdletBinding()]
param(
    # December 2026 .NET Framework fix KBs from the MSRC Security Update Guide (rev 2.1, 9 Dec 2026).
    [string[]]$FixKbs = @(
        'KB5137282', 'KB5137284', 'KB5137285', 'KB5137287', 'KB5137288', 'KB5137289',
        'KB5137290', 'KB5137295', 'KB5137297', 'KB5137299', 'KB5134786', 'KB5138063'
    )
)

$ErrorActionPreference = 'Stop'

function Get-NetFx4Version {
    $key = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    if (-not (Test-Path -LiteralPath $key)) { return $null }
    $release = (Get-ItemProperty -LiteralPath $key -Name Release -ErrorAction Stop).Release
    if (-not $release) { return $null }
    if ($release -ge 533320) { return '4.8.1' }
    if ($release -ge 528040) { return '4.8' }
    if ($release -ge 461808) { return '4.7.2' }
    if ($release -ge 461308) { return '4.7.1' }
    if ($release -ge 460798) { return '4.7' }
    if ($release -ge 394802) { return '4.6.2' }
    return "older ($release)"
}

# Fixed System.Web builds vary by Windows release; use the MSRC table's OS-specific thresholds.
$os = Get-CimInstance Win32_OperatingSystem
$osVersion = [version]$os.Version
$isServer = $os.ProductType -ne 1
$displayVersionKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$osReleaseInfo = if (Test-Path -LiteralPath $displayVersionKey) {
    Get-ItemProperty -LiteralPath $displayVersionKey -ErrorAction Stop
}
$displayVersion = if ($osReleaseInfo.DisplayVersion) { $osReleaseInfo.DisplayVersion } else { $osReleaseInfo.ReleaseId }
$buildProfileKnown = ($os.Caption -match 'Windows Server (2025|2022|2019|2016)') -or
    ($os.Caption -match 'Windows 11' -and $displayVersion -in @('26H2', '26H1', '25H2', '24H2')) -or
    ($os.Caption -match 'Windows 10' -and $displayVersion -in @('22H2', '21H2', '1809', '1607'))
$fixedNetFx35Build = [version]'2.0.50727.9192'
$fixedBuilds = @{
    '4.8.1' = [version]'4.8.9366.0'
    '4.8'   = [version]'4.8.4813.0'
    '4.7.2' = [version]'4.7.4152.0'
    '4.7.1' = [version]'4.7.4152.0'
    '4.7'   = [version]'4.7.4152.0'
    '4.6.2' = [version]'4.7.4152.0'
}
if ($os.Caption -match 'Windows Server 2019' -or ($os.Caption -match 'Windows 10' -and $displayVersion -eq '1809')) {
    $fixedNetFx35Build = [version]'2.0.50727.9077'
}
if ($os.Caption -match 'Windows Server 2016' -or ($os.Caption -match 'Windows 10' -and $displayVersion -eq '1607')) {
    $fixedNetFx35Build = [version]'2.0.50727.8990'
}
if ($os.Caption -match 'Windows 11' -and $displayVersion -eq '26H2') {
    $fixedBuilds['4.8.1'] = [version]'4.8.10011.0'
}
$netFx4 = Get-NetFx4Version
$netFx35Key = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5'
$netFx35 = Test-Path -LiteralPath $netFx35Key
if ($netFx35) {
    $netFx35 = (Get-ItemProperty -LiteralPath $netFx35Key -Name Install -ErrorAction Stop).Install -eq 1
}

$frameworkRoots = @(
    (Join-Path $env:windir 'Microsoft.NET\Framework'),
    (Join-Path $env:windir 'Microsoft.NET\Framework64')
)
$systemWeb4Files = @($frameworkRoots | ForEach-Object { Join-Path $_ 'v4.0.30319\System.Web.dll' } | Where-Object { Test-Path $_ })
$systemWeb35Files = @($frameworkRoots | ForEach-Object { Join-Path $_ 'v2.0.50727\System.Web.dll' } | Where-Object { Test-Path $_ })
$systemWeb4Versions = @($systemWeb4Files | ForEach-Object {
        $fv = (Get-Item $_).VersionInfo
        [version]('{0}.{1}.{2}.{3}' -f $fv.FileMajorPart, $fv.FileMinorPart, $fv.FileBuildPart, $fv.FilePrivatePart)
    })
$systemWeb35Versions = @($systemWeb35Files | ForEach-Object {
        $fv = (Get-Item $_).VersionInfo
        [version]('{0}.{1}.{2}.{3}' -f $fv.FileMajorPart, $fv.FileMinorPart, $fv.FileBuildPart, $fv.FilePrivatePart)
    })
$systemWebVersion = $systemWeb4Versions -join ', '
$systemWeb35Version = $systemWeb35Versions -join ', '
$fileAtOrAboveFix = $buildProfileKnown -and $netFx4 -and $fixedBuilds.ContainsKey($netFx4) -and
    $systemWeb4Versions.Count -gt 0 -and @($systemWeb4Versions | Where-Object { $_ -lt $fixedBuilds[$netFx4] }).Count -eq 0
$netFx35AtOrAboveFix = -not $netFx35
if ($netFx35) {
    $netFx35AtOrAboveFix = $buildProfileKnown -and $systemWeb35Versions.Count -gt 0 -and
        @($systemWeb35Versions | Where-Object { $_ -lt $fixedNetFx35Build }).Count -eq 0
}

# Windows Server 2012 / 2012 R2 (6.2 / 6.3) and Windows 8.x do not appear in the public MSRC table.
$unsupportedOs = $osVersion -lt [version]'10.0'

# IIS and ASP.NET hosting. Do not infer "no host" when IIS inventory could not be read.
$iis = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
$iisRunning = $iis -and $iis.Status -eq 'Running'
$iisInventoryUnknown = $false
$siteCount = 0
$appPools = @()
$webAdministrationAvailable = [bool](Get-Module -ListAvailable WebAdministration)
if ($iis -and $webAdministrationAvailable) {
    Import-Module WebAdministration -ErrorAction Stop
    $appPools = @(Get-ChildItem IIS:\AppPools | ForEach-Object {
            [pscustomobject]@{ Name = $_.Name; Runtime = $_.managedRuntimeVersion; State = $_.State }
        })
    $siteCount = @(Get-Website).Count
}
elseif ($iis) {
    $iisInventoryUnknown = $true
}
$managedPools = @($appPools | Where-Object { $_.Runtime -in @('v4.0', 'v2.0') })

$aspNetFeature = $null
if ($isServer -and (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
    $aspNetFeature = @(Get-WindowsFeature Web-Asp-Net45, Web-Asp-Net | Where-Object Installed | Select-Object -ExpandProperty Name)
}

$products = [ordered]@{
    ExchangeServer   = (Test-Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup')
    SharePoint       = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0\WSS') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\15.0\WSS')
    WSUS             = [bool](Get-Service -Name WsusService -ErrorAction SilentlyContinue)
    RDWebAccess      = (Test-Path (Join-Path $env:windir 'Web\RDWeb'))
    CitrixStoreFront = (Test-Path 'HKLM:\SOFTWARE\Citrix\DeliveryServicesManagement') -or (Test-Path 'C:\inetpub\wwwroot\Citrix')
}
$detectedProducts = @($products.Keys | Where-Object { $products[$_] })
$hostsAspNet = ($iis -and ($managedPools.Count -gt 0 -or $aspNetFeature)) -or $detectedProducts.Count -gt 0

# Fix KBs and pending reboot. KB matches are supporting evidence; the file build check is authoritative here.
$hotfixes = @(Get-HotFix | Select-Object -ExpandProperty HotFixID)
$installedFix = @($FixKbs | Where-Object { $hotfixes -contains $_ })
$rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

$netFx4Patched = -not $netFx4 -or $fileAtOrAboveFix
$patched = ($netFx4 -or $netFx35) -and $netFx4Patched -and $netFx35AtOrAboveFix
$checkNotes = @()
if ($iisInventoryUnknown) { $checkNotes += 'WebAdministration is unavailable; IIS sites and app pools were not checked.' }
if (-not $buildProfileKnown) { $checkNotes += 'No matching MSRC fixed-build profile; patch status is not confirmed.' }

$verdict = if ($unsupportedOs) { 'UnsupportedOS' }
elseif ($iisInventoryUnknown) { 'Unknown' }
elseif ($patched -and $rebootPending) { 'PatchedRebootPending' }
elseif ($patched) { 'Patched' }
elseif ($hostsAspNet) { 'Exposed' }
else { 'NoAspNetHost' }

[pscustomobject]@{
    ComputerName             = $env:COMPUTERNAME
    CollectedUtc             = (Get-Date).ToUniversalTime().ToString('o')
    Verdict                  = $verdict
    OS                       = $os.Caption
    OSVersion                = $os.Version
    IsServer                 = $isServer
    NetFramework4            = $netFx4
    NetFramework35           = $netFx35
    SystemWebVersion         = "$systemWebVersion"
    SystemWebAtOrAboveFix    = [bool]$fileAtOrAboveFix
    SystemWeb35Version       = "$systemWeb35Version"
    SystemWeb35AtOrAboveFix  = [bool]$netFx35AtOrAboveFix
    FixKbInstalled           = ($installedFix -join ', ')
    RebootPending            = $rebootPending
    IisInstalled             = [bool]$iis
    IisRunning               = $iisRunning
    AspNetFeatures           = ($aspNetFeature -join ', ')
    ManagedAppPoolCount      = $managedPools.Count
    SiteCount                = $siteCount
    AspNetProducts           = ($detectedProducts -join ', ')
    CheckNote                = ($checkNotes -join ' ')
}
