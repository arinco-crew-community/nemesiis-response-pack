#Requires -Version 7.2
#Requires -Modules Az.Accounts, Az.ResourceGraph, Az.Websites
<#
.SYNOPSIS
Classifies App Service and Function apps for CVE-2026-142748.

.DESCRIPTION
Read-only. Categories:
  NotAffected             - Linux apps (.NET Core / .NET 5+ and Linux are not affected)
  CustomWindowsContainer  - customer must rebuild the image with the December 2026 updates
  WindowsBuiltIn          - Microsoft patches the platform; customer checks runtime compilation and third-party components
  AppServiceEnvironment   - Windows app on an ASE; Microsoft's guidance does not mention ASE, confirm patch status with Microsoft
  FunctionsV1             - Functions runtime ~1 runs on .NET Framework; treat as WindowsBuiltIn and plan migration
  Unknown                 - required App Service configuration could not be read; resolve access before classifying
Reading FUNCTIONS_EXTENSION_VERSION requires Microsoft.Web/sites/config/list/action in addition to resource inventory access.

.EXAMPLE
./Get-AppServiceExposure.ps1 -OutputPath ./output/appservice-exposure.csv
#>
[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
    [string]$OutputPath = './output/appservice-exposure.csv'
)

$ErrorActionPreference = 'Stop'

$query = @'
resources
| where type =~ 'microsoft.web/sites'
| project id, name, resourceGroup, subscriptionId, kind, location,
          ase = tostring(properties.hostingEnvironmentProfile.id),
          publicNetworkAccess = tostring(properties.publicNetworkAccess),
          hostNames = properties.enabledHostNames
'@
$params = @{ Query = $query; First = 1000 }
if ($SubscriptionId) { $params.Subscription = $SubscriptionId }
$apps = [System.Collections.Generic.List[object]]::new()
do {
    $page = Search-AzGraph @params
    $data = if ($page.PSObject.Properties.Name -contains 'Data') { $page.Data } else { $page }
    foreach ($a in $data) { $apps.Add($a) }
    $params.SkipToken = if ($page.PSObject.Properties.Name -contains 'SkipToken') { $page.SkipToken } else { $null }
} while ($params.SkipToken)

$currentSub = $null
$results = foreach ($app in $apps) {
    $kind = "$($app.kind)".ToLower()
    $netFx = $null; $fxVersion = $null; $funcVersion = $null; $configError = $null
    $isContainer = $kind -match 'container'
    if ($kind -notmatch 'linux' -and -not $isContainer) {
        if ($currentSub -ne $app.subscriptionId) { Set-AzContext -Subscription $app.subscriptionId | Out-Null; $currentSub = $app.subscriptionId }
        try {
            $site = Get-AzWebApp -ResourceGroupName $app.resourceGroup -Name $app.name -ErrorAction Stop
            $netFx = $site.SiteConfig.NetFrameworkVersion
            $fxVersion = $site.SiteConfig.WindowsFxVersion
            # Read one app setting only; never export the full settings collection (it can hold secrets).
            $funcVersion = ($site.SiteConfig.AppSettings | Where-Object Name -eq 'FUNCTIONS_EXTENSION_VERSION').Value
            $isContainer = $isContainer -or "$fxVersion" -like 'DOCKER|*'
        }
        catch { $configError = $_.Exception.Message }
    }

    $category = if ($kind -match 'linux') { 'NotAffected' }
    elseif ($isContainer) { 'CustomWindowsContainer' }
    elseif ($configError) { 'Unknown' }
    elseif ($kind -match 'functionapp' -and $funcVersion -eq '~1') { 'FunctionsV1' }
    elseif ($app.ase) { 'AppServiceEnvironment' }
    else { 'WindowsBuiltIn' }

    $action = switch ($category) {
        'NotAffected' { 'None.' }
        'CustomWindowsContainer' { 'Rebuild image on a December 2026 Windows/.NET Framework base, test, redeploy, retire old images.' }
        'FunctionsV1' { 'Platform patched by Microsoft. Confirm with Microsoft, review third-party components, plan migration off runtime ~1.' }
        'AppServiceEnvironment' { 'Confirm ASE platform patch status with Microsoft. Apply WAF in front. Check runtime compilation and third-party components.' }
        'Unknown' { 'Grant the required read access or confirm the runtime settings with the owner, then re-run classification.' }
        default { 'Platform patched by Microsoft. Confirm supported .NET Framework target; check runtime compilation and third-party components.' }
    }

    [pscustomobject]@{
        SubscriptionId      = $app.subscriptionId
        ResourceGroup       = $app.resourceGroup
        Name                = $app.name
        Kind                = $app.kind
        Category            = $category
        NetFrameworkVersion = $netFx
        WindowsFxVersion    = $fxVersion
        PublicNetworkAccess = $app.publicNetworkAccess
        HostNames           = (@($app.hostNames) -join ', ')
        Action              = $action
        CheckNote           = $configError
        ResourceId          = $app.id
    }
}

$dir = Split-Path $OutputPath -Parent
if ($dir) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$results | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding utf8
$results | Group-Object Category | Select-Object Name, Count | Format-Table -AutoSize
Write-Host "Results written to $OutputPath"
