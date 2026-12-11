#Requires -Version 5.1
# Shared helpers for the CVE-2026-142748 (NemesIIS) WAF pack.
# Analyses a Front Door or Application Gateway WAF policy and reports whether the
# Microsoft v4.0 custom rule is present, which variant applies, and what blocks deployment.

Set-StrictMode -Version Latest

$script:RulesPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'rules'

$script:ApiVersions = @{
    FrontDoor  = '2026-04-01'
    AppGateway = '2026-05-01'
}

function Get-NemesiisRuleDefinition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('afd-std-premium', 'afd-classic', 'agw-crs32-drs', 'agw-crs31')]
        [string]$Variant
    )
    $path = Join-Path $script:RulesPath "$Variant.json"
    Get-Content -Path $path -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Get-RuleConditionSignature {
    param([object]$Rule)
    $conditions = foreach ($condition in @($Rule.matchConditions)) {
        $variables = if ($condition.PSObject.Properties.Name -contains 'matchVariables') { @($condition.matchVariables) }
        elseif ($condition.PSObject.Properties.Name -contains 'matchVariable') { @([pscustomobject]@{ variableName = $condition.matchVariable }) }
        else { @() }
        $canonicalVariables = foreach ($variable in $variables) {
            $variableName = if ($variable.PSObject.Properties.Name -contains 'variableName') { "$($variable.variableName)" } else { '' }
            $item = [ordered]@{ variableName = $variableName.ToLowerInvariant() }
            if ($variable.PSObject.Properties.Name -contains 'selector') {
                if ($null -ne $variable.selector) { $item['selector'] = $variable.selector }
            }
            $item
        }
        $negationName = @('negationCondition', 'negationConditon', 'negateCondition') | Where-Object { $condition.PSObject.Properties.Name -contains $_ } | Select-Object -First 1
        $negation = if ($negationName) { [bool]$condition.$negationName } else { $false }
        $transforms = @()
        if ($condition.PSObject.Properties.Name -contains 'transforms') { $transforms = @($condition.transforms | Where-Object { $null -ne $_ } | ForEach-Object { "$($_)".ToLowerInvariant() }) }
        $values = @()
        if ($condition.PSObject.Properties.Name -contains 'matchValues') { $values = @($condition.matchValues) }
        elseif ($condition.PSObject.Properties.Name -contains 'matchValue') { $values = @($condition.matchValue) }
        $operator = if ($condition.PSObject.Properties.Name -contains 'operator') { "$($condition.operator)".ToLowerInvariant() } else { '' }
        $canonical = [ordered]@{
            matchVariables = @($canonicalVariables)
            operator = $operator
            negationCondition = $negation
        }
        if ($transforms.Count) { $canonical['transforms'] = $transforms }
        if ($values.Count) { $canonical['matchValues'] = $values }
        $canonical
    }
    ConvertTo-Json -InputObject @($conditions) -Depth 100 -Compress
}

function Get-PropertyOrNull {
    param([object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object.PSObject.Properties.Name -contains $Name) { return $Object.$Name }
    return $null
}

function Get-NemesiisPolicyType {
    param([Parameter(Mandatory)][string]$ResourceType)
    switch -Regex ($ResourceType) {
        'frontdoorwebapplicationfirewallpolicies$' { return 'FrontDoor' }
        'applicationgatewaywebapplicationfirewallpolicies$' { return 'AppGateway' }
        default { throw "Unsupported resource type '$ResourceType'." }
    }
}

function Get-NemesiisPolicyAssessment {
    <#
    .SYNOPSIS
    Assesses a WAF policy object (as returned by ARM GET or Azure Resource Graph) for CVE-2026-142748 readiness.
    .PARAMETER Policy
    Object with id, name, type, sku (Front Door) and properties.
    .PARAMETER Priority
    Override the Microsoft default priority. 0 = default.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Policy,
        [int]$Priority = 0
    )

    $type = Get-NemesiisPolicyType -ResourceType $Policy.type
    $props = $Policy.properties
    $settings = Get-PropertyOrNull $props 'policySettings'
    $mode = Get-PropertyOrNull $settings 'mode'
    $state = Get-PropertyOrNull $settings 'enabledState'
    if (-not $state) { $state = Get-PropertyOrNull $settings 'state' }
    $managed = Get-PropertyOrNull (Get-PropertyOrNull $props 'managedRules') 'managedRuleSets'
    $ruleSetText = (@($managed) | Where-Object { $_ } | ForEach-Object { "$($_.ruleSetType) $($_.ruleSetVersion)" }) -join '; '
    $issues = New-Object System.Collections.Generic.List[string]

    if ($type -eq 'FrontDoor') {
        $skuName = Get-PropertyOrNull (Get-PropertyOrNull $Policy 'sku') 'name'
        $customRules = @(Get-PropertyOrNull (Get-PropertyOrNull $props 'customRules') 'rules')
        $links = @(Get-PropertyOrNull $props 'securityPolicyLinks') + @(Get-PropertyOrNull $props 'frontendEndpointLinks') | Where-Object { $_ }
        if ($skuName -eq 'Classic_AzureFrontDoor') {
            $variant = 'afd-classic'
            $issues.Add('Front Door Classic: Microsoft recommends migrating to Standard/Premium. Classic rule applied in the meantime.')
        }
        else {
            $variant = 'afd-std-premium'
        }
    }
    else {
        $skuName = $null
        $customRules = @(Get-PropertyOrNull $props 'customRules')
        $links = @(Get-PropertyOrNull $props 'applicationGateways') + @(Get-PropertyOrNull $props 'httpListeners') + @(Get-PropertyOrNull $props 'pathBasedRules') + @(Get-PropertyOrNull $props 'applicationGatewayForContainers') | Where-Object { $_ }
        $modern = @($managed) | Where-Object { $_ -and ($_.ruleSetType -eq 'Microsoft_DefaultRuleSet' -or ($_.ruleSetType -eq 'OWASP' -and $_.ruleSetVersion -eq '3.2')) }
        if ($modern) {
            $variant = 'agw-crs32-drs'
        }
        else {
            $variant = 'agw-crs31'
            $issues.Add("Managed ruleset is '$ruleSetText'. Microsoft recommends upgrading to DRS 2.1+ then applying the priority-9 rule. CRS 3.1 rule applied in the meantime.")
        }
    }

    $customRules = @($customRules | Where-Object { $_ })
    $target = Get-NemesiisRuleDefinition -Variant $variant
    $targetPriority = if ($Priority -gt 0) { $Priority } else { [int]$target.priority }
    $targetSignature = Get-RuleConditionSignature -Rule $target

    $cveRules = @($customRules | Where-Object { "$($_.name)" -like '*142748*' })
    $otherRules = @($customRules | Where-Object { "$($_.name)" -notlike '*142748*' })

    $cveStatus = 'Missing'
    $cveAction = $null
    $cveEnabled = $null
    if ($cveRules.Count -gt 1) {
        $cveStatus = 'Duplicate'
        $issues.Add("More than one CVE rule found ($(($cveRules.name) -join ', ')). Deployment replaces them with one rule.")
    }
    elseif ($cveRules.Count -eq 1) {
        $existing = $cveRules[0]
        $cveAction = $existing.action
        $cveEnabled = if ($existing.PSObject.Properties.Name -contains 'enabledState') { $existing.enabledState } else { $existing.state }
        $existingSignature = Get-RuleConditionSignature -Rule $existing
        $same = $existingSignature -ceq $targetSignature
        $cveStatus = if ($same) { 'Current' } else { 'Outdated' }
        if ($cveStatus -eq 'Outdated') {
            $issues.Add("CVE rule '$($existing.name)' does not match Microsoft v4.0 for this policy type. Redeploy to upgrade it.")
        }
        if ($cveAction -ne 'Block') { $issues.Add("CVE rule action is '$cveAction', not Block.") }
        if ($cveEnabled -ne 'Enabled') { $issues.Add("CVE rule state is '$cveEnabled'.") }
    }

    $clash = @($otherRules | Where-Object { [int]$_.priority -eq $targetPriority })
    if ($clash) {
        $issues.Add("Priority $targetPriority already used by '$(($clash.name) -join ', ')'. Pass -Priority with a free value lower than any Allow rule.")
    }
    $allowAhead = @($otherRules | Where-Object { $_.action -eq 'Allow' -and [int]$_.priority -lt $targetPriority })
    if ($allowAhead) {
        $issues.Add("Allow rule(s) '$(($allowAhead | ForEach-Object { "$($_.name) ($($_.priority))" }) -join ', ')' run before the CVE rule and can let exploit traffic through. Review or lower the CVE rule priority.")
    }
    if ($mode -ne 'Prevention') {
        $issues.Add("Policy mode is '$mode'. Block rules only log in Detection mode. Switching to Prevention also enforces managed rules: agree this with the customer.")
    }
    if ($state -and $state -ne 'Enabled') {
        $issues.Add("Policy state is '$state'. The policy is not inspecting traffic.")
    }
    if (-not $links) {
        $issues.Add('Policy is not linked to a live Front Door endpoint or Application Gateway. Confirm whether it is in use before changing it.')
    }

    $ready = (-not $clash) -and (-not $allowAhead)

    [pscustomobject]@{
        SubscriptionId    = ($Policy.id -split '/')[2]
        ResourceGroup     = ($Policy.id -split '/')[4]
        PolicyName        = $Policy.name
        Platform          = $type
        Sku               = $skuName
        ManagedRuleSets   = $ruleSetText
        Mode              = $mode
        LinkedResources   = @($links | Where-Object { $_ }).Count
        RuleVariant       = $variant
        TargetPriority    = $targetPriority
        CveRuleStatus     = $cveStatus
        CveRuleAction     = $cveAction
        CveRuleEnabled    = $cveEnabled
        CustomRuleCount   = $customRules.Count
        ReadyToDeploy     = $ready
        Issues            = ($issues -join ' | ')
        ResourceId        = $Policy.id
    }
}

function Get-NemesiisPolicyFromArm {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ResourceId)
    $type = Get-NemesiisPolicyType -ResourceType (($ResourceId -split '/providers/')[1] -replace '/[^/]+$', '')
    $api = $script:ApiVersions[$type]
    $resp = Invoke-AzRestMethod -Method GET -Path "$($ResourceId)?api-version=$api"
    if ($resp.StatusCode -ne 200) {
        throw "GET $ResourceId failed with HTTP $($resp.StatusCode): $($resp.Content)"
    }
    [pscustomobject]@{
        Raw    = $resp.Content
        Policy = $resp.Content | ConvertFrom-Json
    }
}

Export-ModuleMember -Function Get-NemesiisRuleDefinition, Get-NemesiisPolicyAssessment, Get-NemesiisPolicyFromArm, Get-NemesiisPolicyType
